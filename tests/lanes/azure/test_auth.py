import io
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import HTTPError
from urllib.parse import parse_qs

import pytest

from src.core.azure import TENANT_IDS
from src.lanes.azure import auth
from src.lanes.azure.auth import ARM_SCOPE, GRAPH_SCOPE, DeadlinePassed, SignInFailed, bearer_token
from src.lanes.azure.settings import TenantSettings

DEV = TenantSettings("azure-dev", TENANT_IDS["azure-dev"], "example.net", "11111111-1111-1111-1111-111111111111")
RESEARCH = TenantSettings("azure-research", TENANT_IDS["azure-research"], "research.example.org", DEV.client_id)
FAR = float("inf")


@pytest.fixture
def sts_response():
    auth.reset_cache()
    client = Mock()
    client.get_web_identity_token.return_value = {"WebIdentityToken": "aws+assertion"}
    yield client
    auth.reset_cache()


@pytest.fixture
def fake_sts(monkeypatch, sts_response):
    monkeypatch.setattr(auth, "_sts_client", Mock(return_value=sts_response))
    return sts_response


@pytest.fixture
def fake_http(monkeypatch, fake_sts):
    http = Mock(side_effect=lambda *a, **kw: io.BytesIO(b'{"access_token":"access-token","expires_in":3600}'))
    monkeypatch.setattr(auth, "_urlopen", http)
    return http


def test_sts_is_regional_and_rs256(sts_response, monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    factory = Mock(return_value=sts_response)
    monkeypatch.setattr(auth.boto3, "client", factory)
    assert auth.aws_identity_token(deadline=FAR) == "aws+assertion"
    args = factory.call_args.kwargs
    assert factory.call_args.args == ("sts",)
    assert args["region_name"] == "us-east-1"
    assert args["endpoint_url"] == "https://sts.us-east-1.amazonaws.com"
    config = args["config"]
    assert (config.connect_timeout, config.read_timeout, config.retries) == (1, 3, {"max_attempts": 0})
    sts_response.get_web_identity_token.assert_called_once_with(
        Audience=["api://AzureADTokenExchange"], SigningAlgorithm="RS256", DurationSeconds=300
    )


def test_token_exchange_sends_the_exact_form(fake_http, caplog):
    assert bearer_token(DEV, ARM_SCOPE, deadline=FAR) == "access-token"
    req = fake_http.call_args.args[0]
    assert req.full_url == f"https://login.microsoftonline.com/{DEV.tenant_id}/oauth2/v2.0/token"
    assert req.get_method() == "POST"
    assert fake_http.call_args.kwargs["timeout"] == 5
    assert parse_qs(req.data.decode()) == {
        "grant_type": ["client_credentials"],
        "client_id": [DEV.client_id],
        "scope": ["https://management.azure.com/.default"],
        "client_assertion_type": ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"],
        "client_assertion": ["aws+assertion"],
    }
    assert "aws+assertion" not in caplog.text and "access-token" not in caplog.text


def test_tokens_are_cached_per_tenant_client_and_scope(fake_http):
    assert GRAPH_SCOPE == "https://graph.microsoft.com/.default"
    for tenant in (DEV, DEV, RESEARCH, replace(DEV, client_id="22222222-2222-2222-2222-222222222222")):
        bearer_token(tenant, ARM_SCOPE, deadline=FAR)
    bearer_token(DEV, GRAPH_SCOPE, deadline=FAR)
    assert fake_http.call_count == 4


def test_cold_reads_share_refresh_and_wait_only_until_deadline(fake_http, fake_sts):
    started = Event()
    release = Event()
    response = fake_http.side_effect

    def exchange(request, **kwargs):
        if not started.is_set():
            started.set()
            assert release.wait(timeout=5)
        return response(request, **kwargs)

    fake_http.side_effect = exchange
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(bearer_token, DEV, ARM_SCOPE, deadline=FAR)
        try:
            assert started.wait(timeout=2)
            second = pool.submit(bearer_token, DEV, ARM_SCOPE, deadline=FAR)
            with pytest.raises(DeadlinePassed):
                bearer_token(DEV, ARM_SCOPE, deadline=time.monotonic() + 0.05)
            assert bearer_token(DEV, GRAPH_SCOPE, deadline=time.monotonic() + 1) == "access-token"
        finally:
            release.set()
        assert first.result() == second.result() == "access-token"
    assert fake_sts.get_web_identity_token.call_count == fake_http.call_count == 2


def test_refresh_margin_and_timeout(fake_http, monkeypatch):
    monkeypatch.setattr(auth, "time", SimpleNamespace(monotonic=lambda: now))
    now = 0
    bearer_token(DEV, ARM_SCOPE, deadline=2)
    assert fake_http.call_args.kwargs["timeout"] == 2
    now = 3299
    bearer_token(DEV, ARM_SCOPE, deadline=FAR)
    assert fake_http.call_count == 1
    now = 3300
    bearer_token(DEV, ARM_SCOPE, deadline=FAR)
    assert fake_http.call_count == 2


@pytest.mark.parametrize(("status", "retryable"), [(400, False), (429, True), (503, True)])
def test_exchange_failure(status, retryable, fake_http):
    body = json.dumps({"error_description": "AADSTS700213: secret"}).encode()
    fake_http.side_effect = HTTPError("url", status, "error", {}, io.BytesIO(body))
    with pytest.raises(SignInFailed) as exc:
        bearer_token(DEV, ARM_SCOPE, deadline=FAR)
    assert exc.value.retryable is retryable
    assert "secret" not in str(exc.value)


def test_expired_deadline(fake_sts, fake_http):
    with pytest.raises(DeadlinePassed):
        bearer_token(DEV, ARM_SCOPE, deadline=0)
    fake_sts.get_web_identity_token.assert_not_called()
    fake_http.assert_not_called()
