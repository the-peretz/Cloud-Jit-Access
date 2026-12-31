import logging
from types import SimpleNamespace

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

import src.config as config
import src.services.providers.tencent as tencent
from src.services.providers.tencent import TENCENT_CREDENTIAL_FAILURE_CODES, TencentProvider
from tests.support.fake_ssm import FakeSsm

ID_PATH, KEY_PATH = "/p/id", "/p/key"


class FakeClient:
    """Records calls per action; ``errors`` maps action -> exception raised on every call of it."""

    def __init__(self, pair, errors=None):
        self.pair = pair
        self.errors = errors or {}
        self.calls = {}

    def GetTaskStatus(self, _request):  # the task confirmation; not one of the retried writes counted here
        return SimpleNamespace(TaskStatus=SimpleNamespace(Status="Success"))

    def __getattr__(self, action):
        def call(_request):
            self.calls[action] = self.calls.get(action, 0) + 1
            if action in self.errors:
                raise self.errors[action]
            task = SimpleNamespace(TaskId="t-1")
            return SimpleNamespace(Tasks=[task], Task=task)

        return call

    @property
    def total(self):
        return sum(self.calls.values())


@pytest.fixture
def built(monkeypatch):
    """Patch the SDK client class; ``built.pairs`` lists every (id, key) built, ``built.errors`` per-pair-key errors."""
    clients = []
    errors_by_key = {}

    def factory(cred, region):
        client = FakeClient((cred.secret_id, cred.secret_key), errors_by_key.get(cred.secret_key))
        clients.append(client)
        return client

    monkeypatch.setattr(tencent.organization_client, "OrganizationClient", factory)
    monkeypatch.setattr(tencent, "POLL_INTERVAL_SECONDS", 0)
    tencent._reset_org_client()
    config._ssm_cache.clear()
    config._gate_stamps.clear()
    yield type("Built", (), {"clients": clients, "errors": errors_by_key})
    tencent._reset_org_client()
    config._ssm_cache.clear()
    config._gate_stamps.clear()


@pytest.fixture
def ssm(monkeypatch):
    fake = FakeSsm({ID_PATH: "id1", KEY_PATH: "k1"})
    monkeypatch.setattr(config.boto3, "client", fake)
    monkeypatch.setenv("SSM_TENCENT_SECRET_ID", ID_PATH)
    monkeypatch.setenv("SSM_TENCENT_SECRET_KEY", KEY_PATH)
    monkeypatch.setenv("SSM_TENCENT_ZONE_ID", "/p/zone")
    return fake


def _provider(monkeypatch):
    provider = TencentProvider()
    monkeypatch.setattr(provider, "_get_zone_id", lambda: "zone-1")
    return provider


def _revoke(provider):
    return provider.revoke_role(
        "p@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )


def _assign(provider):
    return provider.assign_role(
        "p@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )


def _exc(code):
    return TencentCloudSDKException(code, "fake failure")


def test_failure_codes_are_exactly_the_three_documented_ones():
    assert TENCENT_CREDENTIAL_FAILURE_CODES == frozenset(
        {"AuthFailure.SecretIdNotFound", "AuthFailure.SignatureFailure", "AuthFailure.InvalidSecretId"}
    )


def test_org_client_is_reused_while_the_credential_pair_is_unchanged(monkeypatch, built):
    monkeypatch.setenv("TENCENTCLOUD_SECRET_ID", "id1")
    monkeypatch.setenv("TENCENTCLOUD_SECRET_KEY", "k1")
    provider = TencentProvider()
    assert provider._get_org_client() is provider._get_org_client()
    assert len(built.clients) == 1


def test_org_client_is_rebuilt_when_the_credential_pair_changes(monkeypatch, built):
    monkeypatch.setenv("TENCENTCLOUD_SECRET_ID", "id1")
    monkeypatch.setenv("TENCENTCLOUD_SECRET_KEY", "k1")
    provider = TencentProvider()
    first = provider._get_org_client()
    monkeypatch.setenv("TENCENTCLOUD_SECRET_KEY", "k2")
    assert provider._get_org_client() is not first
    assert built.clients[-1].pair == ("id1", "k2")


@pytest.mark.parametrize("code", sorted(TENCENT_CREDENTIAL_FAILURE_CODES))
def test_signature_failure_rebuilds_the_client_and_retries_once(monkeypatch, built, ssm, code):
    built.errors["k1"] = {"DeleteRoleAssignment": _exc(code)}
    provider = _provider(monkeypatch)
    provider._get_org_client()  # caches the OLD pair
    old = built.clients[0]
    ssm.values[KEY_PATH] = "k2"  # SSM already rotated; the TTL cache is stale
    assert _revoke(provider) == {"success": True, "error": None}
    new = built.clients[-1]
    assert new is not old and new.pair == ("id1", "k2")
    assert old.total == 1 and new.total == 1
    assert ssm.calls[KEY_PATH] == 2


def test_assign_retries_only_the_step_that_failed(monkeypatch, built, ssm):
    built.errors["k1"] = {"CreateRoleAssignment": _exc("AuthFailure.SecretIdNotFound")}
    provider = _provider(monkeypatch)
    provider._get_org_client()
    old = built.clients[0]
    ssm.values[KEY_PATH] = "k2"
    result = _assign(provider)
    assert result["success"] is True
    new = built.clients[-1]
    assert old.calls == {"CreateUserSyncProvisioning": 1, "CreateRoleAssignment": 1}
    assert new.calls == {"CreateRoleAssignment": 1}


def test_unchanged_credentials_do_not_retry(monkeypatch, built, ssm, caplog):
    built.errors["k1"] = {"DeleteRoleAssignment": _exc("AuthFailure.SecretIdNotFound")}
    provider = _provider(monkeypatch)
    provider._get_org_client()
    with caplog.at_level(logging.WARNING):
        result = _revoke(provider)
    assert result["success"] is False
    assert result["error_code"] == "AuthFailure.SecretIdNotFound"
    assert built.clients[0].total == 1
    assert "credential_refresh source=tencent outcome=unchanged" in caplog.text


def test_gated_refresh_does_not_retry(monkeypatch, built, ssm, caplog):
    now = [1000.0]
    monkeypatch.setattr(config, "_monotonic", lambda: now[0])
    built.errors["k1"] = {
        "DeleteRoleAssignment": _exc("AuthFailure.SignatureFailure"),
        "CreateRoleAssignment": _exc("AuthFailure.SignatureFailure"),
    }
    built.errors["k2"] = dict(built.errors["k1"])
    provider = _provider(monkeypatch)
    provider._get_org_client()
    ssm.values[KEY_PATH] = "k2"
    _revoke(provider)  # refreshes (grants the gate); the retry on k2 also fails
    assert len(built.clients) == 2
    ssm.values[KEY_PATH] = "k3"
    now[0] += 10
    with caplog.at_level(logging.WARNING):
        result = _assign(provider)
    assert result == {"status": "failure", "success": False, "error": "Provider rejected the role assignment."}
    assert len(built.clients) == 2 and built.clients[1].calls["CreateRoleAssignment"] == 1
    assert "outcome=rate_limited" in caplog.text


@pytest.mark.parametrize(
    "code",
    [
        "AuthFailure.UnauthorizedOperation",
        "AuthFailure.SignatureExpire",
        "AuthFailure.MFAFailure",
        "AuthFailure.TokenFailure",
        "authfailure.secretidnotfound",
    ],
)
def test_near_miss_codes_never_refresh(monkeypatch, built, ssm, code):
    calls = []
    monkeypatch.setattr(tencent, "invalidate_ssm_secrets", lambda *a, **k: calls.append(a) or True)
    built.errors["k1"] = {"DeleteRoleAssignment": _exc(code)}
    provider = _provider(monkeypatch)
    provider._get_org_client()
    ssm.values[KEY_PATH] = "k2"
    result = _revoke(provider)
    assert result["success"] is False and result["error_code"] == code
    assert calls == []
    assert built.clients[0].total == 1 and len(built.clients) == 1


def test_non_sdk_errors_never_refresh(monkeypatch, built, ssm):
    calls = []
    monkeypatch.setattr(tencent, "invalidate_ssm_secrets", lambda *a, **k: calls.append(a) or True)
    built.errors["k1"] = {"DeleteRoleAssignment": TimeoutError("read timed out")}
    provider = _provider(monkeypatch)
    provider._get_org_client()
    result = _revoke(provider)
    assert result["success"] is False
    assert calls == [] and built.clients[0].total == 1


def test_retry_that_fails_again_returns_todays_definitive_failure(monkeypatch, built, ssm):
    built.errors["k1"] = {"CreateRoleAssignment": _exc("AuthFailure.SignatureFailure")}
    built.errors["k2"] = {"CreateRoleAssignment": _exc("AuthFailure.SignatureFailure")}
    provider = _provider(monkeypatch)
    provider._get_org_client()
    ssm.values[KEY_PATH] = "k2"
    assert _assign(provider) == {
        "status": "failure",
        "success": False,
        "error": "Provider rejected the role assignment.",
    }
    assert built.clients[0].calls["CreateRoleAssignment"] == 1
    assert built.clients[-1].calls["CreateRoleAssignment"] == 1


def test_a_failed_ssm_re_read_keeps_the_original_provider_error(monkeypatch, built, ssm, caplog):
    built.errors["k1"] = {"DeleteRoleAssignment": _exc("AuthFailure.SecretIdNotFound")}
    provider = _provider(monkeypatch)
    provider._get_org_client()
    ssm.error = RuntimeError("throttled")
    with caplog.at_level(logging.WARNING):
        result = _revoke(provider)
    assert result["success"] is False
    assert result["error_code"] == "AuthFailure.SecretIdNotFound"
    assert "outcome=read_failed" in caplog.text
    assert "throttled" not in caplog.text
