"""Offline identity administration through the real boundary and simulated SSM."""

import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
from moto import mock_aws

from src import app_identity_boundary as boundary
from src.api.oauth import config, jumpcloud
from src.security import identity_console as ic, web_ingress

ISSUER = "https://id.example.org"
EMAIL = "admin@example.org"


@pytest.fixture
def setup(monkeypatch):
    monkeypatch.setenv("CONSOLE_OIDC_ISSUERS", json.dumps({ISSUER: []}))
    monkeypatch.setenv("CONSOLE_OIDC_PATH", "/test/oidc")
    monkeypatch.setattr(config, "get_api_base_url", lambda: "https://api.example.org")
    monkeypatch.setattr(
        config, "_baseline_public_config", lambda: {"client_id": "bootstrap", "issuer": "https://old.example.org"}
    )
    admin = SimpleNamespace(actor_type="oauth_user", first_party=True, is_admin=True, agent_context=False, email=EMAIL)
    monkeypatch.setattr(web_ingress, "authenticate_human", lambda bearer: admin)
    monkeypatch.setattr(boundary, "_forward_web", lambda *args: pytest.fail("identity request was forwarded"))
    monkeypatch.setattr(ic.audit, "emit", lambda *args, **kw: None)
    monkeypatch.setattr(
        ic,
        "_discover",
        lambda issuer: {
            "issuer": issuer,
            "authorization_endpoint": issuer + "/authorize",
            "token_endpoint": issuer + "/token",
            "jwks_uri": issuer + "/keys",
        },
    )
    with mock_aws():
        yield admin


def call(path="", body=None, bearer="mat_test"):
    response = boundary.handle_web_request(
        {
            "requestContext": {"http": {"method": "POST" if body is not None else "GET"}},
            "headers": {"authorization": "Bearer " + bearer},
            "rawPath": ic.ROOT + path,
            "body": json.dumps(body or {}),
        }
    )
    assert "synthetic-client-value" not in response["body"]
    return response["statusCode"], json.loads(response["body"])


def start():
    status, result = call("/test", {"issuer": ISSUER, "client_id": "demo", "client_secret": "synthetic-client-value"})
    assert status == 200
    params = parse_qs(urlsplit(result["url"]).query)
    return params["state"][0], result["revision"]


@pytest.mark.parametrize(
    "field,value", [("actor_type", "api_key"), ("first_party", False), ("is_admin", False), ("agent_context", True)]
)
def test_admin_only(setup, field, value):
    setattr(setup, field, value)
    assert call()[0] == call("/directory")[0] == call("/test", {})[0] == 403


@pytest.mark.parametrize("token", ["cab_test", "scim_test", ""])
def test_never_forward(setup, token):
    assert call("/test", {}, token)[0] == 403


def test_terraform_mode_and_invalid_metadata(setup, monkeypatch):
    monkeypatch.setenv("CONSOLE_OIDC_ISSUERS", "{}")
    assert call()[1]["issuers"] == []
    assert call("/test", {})[0] == 403
    monkeypatch.setenv("CONSOLE_OIDC_ISSUERS", json.dumps({ISSUER: []}))
    assert (
        call(
            "/test",
            {"issuer": "https://other.example.org", "client_id": "demo", "client_secret": "synthetic-client-value"},
        )[0]
        == 400
    )
    with pytest.raises(ValueError):
        ic._validate({"issuer": ISSUER, "authorization_endpoint": "https://other.example.org/authorize"})


def test_verify_activate_and_recover(setup, monkeypatch):
    state, version = start()
    assert config.get_broker_public_config()["client_id"] == "bootstrap"
    assert boto3.client("ssm").get_parameter(Name="/test/oidc/pending")["Parameter"]["Type"] == "SecureString"
    change = {"revision": version, "current": None}
    assert call("/activate", change)[0] == 409
    monkeypatch.setattr(jumpcloud, "exchange_code", lambda *args, **kw: {"id_token": "sample"})
    monkeypatch.setattr(jumpcloud, "verify_id_token", lambda *args, **kw: "someone@example.org")
    assert not ic.finish_test(state, "sample")
    monkeypatch.setattr(jumpcloud, "verify_id_token", lambda *args, **kw: EMAIL)
    assert not ic.finish_test("setup.wrong", "sample")
    assert ic.finish_test(state, "sample")
    assert not ic.finish_test(state, "sample")
    setup.email = "other@example.org"
    assert call()[1]["pending"] is None
    assert call("/activate", change)[0] == 409
    setup.email = EMAIL
    assert call()[1]["pending"]["verified"]
    assert call("/activate", change)[0] == 200
    assert call("/activate", change)[0] == 409
    assert call()[1]["issuer"] == ISSUER
    assert "client_secret" not in config.get_broker_public_config()
    assert config.get_broker_config()["client_secret"] == "synthetic-client-value"
    assert call("/reset", {"current": version, "confirm": "RESTORE"})[0] == 200
    assert call()[1]["client_id"] == "bootstrap"
    assert call("/activate", change)[0] == 409


def test_expired_and_replaced_setup(setup):
    old, _ = start()
    state, _ = start()
    assert not ic.finish_test(old, "code")
    ic._save("pending", {**ic._read("pending"), "expires": 1})
    assert not ic.finish_test(state, "code")
    assert call()[1]["pending"] is None


def test_directory_projects_only_display_fields(setup, monkeypatch):
    from src.core import scim_store

    monkeypatch.setattr(
        scim_store,
        "list_user_records",
        lambda: [{"scim_id": "1", "email": EMAIL, "active": True, "unrelated": "private"}],
    )
    monkeypatch.setattr(
        scim_store, "list_group_records", lambda: [{"scim_id": "2", "display_name": "Example", "member_ids": ["1"]}]
    )
    status, data = call("/directory")
    assert status == 200
    assert data == {
        "users": [{"id": "1", "email": EMAIL, "active": True, "name": None}],
        "groups": [{"id": "2", "name": "Example", "members": ["1"]}],
    }


def test_discovery_limits_issuer_and_supported_metadata(monkeypatch):
    from io import BytesIO
    from unittest.mock import Mock

    monkeypatch.setenv("CONSOLE_OIDC_ISSUERS", json.dumps({ISSUER: []}))
    opener = Mock()
    monkeypatch.setattr(ic.urllib.request, "build_opener", lambda *a: opener)
    with pytest.raises(ValueError):
        ic._discover("https://unknown.example.org")
    opener.open.assert_not_called()
    doc = {"issuer": ISSUER, "id_token_signing_alg_values_supported": ["RS256"]}
    opener.open.return_value = BytesIO(json.dumps(doc).encode())
    assert ic._discover(ISSUER) == doc
    opener.open.assert_called_once_with(ISSUER + "/.well-known/openid-configuration", timeout=5)
    for change in (
        {"issuer": "https://other.example.org"},
        {"id_token_signing_alg_values_supported": []},
        {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
    ):
        opener.open.return_value = BytesIO(json.dumps({**doc, **change}).encode())
        with pytest.raises(ValueError):
            ic._discover(ISSUER)
