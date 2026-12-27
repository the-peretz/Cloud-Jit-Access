"""Exercise a synthetic OIDC issuer without live identity or AWS services."""

import time
from unittest.mock import Mock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.api import auth
from src.api.oauth import config, jumpcloud

PROVIDER = {
    "issuer": "https://id.example.org/tenant/",
    "client_id": "broker",
    "authorization_endpoint": "https://login.example.org/authorize",
    "token_endpoint": "https://id.example.org/tenant/token",
    "jwks_uri": "https://id.example.org/tenant/keys",
}


@pytest.fixture
def settings(monkeypatch):
    values = {
        "oidc_broker": PROVIDER.copy(),
        "jumpcloud_broker_client_id": "legacy",
        "jumpcloud_issuer": "https://legacy.example.org",
        "jumpcloud_jwks_url": "https://legacy.example.org/keys",
    }
    monkeypatch.setattr(config, "get_config_value", values.get)
    return values["oidc_broker"]


def test_provider_selection_and_secret_isolation(settings, monkeypatch):
    secret = Mock(return_value="synthetic-secret")
    monkeypatch.setattr(config, "_get_ssm_secret", secret)
    public = config.get_broker_public_config()
    secret.assert_not_called()
    assert "client_secret" not in public
    assert public["issuer"] == PROVIDER["issuer"]
    assert public["client_id"] == PROVIDER["client_id"]
    assert public["authorization_endpoint"] == PROVIDER["authorization_endpoint"]
    assert public["token_endpoint"] == PROVIDER["token_endpoint"]
    assert public["jwks_url"] == PROVIDER["jwks_uri"]
    assert public["email_claim"] == "email"
    assert public["email_verified_claim"] == "email_verified"
    assert config.get_broker_config() == {**public, "client_secret": "synthetic-secret"}
    secret.assert_called_once_with("SSM_OIDC_BROKER_CLIENT_SECRET", "OIDC_BROKER_CLIENT_SECRET")


@pytest.mark.parametrize(
    "invalid",
    [
        {"issuer": ""},
        {"client_id": None},
        {"jwks_uri": "http://id.example.org/keys"},
        {"authorization_endpoint": "https://login.example.org/?scope=other"},
        {"token_endpoint": "https://user@id.example.org/token"},
        {"email_verified_claim": False},
    ],
)
def test_invalid_provider_cannot_fall_back_to_legacy(settings, monkeypatch, invalid):
    settings.update(invalid)
    secret = Mock()
    monkeypatch.setattr(config, "_get_ssm_secret", secret)
    with pytest.raises(config.ApiError):
        config.get_broker_config()
    secret.assert_not_called()


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.parametrize(
    "overrides, expected",
    [
        ({}, "alice@example.org"),
        ({"confirmed": "true"}, None),
        ({"confirmed": 1}, None),
        ({"confirmed": False}, None),
        ({"mail": None}, None),
        ({"nonce": "other"}, None),
        ({"aud": "other"}, None),
        ({"iss": PROVIDER["issuer"].rstrip("/")}, None),
        ({"exp": 1}, None),
    ],
)
def test_mapped_claims_still_require_verified_identity(settings, monkeypatch, signing_key, overrides, expected):
    settings.update(email_claim="mail", email_verified_claim="confirmed")
    broker = config.get_broker_public_config()
    resolve = Mock(return_value=signing_key.public_key())
    monkeypatch.setattr(auth, "_resolve_signing_key", resolve)
    claims = {
        "iss": PROVIDER["issuer"],
        "aud": PROVIDER["client_id"],
        "sub": "synthetic-user",
        "nonce": "flow",
        "iat": int(time.time()),
        "exp": int(time.time()) + 300,
        "mail": " Alice@Example.org ",
        "confirmed": True,
        "email": "other@example.org",
        "email_verified": True,
        **overrides,
    }
    token = jwt.encode(claims, signing_key, algorithm="RS256")
    assert jumpcloud.verify_id_token(token, broker=broker, nonce="flow") == expected
    resolve.assert_called_once_with(token, PROVIDER["jwks_uri"])
