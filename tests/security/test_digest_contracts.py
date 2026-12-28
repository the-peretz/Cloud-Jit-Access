"""Compatibility checks for stored verifiers, policy provenance and signed request fields."""

import base64
import hashlib
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial

import pytest
from src.api import keys
from src.api.oauth import tokens as oauth
from src.api.scim.tokens import generate_scim_token
from src.security.policy_authority import document_digest
from src.security.web_ingress import WebIdentity, bind_request


def _check_record(secret: str, hashed_secret: str, salt: str) -> None:
    assert len(base64.urlsafe_b64decode(secret + "=")) == 32
    assert len(bytes.fromhex(salt)) == 16
    expected = hashlib.sha256(bytes.fromhex(salt) + secret.encode("utf-8")).hexdigest()
    assert hashed_secret == expected
    assert keys.verify_secret(secret, salt, expected)
    assert not keys.verify_secret(secret + "x", salt, expected)


@pytest.mark.parametrize(
    "mint",
    [
        keys.generate_key,
        partial(oauth.generate_credential, oauth.ACCESS_PREFIX),
        partial(oauth.generate_credential, oauth.REFRESH_PREFIX),
        generate_scim_token,
    ],
    ids=["api-key", "oauth-access", "oauth-refresh", "scim"],
)
def test_minted_credentials_match_stored_verifier(mint):
    credential = mint()
    _check_record(credential.secret, credential.hashed_secret, credential.salt)


def test_oauth_authorization_code_matches_stored_verifier():
    _check_record(*oauth.generate_authorization_code())


def test_policy_identity_survives_key_reordering_and_storage_numbers():
    expected = hashlib.sha256(b'{"limits":[4,1.5],"role":"reader"}').hexdigest()
    assert document_digest({"role": "reader", "limits": [4, 1.5]}) == expected
    assert document_digest({"limits": [Decimal("4"), Decimal("1.5")], "role": "reader"}) == expected
    assert document_digest({"limits": [4, 1.5], "role": "writer"}) != expected


def test_request_binding_preserves_body_spacing_and_raw_query_encoding():
    identity = WebIdentity(
        email="reader@example.org",
        session_id="session",
        client_id="client",
        actor_type="oauth_user",
        is_admin=False,
        first_party=True,
        agent_context=False,
        scopes=("access:read",),
    )
    body = b'{ "role": "reader" }\n'
    query = "tag=a%20b&tag=a+b"
    event = {
        "requestContext": {"http": {"method": "POST", "path": "/v1/requests"}},
        "rawPath": "/v1/requests",
        "rawQueryString": query,
        "body": base64.b64encode(body).decode("ascii"),
        "isBase64Encoded": True,
    }
    assertion = bind_request(identity, event, now=datetime(2026, 1, 1, tzinfo=UTC))
    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()
    assert assertion.query_sha256 == hashlib.sha256(query.encode("utf-8")).hexdigest()
