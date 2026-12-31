"""The boundary classifies OAuth clients: the client id rides on the identity
and AGENT_OAUTH_CLIENT_IDS (now wired on the boundary) marks agent tokens."""

from __future__ import annotations

import base64
import hashlib
from unittest.mock import patch

from fastapi.testclient import TestClient

from src.api.oauth import store
from src.security import oauth_boundary, web_ingress

CLIENT_ID = "conn-1"
REDIRECT = "https://connector.example.test/callback"
BASE = "https://api.test/Prod"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
FLOW = {
    "flow_id": "flow-1",
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT,
    "code_challenge": CHALLENGE,
    "client_state": "s",
    "email": "person@example.test",
    "resource": f"{BASE}/mcp",
    "code_used": True,
}


class _Authority:
    def admin_emails(self):
        return []


def _exchange_and_authenticate(monkeypatch):
    rows: list[dict] = []
    monkeypatch.setattr(store._oauth_core, "put_oauth_token_record", rows.append)
    monkeypatch.setattr(
        "src.api.oauth.config.get_config_value",
        lambda key, **kwargs: {"api_base_url": BASE}.get(key),
    )
    monkeypatch.setattr(web_ingress, "_policy_authority", lambda: _Authority())
    monkeypatch.setattr("src.api.routers.oauth.sign_in_closed", lambda **kwargs: False)
    registered = {"client_id": CLIENT_ID, "redirect_uris": [REDIRECT], "client_name": "Connector"}
    with (
        patch("src.api.routers.oauth.consume_oauth_token", return_value=True),
        patch("src.api.routers.oauth.get_client", return_value=registered),
        patch("src.api.routers.oauth.consume_flow_code", return_value=dict(FLOW)),
        TestClient(oauth_boundary.create_oauth_app()) as client,
    ):
        response = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": "flow-1.our-auth-code",
                "redirect_uri": REDIRECT,
                "client_id": CLIENT_ID,
                "code_verifier": VERIFIER,
            },
        )
    assert response.status_code == 200, response.text
    access = next(row for row in rows if row["kind"] == "access")
    monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", lambda credential: access)
    monkeypatch.setattr("src.api.oauth.rate_limit.consume_oauth_token", lambda *a, **k: True)
    identity = web_ingress.authenticate_human(response.json()["access_token"])
    assert isinstance(identity, web_ingress.WebIdentity)
    return identity


def test_a_token_issued_by_the_boundary_for_a_listed_agent_client_is_agent_marked(monkeypatch):
    monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", CLIENT_ID)
    identity = _exchange_and_authenticate(monkeypatch)
    assert identity.agent_context is True
    assert identity.client_id == CLIENT_ID


def test_an_unlisted_client_is_not_agent_marked_but_keeps_its_client_id(monkeypatch):
    monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)
    identity = _exchange_and_authenticate(monkeypatch)
    assert identity.agent_context is False
    assert identity.client_id == CLIENT_ID
