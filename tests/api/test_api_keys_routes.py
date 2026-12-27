"""Admin API-key management routes: GET/POST /v1/api-keys, DELETE /v1/api-keys/{key_id}.

Security properties under test (Task 7 brief + critical context from earlier
tasks):

* The plaintext key is present exactly once, in the POST response, and never
  reappears in a subsequent GET.
* GET never leaks ``hashed_secret``/``salt``.
* An unknown scope surfaces as a structured ``400 {"code": "invalid_scope"}``.
* **HUMAN-ONLY IS LOAD-BEARING.** An ``api_key`` principal must be rejected
  (403) on ALL THREE routes BEFORE any scope/admin check -- even a principal
  holding ``approvals:write`` (which makes ``is_admin`` True and would
  otherwise sail through ``require_admin``). This is privilege containment:
  a key must never be able to mint or revoke keys, regardless of its scopes.
  Proven the same way ``test_scope_matrix.py``'s end-to-end class proves real
  enforcement: a real ``cab_...`` credential through the real
  ``PrincipalMiddleware``, not a hand-rolled ContextVar fixture (which the
  middleware would silently overwrite on every request -- see its own
  ``dispatch``).
* A non-admin human is 403 on all three (via ``require_admin`` unchanged).
* DELETE is 204 on first call, 404 on unknown/already-revoked.
* Every mutation threads ``created_by``/``revoked_by`` as the ADMIN's email.
"""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app

APPROVALS_KEY_RECORD = {
    "key_id": "e" * 16,
    "owner_email": "bot@acme.example",
    "scopes": ["approvals:write"],  # is_admin=True via principal_from_key_record
}
APPROVALS_KEY_CREDENTIAL = f"cab_{'e' * 16}_secret"


@pytest.fixture
def real_client():
    """A TestClient over the REAL app, for exercising the real
    PrincipalMiddleware with a real cab_... credential (the api_key-principal
    cases). ``raise_server_exceptions=False`` mirrors test_scope_matrix.py so
    an unexpected 500 surfaces as a response, not a raised exception."""
    return TestClient(create_app(), raise_server_exceptions=False)


def _as_api_key(monkeypatch):
    """Wire the real middleware to authenticate APPROVALS_KEY_RECORD, exactly
    like test_scope_matrix.py's end-to-end class. This is the airtight proof:
    require_admin genuinely ACCEPTS this principal (is_admin=True), so a 403
    here can only come from the explicit actor_type rejection."""
    monkeypatch.setattr("src.api.auth.key_store.authenticate", lambda credential: APPROVALS_KEY_RECORD)
    monkeypatch.setattr("src.api.auth.key_store.touch_last_used", lambda *a, **k: True)
    return {"Authorization": f"Bearer {APPROVALS_KEY_CREDENTIAL}"}


class TestCreate:
    def test_returns_the_secret_exactly_once(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
        with patch(
            "src.api.routers.api_keys.key_store.create_api_key",
            return_value=(
                {
                    "key_id": "abc",
                    "owner_email": "a@acme.example",
                    "scopes": ["requests:create"],
                    "created_at": "2026-08-08T00:00:00+00:00",
                    "revoked": False,
                },
                "cab_abc_thesecret",
            ),
        ) as mock_create:
            response = client.post(
                "/v1/api-keys",
                json={"owner_email": "a@acme.example", "scopes": ["requests:create"]},
            )
        assert response.status_code == 201
        body = response.json()
        assert body["api_key"] == "cab_abc_thesecret"
        assert body["key_id"] == "abc"
        assert body["owner_email"] == "a@acme.example"
        assert body["scopes"] == ["requests:create"]
        mock_create.assert_called_once_with("a@acme.example", ["requests:create"], created_by="admin@acme.example")

    def test_a_subsequent_list_does_not_contain_the_secret(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
        with patch(
            "src.api.routers.api_keys.key_store.create_api_key",
            return_value=(
                {
                    "key_id": "abc",
                    "owner_email": "a@acme.example",
                    "scopes": ["requests:create"],
                    "created_at": "2026-08-08T00:00:00+00:00",
                    "revoked": False,
                },
                "cab_abc_thesecret",
            ),
        ):
            create_response = client.post(
                "/v1/api-keys",
                json={"owner_email": "a@acme.example", "scopes": ["requests:create"]},
            )
        assert create_response.status_code == 201

        with patch(
            "src.api.routers.api_keys.key_store.list_api_keys",
            return_value=[
                {
                    "key_id": "abc",
                    "owner_email": "a@acme.example",
                    "scopes": ["requests:create"],
                    "created_at": "2026-08-08T00:00:00+00:00",
                    "last_used": None,
                    "revoked": False,
                }
            ],
        ):
            list_response = client.get("/v1/api-keys")
        assert list_response.status_code == 200
        assert "cab_abc_thesecret" not in list_response.text

    def test_list_never_contains_the_secret(self, make_client):
        """Poison the fixture with fields key_store's own _public() would
        never actually emit -- if the route ever serialized a raw record
        verbatim instead of going through ApiKeyListResponse's declared
        field set, this is what would catch it. A clean fixture (no secret
        fields to begin with) would make this assertion pass vacuously."""
        client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
        with patch(
            "src.api.routers.api_keys.key_store.list_api_keys",
            return_value=[
                {
                    "key_id": "abc",
                    "owner_email": "a@acme.example",
                    "scopes": ["requests:create"],
                    "created_at": "x",
                    "last_used": None,
                    "revoked": False,
                    # deliberately poisoned: key_store._public() would never
                    # emit these, so this pins the response_model filter.
                    "api_key": "cab_abc_thesecret",
                    "hashed_secret": "deadbeef",
                    "salt": "cafe",
                }
            ],
        ):
            response = client.get("/v1/api-keys")
        assert response.status_code == 200
        assert "cab_abc_thesecret" not in response.text
        assert "deadbeef" not in response.text
        assert "cafe" not in response.text
        assert "hashed_secret" not in response.text
        assert '"api_key"' not in response.text

    def test_invalid_scope_is_400(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
        with patch(
            "src.api.routers.api_keys.key_store.create_api_key",
            side_effect=ValueError("unknown scope(s): root"),
        ):
            response = client.post(
                "/v1/api-keys",
                json={"owner_email": "a@acme.example", "scopes": ["root"]},
            )
        assert response.status_code == 400
        body = response.json()
        assert body["code"] == "invalid_scope"
        assert "request_id" in body

    def test_non_admin_first_party_console_user_is_403_on_list(self, make_client):
        """Narrowed from the JWT era: since the 2026-08-14 deletion a human is
        an ``oauth_user`` token, not ``actor_type == "user"`` (which no longer
        exists at runtime here at all -- see test_auth.py's
        TestActorTypeUserIsGoneFromTheApiLayer). This pins the STRONGEST
        remaining reading of "a non-admin human is refused": a first-party
        console caller that fails only the ``is_admin`` check, so the 403
        proves that check still runs rather than merely proving actor_type is
        rejected (which every non-oauth_user caller gets regardless)."""
        client = make_client(email="u@acme.example", is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.get("/v1/api-keys")
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_non_admin_first_party_console_user_is_403_on_create(self, make_client):
        client = make_client(email="u@acme.example", is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.post(
            "/v1/api-keys",
            json={"owner_email": "a@acme.example", "scopes": ["requests:read"]},
        )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_unauthenticated_is_401_on_list(self, make_client):
        client = make_client(unauthenticated=True)
        response = client.get("/v1/api-keys")
        assert response.status_code == 401


class TestApiKeyPrincipalRejection:
    """The privilege-containment guarantee: an approvals:write-scoped API key
    (is_admin=True) must be rejected on ALL THREE routes, before any scope or
    admin check would otherwise let it through."""

    def test_api_key_principal_cannot_list_keys(self, real_client, monkeypatch):
        headers = _as_api_key(monkeypatch)
        response = real_client.get("/v1/api-keys", headers=headers)
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_api_key_principal_cannot_mint_keys(self, real_client, monkeypatch):
        headers = _as_api_key(monkeypatch)
        with patch("src.api.routers.api_keys.key_store.create_api_key") as mock_create:
            response = real_client.post(
                "/v1/api-keys",
                json={"owner_email": "a@acme.example", "scopes": ["requests:read"]},
                headers=headers,
            )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"
        mock_create.assert_not_called()

    def test_api_key_principal_cannot_revoke_keys(self, real_client, monkeypatch):
        headers = _as_api_key(monkeypatch)
        with patch("src.api.routers.api_keys.key_store.revoke_api_key") as mock_revoke:
            response = real_client.delete("/v1/api-keys/abc", headers=headers)
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"
        mock_revoke.assert_not_called()


OAUTH_ADMIN_RECORD = {
    "token_id": "f" * 16,
    "kind": "access",
    "email": "oauth-admin@acme.example",
    "client_id": "mcpc_" + "f" * 32,
    "session_id": "sess-oauth-admin",
}
OAUTH_ADMIN_CREDENTIAL = f"mat_{'f' * 16}_secret"


def _as_oauth_admin(monkeypatch, client):
    """Authenticate ``client`` as this human, the way production now does.

    Rewired for the 2026-09-05 web-boundary split: the general API has no
    branch that reads a human bearer, so the former ``Authorization`` header
    would authenticate nobody. The identity still comes from the SAME record
    through the SAME principal factory -- only the transport changed.

    Still returns a headers dict (empty) so call sites keep their shape.
    """
    from tests.support.web_assertions import authenticate_as_oauth_human

    return authenticate_as_oauth_human(
        monkeypatch, client, OAUTH_ADMIN_RECORD, admin_emails=["oauth-admin@acme.example"]
    )


class TestOauthUserPrincipalRejection:
    """Sibling of TestApiKeyPrincipalRejection above, for the 2026-08-13 MCP
    OAuth widening of _principal_from_api_key_context: an oauth_user's
    is_admin is ALSO computed independently of this route's own containment
    check (live from the admin allowlist, not from any scope this route
    grants), so it must be rejected here on the same actor_type != "user"
    ground an api_key is -- an ALLOWLIST, not a denylist naming only
    "api_key", is what closes this for every non-human actor type at once."""

    def test_oauth_admin_principal_cannot_list_keys(self, real_client, monkeypatch):
        headers = _as_oauth_admin(monkeypatch, real_client)
        response = real_client.get("/v1/api-keys", headers=headers)
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_oauth_admin_principal_cannot_mint_keys(self, real_client, monkeypatch):
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.api_keys.key_store.create_api_key") as mock_create:
            response = real_client.post(
                "/v1/api-keys",
                json={"owner_email": "a@acme.example", "scopes": ["audit:read"]},
                headers=headers,
            )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"
        mock_create.assert_not_called()

    def test_oauth_admin_principal_cannot_revoke_keys(self, real_client, monkeypatch):
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.api_keys.key_store.revoke_api_key") as mock_revoke:
            response = real_client.delete("/v1/api-keys/abc", headers=headers)
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"
        mock_revoke.assert_not_called()


class TestRevoke:
    def test_revoke_returns_204(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
        with patch("src.api.routers.api_keys.key_store.revoke_api_key", return_value=True) as mock:
            response = client.delete("/v1/api-keys/abc")
        assert response.status_code == 204
        assert response.text == ""
        mock.assert_called_once_with("abc", revoked_by="admin@acme.example")

    def test_revoking_unknown_key_is_404(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
        with patch("src.api.routers.api_keys.key_store.revoke_api_key", return_value=False):
            response = client.delete("/v1/api-keys/abc")
        assert response.status_code == 404
        assert response.json()["code"] == "not_found"

    def test_non_admin_first_party_console_user_is_403_on_revoke(self, make_client):
        """See test_non_admin_first_party_console_user_is_403_on_list's
        docstring: narrowed to a first-party oauth_user so the 403 proves the
        is_admin check runs, not merely that a non-oauth_user actor_type is
        rejected."""
        client = make_client(email="u@acme.example", is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.delete("/v1/api-keys/abc")
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"
