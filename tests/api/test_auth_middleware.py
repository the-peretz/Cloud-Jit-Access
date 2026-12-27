"""PrincipalMiddleware: the bearer-key branch bridging src/api/key_store.py's
API keys onto src/api/principal.py's ApiPrincipal ContextVar, alongside the
existing JumpCloud JWT path.

Adapted from the Task 5 brief's sketch to the shipped code:

* The brief's ``authenticate_request(...) -> ApiPrincipal | None`` sketch ends
  with ``return authenticate_jwt(credential)`` -- no such function exists.
  The real JWT path is ``src.api.auth.require_principal(request)``, which
  reads the Authorization header itself and raises ``ApiError`` (401) on
  failure. So the middleware's non-``cab_`` branch calls
  ``auth.require_principal(request)`` (wrapped so a raised ``ApiError`` -- or
  a local-dev bypass returning a JWT ``Principal`` -- never escapes
  ``dispatch``; see that function's own docstring) and bridges the result
  into an ``ApiPrincipal`` via ``_bridge_jwt_principal``.
* Errors are raised as ``src.api.errors.ApiError`` with the codes the rest of
  the API already uses (``"unauthorized"`` / ``"not_authorized"``), not the
  brief's invented ``"forbidden"`` -- ``app.py``'s ``HTTP_EXCEPTION_CODES``
  maps status 403 to ``"not_authorized"`` and ``tests/api/test_auth.py``
  already pins that string for a 403; inventing a second 403 code would
  fork the vocabulary for no reason.
* The test app registers the SAME exception handlers ``create_app()`` does
  (``install_exception_handlers``) instead of relying on FastAPI defaults, so
  a raised ``ApiError`` actually gets the real ``{code, message, request_id}``
  envelope rather than FastAPI's bare ``{"detail": ...}``.
"""

import logging
from unittest.mock import patch

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from src.api.auth import PrincipalMiddleware
from src.api.errors import install_exception_handlers
from src.api.principal import get_principal
from src.api.scopes import require_scope

KEY_RECORD = {
    "key_id": "abcdef0123456789",
    "owner_email": "agent@acme.example",
    "scopes": ["requests:create", "requests:read"],
}
VALID = "cab_abcdef0123456789_secret-value"


@pytest.fixture
def client():
    app = FastAPI()
    install_exception_handlers(app)
    app.add_middleware(PrincipalMiddleware)

    @app.get("/whoami")
    def whoami(_=Depends(require_scope("requests:read"))):
        principal = get_principal()
        return {
            "actor": principal.actor,
            "actor_type": principal.actor_type,
            "email": principal.email,
        }

    @app.post("/approve")
    def approve(_=Depends(require_scope("approvals:write"))):
        return {"ok": True}

    @app.get("/open")
    def open_route():
        return {"ok": True}

    return TestClient(app, raise_server_exceptions=False)


class TestBearerKeyAuthentication:
    def test_valid_key_populates_the_principal(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.get("/whoami", headers={"Authorization": f"Bearer {VALID}"})
        assert response.status_code == 200
        assert response.json() == {
            "actor": "abcdef0123456789",
            "actor_type": "api_key",
            "email": "agent@acme.example",
        }

    def test_invalid_key_is_401_with_structured_error(self, client):
        with patch("src.api.auth.key_store.authenticate", return_value=None):
            response = client.get("/whoami", headers={"Authorization": "Bearer cab_0000000000000000_x"})
        assert response.status_code == 401
        body = response.json()
        assert body["code"] == "unauthorized"
        assert "request_id" in body

    def test_missing_authorization_on_a_scoped_route_is_401(self, client):
        response = client.get("/whoami")
        assert response.status_code == 401

    def test_open_route_never_requires_a_principal(self, client):
        """A route with no require_scope dependency stays reachable with no
        Authorization header at all -- the middleware itself never rejects."""
        response = client.get("/open")
        assert response.status_code == 200

    def test_last_used_is_touched_once_per_request(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used") as mock_touch,
        ):
            client.get("/whoami", headers={"Authorization": f"Bearer {VALID}"})
        mock_touch.assert_called_once_with("abcdef0123456789")

    def test_touch_failure_never_breaks_the_request(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used", side_effect=RuntimeError("dynamo down")),
        ):
            response = client.get("/whoami", headers={"Authorization": f"Bearer {VALID}"})
        assert response.status_code == 200

    def test_secret_never_appears_in_logs(self, client, caplog):
        caplog.set_level(logging.DEBUG)
        with patch("src.api.auth.key_store.authenticate", return_value=None):
            client.get("/whoami", headers={"Authorization": f"Bearer {VALID}"})
        assert "secret-value" not in caplog.text
        assert VALID not in caplog.text

    def test_principal_does_not_leak_between_requests(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            client.get("/whoami", headers={"Authorization": f"Bearer {VALID}"})
        with patch("src.api.auth.key_store.authenticate", return_value=None):
            assert client.get("/whoami").status_code == 401

    def test_non_bearer_or_non_key_credential_falls_through_to_jwt_and_401s(self, client):
        """A malformed/garbage bearer credential that isn't a cab_ key still
        reaches the JWT path and fails there -- never a bare 500."""
        response = client.get("/whoami", headers={"Authorization": "Bearer not-a-real-jwt"})
        assert response.status_code == 401
        assert response.json()["code"] == "unauthorized"

    def test_key_store_fault_is_structured_401_not_a_bare_500(self, client, caplog):
        """Reviewer-flagged asymmetry: the JWT branch always caught Exception,
        but the key branch's key_store.authenticate(...) call was unwrapped --
        a Dynamo throttle/timeout inside get_api_key would escape dispatch as
        a bare 500, bypassing the structured error envelope entirely, since
        PrincipalMiddleware sits outside ExceptionMiddleware. Fail closed:
        a storage fault during key lookup must resolve to no principal, which
        downstream require_principal/require_scope then turns into the
        existing structured 401."""
        caplog.set_level(logging.DEBUG)
        with patch(
            "src.api.auth.key_store.authenticate",
            side_effect=RuntimeError("dynamo throttled"),
        ):
            response = client.get("/whoami", headers={"Authorization": f"Bearer {VALID}"})
        assert response.status_code == 401
        body = response.json()
        assert body["code"] == "unauthorized"
        assert "request_id" in body
        # No credential material, and no raw exception text, in the logs.
        assert "secret-value" not in caplog.text
        assert VALID not in caplog.text
        assert "dynamo throttled" not in caplog.text

    def test_leading_whitespace_before_bearer_credential_still_authenticates(self, client):
        """Minor found in review: the casefold guard checks the STRIPPED
        header (`authorization.strip().casefold().startswith("bearer ")`) but
        the split used to be applied to the UNSTRIPPED string -- a header like
        " Bearer cab_..." (leading space) would pass the guard, then split on
        the raw string and produce a credential still carrying a stray leading
        space, which never matches API_KEY_PREFIX and silently 401s a valid
        key. Both split and the guard now operate on the stripped string."""
        with (
            patch("src.api.auth.key_store.authenticate", return_value=KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.get("/whoami", headers={"Authorization": f" Bearer {VALID}"})
        assert response.status_code == 200


class TestScopeEnforcement:
    def test_key_without_the_scope_is_403(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.post("/approve", headers={"Authorization": f"Bearer {VALID}"})
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_key_with_the_scope_is_allowed(self, client):
        record = dict(KEY_RECORD, scopes=["approvals:write"])
        with (
            patch("src.api.auth.key_store.authenticate", return_value=record),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.post("/approve", headers={"Authorization": f"Bearer {VALID}"})
        assert response.status_code == 200
