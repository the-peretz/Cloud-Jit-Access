"""The SCIM credential is bound to the /scim/* path space, both directions.

NOTE on the status assertions: ``src.api.errors.ApiError`` carries ``.status``,
not ``.status_code`` (see its ``__init__``). The plan's draft of this file probed
``status_code``, which would read ``None`` on a *correct* implementation and so
could never fail for the right reason. The attribute name is corrected here; the
asserted values (401 / 403) are exactly the plan's.
"""

from unittest.mock import Mock, patch

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from src.api.auth import PrincipalMiddleware
from src.api.errors import install_exception_handlers
from src.api.principal import ApiPrincipal
from src.api.scim.auth import (
    SCIM_PATH_PREFIX,
    enforce_path_binding,
    is_scim_path,
    principal_from_scim_token_record,
    require_scim_principal,
)
from src.api.scim.errors import install_scim_exception_handlers

SCIM_RECORD = {"token_id": "aaaabbbbccccdddd", "revoked": False}
SCIM_TOKEN = "scim_aaaabbbbccccdddd_the-secret"
V1_KEY = "cab_aaaabbbbccccdddd_the-secret"
V1_KEY_RECORD = {
    "key_id": "aaaabbbbccccdddd",
    "owner_email": "agent@acme.example",
    "scopes": ["requests:read"],
}


@pytest.fixture
def client():
    app = FastAPI()
    app.add_middleware(PrincipalMiddleware)
    # Mirror create_app: without these a route/dependency-raised ApiError would
    # surface as a bare 500 and mask what the guard actually decided.
    install_exception_handlers(app)
    install_scim_exception_handlers(app)

    @app.get("/scim/v2/Users")
    def scim_users(principal=Depends(require_scim_principal)):
        return {"actor": principal.actor, "actor_type": principal.actor_type}

    @app.get("/v1/accounts")
    def v1_accounts():
        return {"ok": True}

    return TestClient(app)


class TestPrincipalShape:
    def test_scim_principal_has_no_scopes_and_is_not_admin(self):
        principal = principal_from_scim_token_record(SCIM_RECORD)
        assert principal.actor == "scim-aaaabbbbccccdddd"
        assert principal.actor_type == "scim"
        assert principal.scopes == frozenset()
        assert principal.is_admin is False

    def test_scim_principal_holds_no_v1_scope(self):
        """Even if a future route asks has_scope, the answer is always no."""
        principal = principal_from_scim_token_record(SCIM_RECORD)
        for scope in ("requests:read", "requests:create", "approvals:write", "audit:read"):
            assert principal.has_scope(scope) is False


class TestIsScimPath:
    @pytest.mark.parametrize(
        "path,expected",
        [
            ("/scim/v2/Users", True),
            ("/scim/v2/Groups/abc", True),
            ("/scim/", True),
            ("/v1/accounts", False),
            ("/scimulator/v2/Users", False),  # prefix, not substring
            ("/x/scim/v2/Users", False),  # must be at the start
            ("/scim", False),  # no trailing slash: not a resource path
            ("", False),
        ],
    )
    def test_prefix_match_is_anchored(self, path, expected):
        assert is_scim_path(path) is expected

    def test_the_prefix_constant_is_anchored_and_slash_terminated(self):
        assert SCIM_PATH_PREFIX == "/scim/"


class TestEnforcePathBinding:
    def test_scim_principal_on_a_scim_path_is_allowed(self):
        enforce_path_binding(principal_from_scim_token_record(SCIM_RECORD), "/scim/v2/Users")

    def test_scim_principal_on_a_v1_path_is_forbidden(self):
        principal = principal_from_scim_token_record(SCIM_RECORD)
        with pytest.raises(Exception) as excinfo:
            enforce_path_binding(principal, "/v1/accounts")
        assert getattr(excinfo.value, "status", None) == 403

    def test_a_v1_key_principal_on_a_scim_path_is_unauthorized(self):
        principal = ApiPrincipal("k", "api_key", "a@acme.example", frozenset({"approvals:write"}), True)
        with pytest.raises(Exception) as excinfo:
            enforce_path_binding(principal, "/scim/v2/Users")
        assert getattr(excinfo.value, "status", None) == 401

    def test_a_human_admin_on_a_scim_path_is_unauthorized(self):
        """Even an admin JWT is not a provisioning credential."""
        principal = ApiPrincipal("admin@acme.example", "user", "admin@acme.example", frozenset(), True)
        with pytest.raises(Exception) as excinfo:
            enforce_path_binding(principal, "/scim/v2/Users")
        assert getattr(excinfo.value, "status", None) == 401

    def test_no_principal_on_a_scim_path_is_unauthorized(self):
        with pytest.raises(Exception) as excinfo:
            enforce_path_binding(None, "/scim/v2/Users")
        assert getattr(excinfo.value, "status", None) == 401


class TestEndToEndThroughMiddleware:
    def test_scim_token_reaches_a_scim_route(self, client):
        with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 200
        assert response.json()["actor_type"] == "scim"

    def test_scim_token_cannot_reach_a_v1_route(self, client):
        """THE constraint. /v1/accounts gates on CurrentPrincipal alone, so a
        scope check would not have caught this -- the path guard does."""
        with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
            response = client.get("/v1/accounts", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 403

    def test_a_v1_api_key_cannot_reach_a_scim_route(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=V1_KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used"),
            patch("src.api.auth.rate_limit.consume_token", return_value=True),
        ):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {V1_KEY}"})
        assert response.status_code == 401

    def test_a_revoked_scim_token_is_unauthorized(self, client):
        with patch("src.api.auth.authenticate_scim_token", return_value=None):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 401

    def test_missing_authorization_on_a_scim_route_is_unauthorized(self, client):
        assert client.get("/scim/v2/Users").status_code == 401

    def test_a_401_on_a_scim_path_uses_the_scim_error_schema(self, client):
        """JumpCloud can only parse a SCIM Error body, never the /v1 envelope.

        The rejection happens in the middleware, which short-circuits before any
        app-level exception handler can run -- so this is served by the
        is_scim_path branch inside dispatch, not by install_scim_exception_handlers.
        """
        with patch("src.api.auth.authenticate_scim_token", return_value=None):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 401
        body = response.json()
        assert body["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
        assert body["status"] == "401"  # RFC 7644 3.12: a STRING
        assert response.headers["content-type"].startswith("application/scim+json")

    def test_a_403_on_a_v1_path_uses_the_v1_envelope(self, client):
        """The mirror of the test above: /v1 callers still get {code, message,
        request_id}, so the SCIM reshaping never leaks outside /scim/*."""
        with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
            response = client.get("/v1/accounts", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 403
        body = response.json()
        assert set(body) == {"code", "message", "request_id"}
        assert body["code"] == "forbidden"
        assert "schemas" not in body

    def test_the_scim_secret_never_appears_in_logs(self, client, caplog):
        import logging

        caplog.set_level(logging.DEBUG)
        with patch("src.api.auth.authenticate_scim_token", return_value=None):
            client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert "the-secret" not in caplog.text
        assert SCIM_TOKEN not in caplog.text

    def test_a_scim_principal_does_not_leak_into_the_next_request(self, client):
        with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
            client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert client.get("/scim/v2/Users").status_code == 401


class TestScimTokenRateLimiting:
    """A leaked scim_ token must not get unlimited-rate directory read/write
    (2026-08-17 audit G4). SCIM routes never depend on ``require_principal``
    (the /v1 dependency that turns ``request.state.rate_limited`` into a
    429), so the enforcement point is ``PrincipalMiddleware.dispatch``
    itself -- the one place every /scim request passes through regardless of
    which route/dependency it hits. Fails OPEN on a limiter fault, unlike the
    anonymous OAuth endpoints: the credential was already verified, so a
    Dynamo blip must not 429 every request."""

    def test_an_exhausted_scim_bucket_gets_a_scim_shaped_429(self, client):
        mock_consume = Mock(return_value=False)
        with (
            patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD),
            patch("src.api.auth.rate_limit.consume_scim_token", mock_consume),
        ):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 429, response.text
        body = response.json()
        assert body["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
        assert body["status"] == "429"
        assert response.headers["content-type"].startswith("application/scim+json")
        # Pins the wiring itself, not just the outcome -- a no-op
        # implementation that never calls consume_scim_token could otherwise
        # satisfy the status/body assertions above by accident.
        assert mock_consume.call_count == 1
        mock_consume.assert_called_once_with(SCIM_RECORD["token_id"])

    def test_a_scim_limiter_fault_fails_open(self, client):
        mock_consume = Mock(side_effect=RuntimeError("dynamo throttled"))
        with (
            patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD),
            patch("src.api.auth.rate_limit.consume_scim_token", mock_consume),
        ):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 200, response.text
        # Without this, a version that never calls consume_scim_token at all
        # would also "fail open" and pass -- this proves the raising call was
        # actually made and swallowed, not skipped.
        assert mock_consume.call_count == 1

    def test_scim_reads_within_budget_are_unaffected(self, client):
        mock_consume = Mock(return_value=True)
        with (
            patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD),
            patch("src.api.auth.rate_limit.consume_scim_token", mock_consume),
        ):
            response = client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"})
        assert response.status_code == 200, response.text
        assert mock_consume.call_count == 1
