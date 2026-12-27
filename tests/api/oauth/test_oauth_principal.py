from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api import auth
from src.api.app import create_app
from src.api.principal import (
    ADMIN_SCOPE,
    OAUTH_ACTOR_TYPE,
    OAUTH_BASE_SCOPES,
    principal_from_oauth_token_record,
)

RECORD = {
    "token_id": "a" * 16,
    "kind": "access",
    "email": "alice@acme.example",
    "client_id": "mcpc_" + "a" * 32,
    "session_id": "sess-1",
}


class TestOauthPrincipal:
    def test_actor_type_is_oauth_user(self):
        principal = principal_from_oauth_token_record(RECORD, admin_emails=[])
        assert principal.actor_type == OAUTH_ACTOR_TYPE == "oauth_user"

    def test_actor_is_the_email_not_the_token_id(self):
        """Audit rows must name the human, not an opaque credential id -- a
        person is accountable, a token id is not."""
        principal = principal_from_oauth_token_record(RECORD, admin_emails=[])
        assert principal.actor == "alice@acme.example"
        assert principal.email == "alice@acme.example"

    def test_every_logged_in_user_gets_the_two_base_scopes(self):
        principal = principal_from_oauth_token_record(RECORD, admin_emails=[])
        assert principal.has_scope("requests:create") is True
        assert principal.has_scope("requests:read") is True
        assert OAUTH_BASE_SCOPES == frozenset({"requests:create", "requests:read"})

    def test_a_non_admin_does_not_get_approvals_write(self):
        principal = principal_from_oauth_token_record(RECORD, admin_emails=[])
        assert principal.has_scope(ADMIN_SCOPE) is False
        assert principal.is_admin is False

    def test_an_admin_gets_approvals_write(self):
        principal = principal_from_oauth_token_record(RECORD, admin_emails=["alice@acme.example"])
        assert principal.has_scope(ADMIN_SCOPE) is True
        assert principal.is_admin is True

    def test_admin_matching_is_case_and_whitespace_insensitive(self):
        principal = principal_from_oauth_token_record(
            {**RECORD, "email": "Alice@Acme.Example"},
            admin_emails=["  alice@acme.example  "],
        )
        assert principal.is_admin is True

    def test_a_blank_email_can_never_be_admin(self):
        """A blank email must not match a malformed blank allowlist entry."""
        principal = principal_from_oauth_token_record({**RECORD, "email": ""}, admin_emails=["", "  "])
        assert principal.is_admin is False

    def test_audit_scope_is_never_granted(self):
        """audit:read stays admin-key territory. Spec section 2 grants a
        logged-in human exactly requests:create/read, plus approvals:write for
        an admin -- nothing else."""
        principal = principal_from_oauth_token_record(RECORD, admin_emails=["alice@acme.example"])
        assert principal.has_scope("audit:read") is False

    def test_has_scope_does_not_take_the_admin_human_shortcut(self):
        """ApiPrincipal.has_scope returns True for EVERYTHING when
        actor_type == "user" and is_admin. An oauth_user must NOT hit that
        branch -- its scope set is the authority, so audit:read above stays
        denied even for an admin."""
        principal = principal_from_oauth_token_record(RECORD, admin_emails=["alice@acme.example"])
        assert principal.actor_type != "user"
        assert principal.has_scope("anything:at:all") is False

    def test_session_id_is_carried_for_audit_and_rate_limiting(self):
        principal = principal_from_oauth_token_record(RECORD, admin_emails=[])
        assert principal.session_id == "sess-1"


WIRE = "mat_" + "a" * 16 + "_secret"




class TestOauthOnRestRoutes:
    """A logged-in human on /v1: one auth story, the same principal model.

    Rewired for the 2026-09-05 web-boundary split. The credential is no longer
    a ``mat_`` bearer -- the general API has no branch that reads one -- but
    everything these tests actually cover is downstream of authentication and
    is unchanged: the scope gates, the admin denial, and the SCIM path
    binding. The assertion is minted with the REAL principal factory and
    signed with real ECDSA, so the scope set under test is the production one.
    """

    @pytest.fixture
    def as_human(self, monkeypatch):
        from tests.support.web_assertions import install_assertion_hook, minting

        with minting() as minter:

            def _build(*, is_admin=False, first_party=False):
                monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier, raising=False)
                client = TestClient(create_app(), raise_server_exceptions=False)
                install_assertion_hook(
                    client,
                    minter,
                    minter.identity(
                        email="alice@acme.example",
                        is_admin=is_admin,
                        first_party=first_party,
                        session_id="sess-1",
                        client_id="mcpc_" + "a" * 32,
                    ),
                )
                return client

            yield _build

    def test_an_oauth_principal_reaches_a_v1_route(self, as_human):
        response = as_human().get("/v1/me")

        assert response.status_code == 200, response.text
        assert response.json()["email"] == "alice@acme.example"

    def test_a_non_admin_oauth_principal_is_403_on_an_admin_route(self, as_human):
        """Denied twice over: AdminPrincipal and the audit:read scope gate."""
        response = as_human().get("/v1/audit")

        assert response.status_code == 403, response.text

    def test_even_an_ADMIN_oauth_principal_is_denied_the_audit_log(self, as_human):
        """THE scope-gate regression test. `/v1/audit` carries
        `Depends(require_scope("audit:read"))`, and a logged-in human gets
        exactly requests:create/read plus approvals:write -- never audit:read
        unless they are ALSO first-party. So a non-first-party oauth admin is
        403 here, NOT 200.

        `require_scope`'s body opens with `if principal.actor_type !=
        "api_key": return` -- an unconditional pass for every non-key type.
        Without the widening this pins, an oauth_user would sail through EVERY
        scope gate on the platform.
        """
        response = as_human(is_admin=True).get("/v1/audit?from_date=2026-08-13&to_date=2026-08-13")

        assert response.status_code == 403, response.text

    def test_an_admin_oauth_principal_passes_an_approvals_write_gate(self, as_human):
        """The positive half: a scope the admin DOES hold is granted."""
        with (
            patch("src.api.routers.admin_actions.approve_for_actor") as approved,
            patch("src.api.routers.admin_actions.get_slack_client"),
        ):
            approved.return_value = type("R", (), {"request_id": "req-1", "status": "granted"})()
            response = as_human(is_admin=True).post("/v1/requests/req-1/approve")

        assert response.status_code == 200, response.text

    def test_a_non_admin_oauth_principal_is_denied_approvals_write(self, as_human):
        response = as_human().post("/v1/requests/req-1/approve")

        assert response.status_code == 403, response.text

    def test_an_oauth_credential_is_rejected_on_a_scim_path(self, as_human):
        """enforce_path_binding: only a SCIM principal may touch /scim/*."""
        response = as_human().get("/scim/v2/Users")

        assert response.status_code == 401


# TestOauthRateLimiting MOVED to tests/security/test_web_ingress.py with the
# branch it covers -- the session-keyed bucket is consumed at ingress now.


class TestFirstPartyScopeDelta:
    """Additive to the DCR cases above, which are UNCHANGED and must stay so:
    they build records without first_party, which defaults False."""

    def test_first_party_admin_gains_exactly_audit_read(self):
        from src.api.principal import (
            ADMIN_SCOPE,
            FIRST_PARTY_ADMIN_SCOPES,
            OAUTH_BASE_SCOPES,
            principal_from_oauth_token_record,
        )

        principal = principal_from_oauth_token_record(
            {"email": "admin@acme.example", "session_id": "s", "first_party": True},
            admin_emails=["admin@acme.example"],
        )

        assert principal.scopes == OAUTH_BASE_SCOPES | {ADMIN_SCOPE} | FIRST_PARTY_ADMIN_SCOPES
        assert FIRST_PARTY_ADMIN_SCOPES == frozenset({"audit:read"})
