"""The first-party (console) client and the powers it alone confers.

Two properties, and the second matters more than the first: a first-party
admin gains audit:read and the three human-admin gates; a DCR (MCP) client
admin gains NOTHING. Every widening below is paired with an MCP-admin-403
case, because the containment those gates exist for is precisely "an admin's
Claude session cannot mint credentials".
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from src.security.web_ingress import WebIdentity

from src.api.app import create_app
from src.api.oauth import store
from src.api.principal import principal_from_oauth_token_record

ADMIN = "admin@acme.example"
USER = "user@acme.example"


@pytest.fixture()
def first_party_client(oauth_tables):
    """The terraform-seeded console client.

    Built FIELD BY FIELD, deliberately not from ``save_client``: the real row
    has no ``ttl`` (terraform-managed, never expires) and spreading
    save_client's return would silently give it one, so every gate test below
    would run against a fixture that misrepresents production. Spreading would
    also leave a stray ``mcpc_`` row in the table.
    """
    store._oauth_core.put_oauth_client_record(
        {
            "client_id": "spa-console",
            "client_name": "Cloud Access Console",
            "first_party": True,
            "redirect_uris": ["https://app.test/auth/callback"],
            "created_at": "2026-08-14T00:00:00+00:00",
        }
    )
    record = store.get_client("spa-console")
    # What makes this fixture MATCH terraform rather than merely resemble it.
    assert "ttl" not in record
    return record


@pytest.fixture()
def dcr_client(oauth_tables):
    return store.save_client(redirect_uris=["https://mcp.test/cb"], client_name="MCP client")


@pytest.fixture()
def oauth_client():
    """A plain client for the OAuth FLOW routes, which live on the boundary
    app now -- the general API no longer mounts them at all."""
    from src.security.oauth_boundary import create_oauth_app

    return TestClient(create_oauth_app(), raise_server_exceptions=False)


@pytest.fixture()
def console_client(monkeypatch):
    """A TestClient authenticated the way production now authenticates.

    The token pair is still MINTED FOR REAL by the store, and it is still the
    real ``authenticate_human`` at the trusted ingress that resolves it into
    an identity -- including the first_party/admin scope union these tests
    exist to pin. What changed (2026-09-05 web-boundary split) is only the
    hop: the general API is handed a signed assertion instead of the bearer,
    because it no longer has a branch that reads one.

    Passing the REAL access token through the REAL ingress authentication is
    what keeps these tests honest: a hand-built identity would let the token
    record's first_party flag stop mattering, which is the very thing under
    test.
    """
    from src.security.web_ingress import authenticate_human

    from src.api import auth
    from tests.support.web_assertions import install_assertion_hook, minting, protected_admins

    with minting() as minter:

        def _build(access_token, *, admin_emails=None):
            monkeypatch.setattr("src.core.config.get_admin_emails", lambda: list(admin_emails or []))
            # Boundary admin source moved to protected storage (Task 8).
            protected_admins(monkeypatch, list(admin_emails or []))
            monkeypatch.setattr(auth, "get_admin_emails", lambda: list(admin_emails or []))
            monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier, raising=False)
            identity = authenticate_human(access_token)
            client = TestClient(create_app(), raise_server_exceptions=False)
            if isinstance(identity, WebIdentity):
                install_assertion_hook(client, minter, identity)
            return client

        yield _build


def _record(*, email: str, first_party: bool) -> dict:
    return {"email": email, "session_id": "sess-1", "first_party": first_party}


class TestFirstPartyFlagSurvivesIssuance:
    def test_issue_token_pair_stamps_the_flag_onto_the_stored_row(self, first_party_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id=store.new_session_id(),
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )

        record = store.authenticate_access_token(pair["access_token"])
        assert record is not None
        # The flag must survive _public_token's field filter -- if it does not,
        # every principal built downstream silently loses first-party powers.
        assert record["first_party"] is True

    def test_a_dcr_issued_token_carries_first_party_false(self, dcr_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id=dcr_client["client_id"],
            session_id=store.new_session_id(),
            family_expires_at=store.family_ceiling(),
        )

        record = store.authenticate_access_token(pair["access_token"])
        assert record.get("first_party") is False

    def test_refresh_rotation_preserves_the_flag(self, first_party_client, console_client, oauth_client):
        """A rotated pair that lost first_party would silently demote a
        console session to MCP powers twelve hours after sign-in."""
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="sess-x",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )

        response = oauth_client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": pair["refresh_token"],
                "client_id": "spa-console",
            },
        )

        assert response.status_code == 200
        rotated = store.authenticate_access_token(response.json()["access_token"])
        assert rotated["first_party"] is True


class TestScopeUnion:
    def test_a_first_party_admin_holds_audit_read(self):
        principal = principal_from_oauth_token_record(_record(email=ADMIN, first_party=True), admin_emails=[ADMIN])

        assert principal.has_scope("audit:read") is True
        assert principal.has_scope("approvals:write") is True
        assert principal.first_party is True

    def test_a_first_party_NON_admin_gains_nothing(self):
        """First-party trust is not itself a privilege -- it only widens what
        an ADMIN gets. Otherwise every console user would read the audit log."""
        principal = principal_from_oauth_token_record(_record(email=USER, first_party=True), admin_emails=[ADMIN])

        assert principal.has_scope("audit:read") is False
        assert principal.has_scope("approvals:write") is False

    def test_an_MCP_client_admin_still_has_no_audit_read(self):
        principal = principal_from_oauth_token_record(_record(email=ADMIN, first_party=False), admin_emails=[ADMIN])

        assert principal.has_scope("audit:read") is False
        assert principal.has_scope("approvals:write") is True


class TestWidenedGates:
    """Each widening, paired with its MCP-admin-403 containment case."""

    def test_first_party_admin_may_mint_an_api_key(self, first_party_client, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="s1",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )
        build_client = console_client

        with patch(
            "src.api.routers.api_keys.key_store.create_api_key",
            return_value=(
                {
                    "key_id": "a" * 16,
                    "owner_email": "svc@acme.example",
                    "scopes": ["requests:read"],
                    "created_at": "2026-08-14T00:00:00+00:00",
                },
                "cab_" + "a" * 16 + "_secret",
            ),
        ):
            response = build_client(pair["access_token"], admin_emails=[ADMIN]).post(
                "/v1/api-keys", json={"owner_email": "svc@acme.example", "scopes": ["requests:read"]}
            )

        assert response.status_code == 201

    def test_MCP_client_admin_may_NOT_mint_an_api_key(self, dcr_client, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id=dcr_client["client_id"],
            session_id="s2",
            family_expires_at=store.family_ceiling(),
        )
        build_client = console_client

        response = build_client(pair["access_token"], admin_emails=[ADMIN]).post(
            "/v1/api-keys", json={"owner_email": "svc@acme.example", "scopes": ["requests:read"]}
        )

        assert response.status_code == 403

    def test_first_party_admin_may_mint_a_scim_token(self, first_party_client, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="s3",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )
        build_client = console_client

        with patch(
            "src.api.routers.scim_admin.create_scim_token",
            return_value=(
                {"token_id": "b" * 16, "created_at": "2026-08-14T00:00:00+00:00", "created_by": ADMIN},
                "scim_" + "b" * 16 + "_secret",
            ),
        ):
            response = build_client(pair["access_token"], admin_emails=[ADMIN]).post("/v1/scim-tokens")

        assert response.status_code == 201

    def test_MCP_client_admin_may_NOT_mint_a_scim_token(self, dcr_client, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id=dcr_client["client_id"],
            session_id="s4",
            family_expires_at=store.family_ceiling(),
        )
        build_client = console_client

        response = build_client(pair["access_token"], admin_emails=[ADMIN]).post("/v1/scim-tokens")

        assert response.status_code == 403

    @pytest.mark.parametrize("path", ["/v1/scim-tokens", "/v1/scim/groups", "/v1/scim/health"])
    def test_first_party_admin_may_read_scim_administration(self, first_party_client, path, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="s5",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )
        build_client = console_client

        with (
            patch("src.api.routers.scim_admin.list_scim_tokens", return_value=[]),
            patch("src.api.routers.scim_admin.list_group_records", return_value=[]),
            patch("src.api.routers.scim_admin.list_user_records", return_value=[]),
            patch("src.api.routers.scim_admin.latest_scim_push_at", return_value=None),
        ):
            response = build_client(pair["access_token"], admin_emails=[ADMIN]).get(path)

        assert response.status_code == 200

    @pytest.mark.parametrize("path", ["/v1/scim-tokens", "/v1/scim/groups", "/v1/scim/health"])
    def test_MCP_client_admin_may_NOT_read_scim_administration(self, dcr_client, path, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id=dcr_client["client_id"],
            session_id="s6",
            family_expires_at=store.family_ceiling(),
        )
        build_client = console_client

        response = build_client(pair["access_token"], admin_emails=[ADMIN]).get(path)

        assert response.status_code == 403

    def test_first_party_admin_may_read_the_audit_log(self, first_party_client, console_client):
        """audit:read is the one scope FIRST_PARTY_ADMIN_SCOPES actually grants
        (src/api/principal.py) -- this is its end-to-end unlock, mirroring the
        scim-read pattern above. query_audit_events_for_date is patched BEHIND
        the gate (require_scope("audit:read"), src/api/routers/audit.py) so the
        200 is the gate's own decision, not a side effect of a table existing
        under moto."""
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="s8",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )
        build_client = console_client

        with patch("src.api.routers.audit.query_audit_events_for_date", return_value=([], None)):
            response = build_client(pair["access_token"], admin_emails=[ADMIN]).get(
                "/v1/audit", params={"from_date": "2026-08-14", "to_date": "2026-08-14"}
            )

        assert response.status_code == 200

    def test_MCP_client_admin_may_NOT_read_the_audit_log(self, dcr_client, console_client):
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id=dcr_client["client_id"],
            session_id="s9",
            family_expires_at=store.family_ceiling(),
        )
        build_client = console_client

        response = build_client(pair["access_token"], admin_emails=[ADMIN]).get(
            "/v1/audit", params={"from_date": "2026-08-14", "to_date": "2026-08-14"}
        )

        assert response.status_code == 403

    def test_first_party_NON_admin_is_still_403_on_every_gate(self, first_party_client, console_client):
        pair = store.issue_token_pair(
            email=USER,
            client_id="spa-console",
            session_id="s7",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )
        build_client = console_client

        plain = build_client(pair["access_token"], admin_emails=[])
        assert plain.get("/v1/scim-tokens").status_code == 403
        assert plain.post("/v1/api-keys", json={"owner_email": "a@b.c", "scopes": []}).status_code == 403

    def test_authorize_does_not_stamp_a_ttl_onto_the_seeded_row(
        self, first_party_client, make_client, monkeypatch, oauth_client
    ):
        """The terraform-managed row must survive a login unchanged; a ttl
        appearing here is perpetual terraform drift plus an expiry on the one
        client that must never expire."""
        broker = {
            "issuer": "https://oauth.id.jumpcloud.com/",
            "client_id": "broker-client-id",
            "client_secret": "broker-secret",
            "jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
            "authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
            "token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
        }
        base = "https://api.test/Prod"
        monkeypatch.setattr("src.api.routers.oauth.get_broker_public_config", lambda: dict(broker))
        monkeypatch.setattr("src.api.routers.oauth.get_api_base_url", lambda: base)
        monkeypatch.setattr("src.api.oauth.config.get_api_base_url", lambda: base)

        oauth_client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "spa-console",
                "redirect_uri": "https://app.test/auth/callback",
                "code_challenge": "c" * 43,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )

        assert "ttl" not in store.get_client("spa-console")

    def test_token_exchange_never_stamps_a_ttl_onto_the_seeded_row(
        self, first_party_client, console_client, oauth_client
    ):
        """Regression for the incident: the per-client rate bucket
        used to be keyed by the RAW client_id, which upserts into the SAME
        DynamoDB item as the client row (OauthClients is keyed by client_id).
        ``spa-console`` has no ``ttl`` by design (terraform-managed, never
        expires) -- the bucket write's ``if_not_exists(ttl, ...)`` stamped a
        short-lived ttl straight onto that row, and DynamoDB TTL deleted the
        whole client, taking down console sign-in. The bucket key must now be
        namespaced (``client:spa-console``) so a token exchange for this
        client can never touch the client row's attributes at all."""
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="sess-ttl-guard",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )

        response = oauth_client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": pair["refresh_token"],
                "client_id": "spa-console",
            },
        )

        assert response.status_code == 200, response.text
        record = store.get_client("spa-console")
        assert record is not None, "the client row must not have been deleted"
        assert "ttl" not in record
        assert "bucket_tokens" not in record
        assert "bucket_updated_at" not in record

    def test_revoke_never_stamps_a_ttl_onto_the_seeded_row(self, first_party_client, console_client, oauth_client):
        """Same incident, the /oauth/revoke call site (oauth.py:654 at the
        time of the fix). Revoke also rate-limits per raw client_id before the
        fix, so it is an equally valid path to the same row corruption."""
        pair = store.issue_token_pair(
            email=ADMIN,
            client_id="spa-console",
            session_id="sess-revoke-ttl-guard",
            family_expires_at=store.family_ceiling(),
            first_party=True,
        )

        response = oauth_client.post(
            "/oauth/revoke",
            data={"token": pair["refresh_token"], "client_id": "spa-console"},
        )

        assert response.status_code == 200
        record = store.get_client("spa-console")
        assert record is not None, "the client row must not have been deleted"
        assert "ttl" not in record
        assert "bucket_tokens" not in record
        assert "bucket_updated_at" not in record


class TestDcrCannotMintAFirstPartyClient:
    def test_register_never_sets_first_party(self, oauth_tables, console_client, oauth_client):
        """Structural, not merely observed: /oauth/register builds its item in
        store.save_client, which has no first_party key at all, and generates
        its own mcpc_ id. There is no request field that reaches either."""

        response = oauth_client.post(
            "/oauth/register",
            json={"redirect_uris": ["https://evil.test/cb"], "first_party": True, "client_id": "spa-console"},
        )

        assert response.status_code == 201
        minted = response.json()["client_id"]
        assert minted != "spa-console"
        assert minted.startswith("mcpc_")
        assert store.get_client(minted).get("first_party") is not True
