"""Task 9: the ``agent_context`` principal flag and admin-surface refusal.

Covers the five load-bearing cases from the task brief:
1. A token issued for an allowlisted agent client id builds a principal with
   ``agent_context=True``, ``is_admin=False``, and scopes EXACTLY
   ``{"requests:create", "requests:read"}`` -- even when the email is on the
   admin allowlist (agent context overrides admin-ness unconditionally).
2. Refresh preserves the token record's STORED flag verbatim, even after the
   env allowlist changes (removal must not silently downgrade an existing
   family; addition must not silently upgrade one that was never marked).
3. A DCR-registered client's tokens never carry the flag -- ``store.save_client``
   has no field that can set it; it derives only from ``_agent_client_ids()``
   at issuance.
4. The MCP ``approve_request``/``deny_request`` tools refuse an agent
   principal with the structured ``agent_context_forbidden`` error, not a
   scope error (the guard runs strictly after the scope check, so the
   principal here is built to hold ``approvals:write`` -- otherwise the scope
   gate would refuse first and the test would prove nothing about the agent
   guard itself).
5. ``require_not_agent`` passes a non-agent principal through.
"""

from datetime import UTC, datetime
from unittest.mock import patch

import boto3
import pytest
from mcp import Client
from moto import mock_aws

from src.api.mcp_server import build_mcp_server
from src.api.oauth import store
from src.api.principal import (
    ApiPrincipal,
    current_principal,
    principal_from_oauth_token_record,
    require_not_agent,
)

NOW = datetime(2026, 8, 26, 12, 0, 0, tzinfo=UTC)

AGENT_CLIENT_ID = "mcpc_" + "a" * 32
DCR_CLIENT_ID = "mcpc_" + "b" * 32


@pytest.fixture
def oauth_tables(monkeypatch):
    """Real oauth tables via moto, same shape as tests/api/oauth/conftest.py's
    fixture of the same name -- duplicated locally rather than imported cross-
    package (no existing precedent in this repo for sharing a fixture across
    sibling test packages; see tests/api/oauth/conftest.py for the original).
    """
    monkeypatch.setenv("OAUTH_CLIENTS_TABLE", "CloudAccess-OauthClients")
    monkeypatch.setenv("OAUTH_FLOWS_TABLE", "CloudAccess-OauthFlows")
    monkeypatch.setenv("OAUTH_TOKENS_TABLE", "CloudAccess-OauthTokens")
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        for name, key in (
            ("CloudAccess-OauthClients", "client_id"),
            ("CloudAccess-OauthFlows", "flow_id"),
            ("CloudAccess-OauthTokens", "token_id"),
            ("CloudAccess-TokenFamilyTombstones", "family_id"),
        ):
            resource.create_table(
                TableName=name,
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    """Publish a principal on the ContextVar for one test, reset after.

    Mirrors ``tests/api/test_mcp_admin_tools.py``'s identical fixture: reset
    via ``current_principal.set(None)`` rather than ``reset(token)`` -- that
    module's docstring explains why (no cross-test Token leakage risk).
    """

    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


class TestAgentClientIdsParsing:
    """``_agent_client_ids()`` reads a fresh env var on every call (no
    module-level cache, since tests and the refresh-vs-issuance contract both
    depend on it never going stale) and must not treat a blank/comma-only
    value as containing an empty-string client id."""

    def test_unset_env_var_is_empty_set(self, monkeypatch):
        from src.api.oauth.store import _agent_client_ids

        monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)
        assert _agent_client_ids() == frozenset()

    def test_blank_and_comma_only_values_yield_no_ids(self, monkeypatch):
        from src.api.oauth.store import _agent_client_ids

        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", " , ,, ")
        assert _agent_client_ids() == frozenset()

    def test_entries_are_split_and_stripped(self, monkeypatch):
        from src.api.oauth.store import _agent_client_ids

        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", f" {AGENT_CLIENT_ID} , {DCR_CLIENT_ID}")
        assert _agent_client_ids() == frozenset({AGENT_CLIENT_ID, DCR_CLIENT_ID})

    def test_reads_fresh_on_every_call_no_caching(self, monkeypatch):
        from src.api.oauth.store import _agent_client_ids

        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", AGENT_CLIENT_ID)
        assert _agent_client_ids() == frozenset({AGENT_CLIENT_ID})
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", DCR_CLIENT_ID)
        assert _agent_client_ids() == frozenset({DCR_CLIENT_ID})


class TestIssuanceMarksAgentClients:
    def test_agent_client_token_carries_flag_and_no_admin_scopes(self, oauth_tables, monkeypatch):
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", AGENT_CLIENT_ID)

        record, _wire = store.issue_token(
            kind="access",
            email="admin@acme.example",  # deliberately ON the admin allowlist
            client_id=AGENT_CLIENT_ID,
            session_id="sess-1",
            family_expires_at=int(NOW.timestamp()) + 3600,
            now=NOW,
        )

        assert record.get("agent_context") is True

        principal = principal_from_oauth_token_record(record, admin_emails=["admin@acme.example"])

        assert principal.agent_context is True
        assert principal.is_admin is False
        assert principal.scopes == frozenset({"requests:create", "requests:read"})

    def test_agent_flag_survives_the_public_token_field_filter(self, oauth_tables, monkeypatch):
        """End-to-end proof for ``_PUBLIC_TOKEN_FIELDS`` -- the tuple that
        filters EVERY record ``authenticate_access_token``/
        ``authenticate_refresh_token`` return. The two tests immediately above
        assert only on ``issue_token``'s own return value (``_public_token(item)``,
        the SAME filtering function), so they would already catch a dropped
        tuple entry there -- but the field's real job is surviving aROUND TRIP
        through the token store via the WIRE credential, exactly as production
        does it. Proven here via ``store.authenticate_access_token``, not the
        raw ``record`` dict: if ``"agent_context"`` were ever dropped from
        ``_PUBLIC_TOKEN_FIELDS``, ``issue_token``'s own return would still show
        the flag (built directly from ``item``, pre-filter, in some
        implementations) while THIS lookup would come back flagless and
        silently build a full-power principal for an agent credential -- the
        exact failure mode the tuple's own comment calls "invisible except in
        production."
        """
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", AGENT_CLIENT_ID)

        _record, wire = store.issue_token(
            kind="access",
            email="admin@acme.example",
            client_id=AGENT_CLIENT_ID,
            session_id="sess-1b",
            family_expires_at=int(NOW.timestamp()) + 3600,
            now=NOW,
        )

        resolved = store.authenticate_access_token(wire, now=NOW)
        assert resolved is not None
        assert resolved.get("agent_context") is True

        principal = principal_from_oauth_token_record(resolved, admin_emails=["admin@acme.example"])
        assert principal.agent_context is True
        assert principal.is_admin is False
        assert principal.scopes == frozenset({"requests:create", "requests:read"})

    def test_non_agent_client_token_has_no_flag(self, oauth_tables, monkeypatch):
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", AGENT_CLIENT_ID)

        record, _wire = store.issue_token(
            kind="access",
            email="alice@acme.example",
            client_id=DCR_CLIENT_ID,
            session_id="sess-2",
            family_expires_at=int(NOW.timestamp()) + 3600,
            now=NOW,
        )

        assert not record.get("agent_context")

        principal = principal_from_oauth_token_record(record, admin_emails=[])
        assert principal.agent_context is False


class TestRefreshPreservesStoredFlag:
    def test_refresh_preserves_flag_even_after_allowlist_change(self, oauth_tables, monkeypatch):
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", AGENT_CLIENT_ID)

        original, _wire = store.issue_token(
            kind="refresh",
            email="agent-owner@acme.example",
            client_id=AGENT_CLIENT_ID,
            session_id="sess-3",
            family_expires_at=int(NOW.timestamp()) + 86400,
            now=NOW,
        )
        assert original.get("agent_context") is True

        # The client is removed from the allowlist between issuance and
        # refresh. A naive re-derive-from-env at refresh time would flip this
        # family's tokens back to non-agent -- a privilege ESCALATION for a
        # family that was deliberately scoped down. The refresh path must
        # copy the flag stored on the OLD record, never recompute it.
        monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)

        rotated, _wire2 = store.issue_token(
            kind="refresh",
            email="agent-owner@acme.example",
            client_id=AGENT_CLIENT_ID,
            session_id="sess-3",
            family_expires_at=int(NOW.timestamp()) + 86400,
            agent_context=bool(original.get("agent_context")),
            now=NOW,
        )

        assert rotated.get("agent_context") is True

    def test_the_real_oauth_token_refresh_route_preserves_the_flag(self, oauth_tables, monkeypatch):
        """Drives the ACTUAL production copy-forward line, not a stand-in.

        The two tests above assert that ``store.issue_token`` persists
        whatever ``agent_context`` bool it is explicitly handed -- true, but
        that only proves ``issue_token``'s own tri-state contract, not that
        ``src/api/routers/oauth.py``'s ``_refresh_token_grant`` actually reads
        ``record.get("agent_context")`` off the OLD token and passes it
        through (as opposed to, say, passing ``None`` and letting it
        re-derive from the env). This test goes through the real
        ``POST /oauth/token`` route -- no mocking of
        ``authenticate_refresh_token`` -- so a regression in that one keyword
        argument at the router call site would fail THIS test even though
        ``issue_token`` itself is unchanged.
        """
        from fastapi.testclient import TestClient

        # The real route has no `now` seam -- it reads the wall clock via
        # store._utc_now (see store._authenticate: `moment = now or _utc_now()`),
        # so a token minted at the module's frozen NOW would be long expired.
        # Freeze the store's clock instead of drifting this test off NOW.
        monkeypatch.setattr(store, "_utc_now", lambda: NOW)

        # /oauth/token validates client_id against a REGISTERED client row
        # before either grant handler runs -- save_client mints its own id
        # (it is not a caller-supplied value; see TestDcrClientCannotBecomeAgent
        # for why), so the allowlist below is set to whatever id it generates,
        # exactly the operational shape: an operator registers/observes a real
        # client_id, then adds THAT id to AGENT_OAUTH_CLIENT_IDS.
        registered = store.save_client(
            redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
            client_name="Agent Client",
            now=NOW,
        )
        real_agent_client_id = registered["client_id"]
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", real_agent_client_id)

        original, refresh_wire = store.issue_token(
            kind="refresh",
            email="agent-owner@acme.example",
            client_id=real_agent_client_id,
            session_id="sess-real-refresh",
            family_expires_at=int(NOW.timestamp()) + 86400,
            now=NOW,
        )
        assert original.get("agent_context") is True

        # Client removed from the allowlist before the rotation request --
        # the real live-attack-shaped scenario the guard exists for.
        monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)

        from src.security.oauth_boundary import create_oauth_app

        client = TestClient(create_oauth_app(), raise_server_exceptions=False)
        response = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_wire,
                "client_id": real_agent_client_id,
            },
        )
        assert response.status_code == 200, response.text
        new_access_wire = response.json()["access_token"]

        resolved = store.authenticate_access_token(new_access_wire, now=NOW)
        assert resolved is not None
        assert resolved.get("agent_context") is True

    def test_refresh_does_not_upgrade_a_non_agent_family_when_client_is_later_added(self, oauth_tables, monkeypatch):
        original, _wire = store.issue_token(
            kind="refresh",
            email="human@acme.example",
            client_id=DCR_CLIENT_ID,
            session_id="sess-4",
            family_expires_at=int(NOW.timestamp()) + 86400,
            now=NOW,
        )
        assert not original.get("agent_context")

        # The client is ADDED to the allowlist after issuance. Copying the
        # stored flag (False) rather than re-deriving from the now-widened
        # env must keep this family non-agent.
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", DCR_CLIENT_ID)

        rotated, _wire2 = store.issue_token(
            kind="refresh",
            email="human@acme.example",
            client_id=DCR_CLIENT_ID,
            session_id="sess-4",
            family_expires_at=int(NOW.timestamp()) + 86400,
            agent_context=bool(original.get("agent_context")),
            now=NOW,
        )

        assert not rotated.get("agent_context")


class TestDcrClientCannotBecomeAgent:
    def test_dcr_client_cannot_become_agent(self, oauth_tables, monkeypatch):
        """A DCR registration (``store.save_client``) has no field a caller can
        set to request agent status -- it takes only ``redirect_uris`` and
        ``client_name`` (RFC 7591 metadata). ``_agent_client_ids()`` is the
        ONLY input to the flag, and it is an operator-controlled env var, not
        anything a client's registration payload can influence. Proven here by
        registering a client, then issuing it a token WITHOUT adding its id to
        the allowlist: the token comes back unmarked regardless of anything in
        the client row.
        """
        monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)

        client = store.save_client(
            redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
            client_name="Some DCR Client",
            now=NOW,
        )
        assert "agent_context" not in client  # save_client's signature has no such input

        record, _wire = store.issue_token(
            kind="access",
            email="dcr-user@acme.example",
            client_id=client["client_id"],
            session_id="sess-5",
            family_expires_at=int(NOW.timestamp()) + 3600,
            now=NOW,
        )

        assert not record.get("agent_context")

        principal = principal_from_oauth_token_record(record, admin_emails=[])
        assert principal.agent_context is False


class TestApproveToolRefusesAgentContext:
    @pytest.mark.anyio
    async def test_approve_tool_refuses_agent_context(self, server, as_principal):
        # Holds approvals:write so the scope gate (which runs FIRST inside the
        # tool) passes and the agent_context guard is what actually fires --
        # otherwise this would only prove the scope gate works, not the guard.
        agent_admin_shaped = ApiPrincipal(
            actor="agentkey",
            actor_type="oauth_user",
            email="admin@acme.example",
            scopes=frozenset({"requests:create", "requests:read", "approvals:write"}),
            is_admin=True,
            agent_context=True,
        )
        as_principal(agent_admin_shaped)

        with patch("src.api.mcp_tools.approve_for_actor") as mock_approve:
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})

        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "agent_context_forbidden" in text
        assert "scope" not in text.lower()
        mock_approve.assert_not_called()

    @pytest.mark.anyio
    async def test_deny_tool_refuses_agent_context(self, server, as_principal):
        agent_admin_shaped = ApiPrincipal(
            actor="agentkey",
            actor_type="oauth_user",
            email="admin@acme.example",
            scopes=frozenset({"requests:create", "requests:read", "approvals:write"}),
            is_admin=True,
            agent_context=True,
        )
        as_principal(agent_admin_shaped)

        with patch("src.api.mcp_tools.deny_for_actor") as mock_deny:
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})

        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "agent_context_forbidden" in text
        mock_deny.assert_not_called()


class TestRequireNotAgentGuard:
    def test_require_not_agent_passes_a_non_agent_principal_through(self):
        principal = ApiPrincipal(
            actor="human@acme.example",
            actor_type="oauth_user",
            email="human@acme.example",
            scopes=frozenset({"requests:create", "requests:read"}),
            is_admin=False,
            agent_context=False,
        )
        # Must not raise, and must return the same principal.
        assert require_not_agent(principal) is principal

    def test_require_not_agent_raises_for_an_agent_principal(self):
        from src.api.errors import ApiError

        principal = ApiPrincipal(
            actor="agent@acme.example",
            actor_type="oauth_user",
            email="agent@acme.example",
            scopes=frozenset({"requests:create", "requests:read"}),
            is_admin=False,
            agent_context=True,
        )
        with pytest.raises(ApiError) as excinfo:
            require_not_agent(principal)
        assert excinfo.value.code == "agent_context_forbidden"
        assert excinfo.value.status == 403


class TestAdminRouterRefusesAgentToken:
    def test_config_admin_gate_refuses_agent_oauth_principal(self):
        """Unit proof for config.py's own local admin choke point
        (``_require_admin_actor``, which sits under ``require_principal``, NOT
        the shared ``require_admin`` -- see that function's docstring). Called
        directly rather than through the full HTTP route: ``PUT
        /v1/config/auto-approve`` also carries a SEPARATE
        ``require_scope("approvals:write")`` dependency declared alongside the
        route, which a realistically-built agent principal (whose scopes never
        include ``approvals:write``) already fails FIRST -- so an HTTP-level
        assertion there would only prove the scope gate works, not this admin
        gate. Calling ``_require_admin_actor`` directly isolates exactly the
        surface this task adds the guard to.

        ``first_party=True`` here is an unrealistic combination for a genuine
        agent token (an agent OAuth client is never the terraform-seeded
        console client), chosen deliberately so this test proves the
        ``agent_context`` check specifically -- not merely that the earlier
        ``first_party`` check in this same function would already have
        refused a real agent token for an unrelated reason.
        """
        from src.api import auth
        from src.api.errors import ApiError
        from src.api.routers.config import _require_admin_actor

        agent_admin_shaped = auth.Principal(
            email="admin@acme.example",
            actor_type="oauth_user",
            is_admin=True,  # deliberately true: the guard must fire regardless
            claims={},
            first_party=True,
            agent_context=True,
        )

        with pytest.raises(ApiError) as excinfo:
            _require_admin_actor(agent_admin_shaped)
        assert excinfo.value.code == "agent_context_forbidden"
        assert excinfo.value.status == 403

    def test_rules_admin_route_refuses_agent_oauth_principal(self, monkeypatch):
        """Same proof for the shared AdminPrincipal choke point (src/api/deps.py
        -> require_admin), which gates rules/policies, workflows, and audit."""
        from fastapi.testclient import TestClient

        from src.api import auth
        from src.api.app import create_app

        monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        monkeypatch.setenv("API_DOCS_ENABLED", "true")

        from tests.support.web_assertions import authenticate_as_oauth_human

        admin_email = "admin@acme.example"
        app = create_app()
        client = TestClient(app, raise_server_exceptions=False)
        # An agent-marked identity, carried in the SIGNED assertion: the
        # agent_context demotion is applied by the real principal factory at
        # the boundary, so the general API cannot undo it.
        authenticate_as_oauth_human(
            monkeypatch,
            client,
            {
                "token_id": "f" * 16,
                "kind": "access",
                "email": admin_email,
                "client_id": AGENT_CLIENT_ID,
                "session_id": "sess-agent-admin-2",
                "first_party": False,
                "agent_context": True,
            },
            admin_emails=[admin_email],
        )

        response = client.get("/v1/rules")

        assert response.status_code == 403
        assert response.json()["code"] == "agent_context_forbidden"


class TestCredentialMintingGatesRefuseAgentContext:
    """Fix round (2026-08-26 review): the two credential-minting admin gates
    -- src/api/routers/api_keys.py's ``_require_human_admin`` and
    src/api/routers/scim_admin.py's ``_require_human_admin``/
    ``_require_admin_read`` -- were missing the ``agent_context`` refusal that
    ``src.api.auth.require_admin`` and config.py's ``_require_admin_actor``
    already had. Both gates check ``first_party`` first and unconditionally,
    so a REALISTIC agent token (never first_party) is already refused before
    reaching the new check -- exactly the same shape as the existing
    ``require_admin``/``_require_admin_actor`` tests above, so the same
    ``first_party=True`` unrealistic-combination technique isolates the new
    check specifically rather than merely re-proving the first_party check.
    """

    def test_api_keys_admin_gate_refuses_agent_oauth_principal(self):
        from src.api import auth
        from src.api.errors import ApiError
        from src.api.routers.api_keys import _require_human_admin

        agent_admin_shaped = auth.Principal(
            email="admin@acme.example",
            actor_type="oauth_user",
            is_admin=True,
            claims={},
            first_party=True,  # unrealistic for a real agent token -- isolates this check
            agent_context=True,
        )

        with pytest.raises(ApiError) as excinfo:
            _require_human_admin(agent_admin_shaped)
        assert excinfo.value.code == "agent_context_forbidden"
        assert excinfo.value.status == 403

    def test_scim_token_admin_gate_refuses_agent_oauth_principal(self):
        from src.api import auth
        from src.api.errors import ApiError
        from src.api.routers.scim_admin import _require_human_admin

        agent_admin_shaped = auth.Principal(
            email="admin@acme.example",
            actor_type="oauth_user",
            is_admin=True,
            claims={},
            first_party=True,
            agent_context=True,
        )

        with pytest.raises(ApiError) as excinfo:
            _require_human_admin(agent_admin_shaped)
        assert excinfo.value.code == "agent_context_forbidden"
        assert excinfo.value.status == 403

    def test_scim_admin_read_gate_refuses_agent_oauth_principal(self):
        from src.api import auth
        from src.api.errors import ApiError
        from src.api.routers.scim_admin import _require_admin_read

        agent_admin_shaped = auth.Principal(
            email="admin@acme.example",
            actor_type="oauth_user",
            is_admin=True,
            claims={},
            first_party=True,
            agent_context=True,
        )

        with pytest.raises(ApiError) as excinfo:
            _require_admin_read(agent_admin_shaped)
        assert excinfo.value.code == "agent_context_forbidden"
        assert excinfo.value.status == 403

    def test_scim_admin_read_gate_refuses_an_agent_marked_api_key_principal(self):
        """The read gate's agent-context check is unconditional (not gated on
        actor_type == "oauth_user"), unlike the actor-type/first_party checks
        above it. An api_key principal's agent_context is always False by
        construction in production (principal_from_key_record never sets it),
        but this proves the check itself does not silently skip an api_key
        principal that somehow carried the flag -- defense-in-depth for a
        combination production cannot produce today.
        """
        from src.api.errors import ApiError
        from src.api.principal import ApiPrincipal
        from src.api.routers.scim_admin import _require_admin_read

        agent_marked_key = ApiPrincipal(
            actor="keyagent",
            actor_type="api_key",
            email="agent-key-owner@acme.example",
            scopes=frozenset({"approvals:write"}),
            is_admin=True,
            agent_context=True,
        )

        with pytest.raises(ApiError) as excinfo:
            _require_admin_read(agent_marked_key)
        assert excinfo.value.code == "agent_context_forbidden"
        assert excinfo.value.status == 403


class TestFirstPartyClientCanNeverBecomeAgent:
    """Fix round (2026-08-26 review): closes the combination at the source --
    the terraform-seeded console client id must never mint an agent-flagged
    token, regardless of what an operator lists in AGENT_OAUTH_CLIENT_IDS.
    """

    def test_agent_client_ids_excludes_the_seeded_client_id_and_logs_an_error(self, monkeypatch, caplog):
        import logging

        from src.api.oauth.store import FIRST_PARTY_CLIENT_ID, _agent_client_ids

        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", f"{FIRST_PARTY_CLIENT_ID},{AGENT_CLIENT_ID}")

        with caplog.at_level(logging.ERROR, logger="src.api.oauth.store"):
            ids = _agent_client_ids()

        assert FIRST_PARTY_CLIENT_ID not in ids
        assert AGENT_CLIENT_ID in ids
        assert any("misconfiguration" in record.message.lower() for record in caplog.records)

    def test_agent_client_ids_normal_case_logs_nothing(self, monkeypatch, caplog):
        import logging

        from src.api.oauth.store import _agent_client_ids

        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", AGENT_CLIENT_ID)

        with caplog.at_level(logging.ERROR, logger="src.api.oauth.store"):
            ids = _agent_client_ids()

        assert ids == frozenset({AGENT_CLIENT_ID})
        assert not any("misconfiguration" in record.message.lower() for record in caplog.records)

    def test_issuing_a_token_for_the_seeded_client_id_never_sets_agent_context(self, oauth_tables, monkeypatch, caplog):
        """End-to-end: even if the seeded id were listed, issue_token itself
        must never set the flag for a call the caller marks first_party=True
        -- the second, independent line of defense for any first-party client
        beyond the one _agent_client_ids() statically excludes.
        """
        import logging

        from src.api.oauth.store import FIRST_PARTY_CLIENT_ID

        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", FIRST_PARTY_CLIENT_ID)

        with caplog.at_level(logging.ERROR, logger="src.api.oauth.store"):
            record, _wire = store.issue_token(
                kind="access",
                email="admin@acme.example",
                client_id=FIRST_PARTY_CLIENT_ID,
                session_id="sess-seeded",
                family_expires_at=int(NOW.timestamp()) + 3600,
                first_party=True,
                now=NOW,
            )

        assert not record.get("agent_context")
        assert record.get("first_party") is True

    def test_a_hypothetical_first_party_client_id_also_never_becomes_agent(self, oauth_tables, monkeypatch, caplog):
        """Proves the SECOND line of defense specifically: a client_id OTHER
        than the hardcoded FIRST_PARTY_CLIENT_ID, but which the caller marks
        first_party=True at issuance (e.g. a future second terraform-seeded
        client _agent_client_ids() cannot know about), still never gets
        agent_context -- because issue_token checks the caller-supplied
        first_party bool directly, not just the static id exclusion.
        """
        import logging

        other_first_party_id = "mcpc_" + "c" * 32
        monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", other_first_party_id)

        with caplog.at_level(logging.ERROR, logger="src.api.oauth.store"):
            record, _wire = store.issue_token(
                kind="access",
                email="admin@acme.example",
                client_id=other_first_party_id,
                session_id="sess-other-fp",
                family_expires_at=int(NOW.timestamp()) + 3600,
                first_party=True,
                now=NOW,
            )

        assert not record.get("agent_context")
        assert any("misconfiguration" in r.message.lower() for r in caplog.records)
