import ast
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core import audit


class TestActionEnum:
    def test_exact_spec_action_set(self):
        from src.core.audit import ACTIONS

        assert ACTIONS == frozenset(
            {
                "request.created",
                "grant.expire_failed",
                # Phase 4 (POST /v1/requests): a failed mutation still audits the
                # attempt (spec section 7). See src/api/routers/write_requests.py.
                "request.create_failed",
                "request.approved",
                # Phase 4 Task 7 (admin mutations): the three failure actions for
                # POST approve/deny/revoke. ACTIONS is a CLOSED allowlist and
                # emit() silently drops anything absent from it, so each of these
                # must be here or the failure audit is written nowhere. See
                # src/api/routers/admin_actions.py.
                "request.approve_failed",
                "request.auto_approved",
                "request.denied",
                "request.deny_failed",
                "grant.created",
                "grant.revoked",
                "grant.revoke_failed",
                "grant.expired",
                "sync.completed",
                "sync.failed",
                "sync.requested",
                # Phase 5 (MCP + scoped API keys): src/api/key_store.py.
                "api_key.created",
                "api_key.revoked",
                # Phase 5 Task 8: PUT /v1/config/auto-approve.
                "config.auto_approve_changed",
                "config.identity_changed",
                # Phase 6 (SCIM + eligibility policy): src/api/scim/*,
                # src/core/policies.py. See TestPhase6Vocabulary below.
                "scim.user_provisioned",
                "scim.user_updated",
                "scim.user_deactivated",
                "scim.user_deleted",
                "scim.group_created",
                "scim.group_updated",
                "scim.group_member_added",
                "scim.group_member_removed",
                "scim.group_deleted",
                "scim.token_created",
                "scim.token_revoked",
                "policy.created",
                "policy.updated",
                "policy.deleted",
                "request.eligibility_denied",
                # Approval workflows (Task 10): src/api/routers/workflows.py.
                # Same closed-allowlist hazard as every entry above -- a
                # workflow row auto-approves access without human review, the
                # least acceptable mutation on the platform to have unaudited.
                "workflow.created",
                "workflow.updated",
                "workflow.deleted",
                # Duplicate-request guard (Task 8):
                # core.requests.pending_request_for_account, emitted from both
                # enforcement sites. Same closed-allowlist hazard as every
                # entry above -- absent here, every refusal is un-audited in
                # production while a mocked-emit test still passes.
                "request.duplicate_refused",
                # See the request.replaced comment in src/core/audit.py.
                "request.replaced",
                # Account-block re-check at approval time
                # (core.approvals.approve): a request already pending when an
                # admin blocks its account is refused rather than granted.
                "request.approve_blocked",
                # PUT /v1/rules (Task 6): the ordered access ruleset that
                # replaces /v1/policies and the posture routes. Same
                # closed-allowlist hazard as every entry above.
                "ruleset.updated",
                # Task 12 (console roles): PUT /v1/console-roles, served in the
                # boundary. Same closed-allowlist hazard as every entry above --
                # absent here, every change to who holds which Settings area is
                # audited nowhere while a mocked-emit test stays green.
                "console_roles.updated",
                # Agent-access Task 6 (agent_session state machine):
                # src/core/agent_grants.py. Same closed-allowlist hazard as
                # every entry above -- an agent_session grant is
                # machine-initiated and unattended end to end, which makes
                # this the only record a human ever sees of what it asked
                # for and who let it through.
                "agent.request.created",
                "agent.request.create_failed",
                "agent.request.deduped",
                "agent.owner.approved",
                "agent.owner.denied",
                "agent.admin.approved",
                "agent.admin.denied",
                "agent.request.timeout",
                # Agent-access Task 12 (rolling per-user request limits):
                # src/core/agent_grants.py. Same closed-allowlist hazard as
                # every entry above.
                "agent.request.rate_limited",
                # Agent-access Task 12 code-review follow-up: observable
                # fail-open when the rolling-limit walk truncates before
                # proving a window's count complete. Same closed-allowlist
                # hazard as every entry above.
                "agent.request.rate_limit_degraded",
                # AWS sandbox leases (Plan 2 Task 4): see src/core/audit.py.
                # Same closed-allowlist hazard as every entry above.
                "sandbox.lease_requested",
                "sandbox.lease_refused",
                "sandbox.lease_activated",
                "sandbox.lease_extension_requested",
                "sandbox.lease_extended",
                "sandbox.lease_extend_failed",
                "sandbox.lease_frozen",
                "sandbox.lease_unfrozen",
                "sandbox.lease_ended",
                "sandbox.lease_failed",
                "sandbox.grants_swept",
                # Plan 2 Task 5a: a pool row ended without a provider call because a
                # current-lease row owns the same assignment.
                "sandbox.grant_retired_local",
                # Plan 2 Task 5b: a pool row stuck ``processing`` past 30 minutes, closed by convergence.
                "sandbox.stale_processing_failed",
                # Plan 2 Task 5c: an operator resolved an unknown or duplicate provisioning outcome.
                "sandbox.lease_operator_resolved",
            }
        )

    def test_actor_types(self):
        from src.core.audit import ACTOR_TYPES

        assert ACTOR_TYPES == frozenset({"user", "system", "api_key", "scim", "oauth_user"})


class TestEmit:
    @patch("src.core.audit.put_audit_event")
    def test_writes_full_row_shape(self, mock_put):
        from src.core.audit import emit

        event_id = emit(
            "request.approved",
            "admin@acme.example",
            "user",
            provider="aws",
            request_id="req-1",
            details={"previous_status": "pending"},
        )

        assert event_id is not None
        item = mock_put.call_args.args[0]
        assert item["event_id"] == event_id
        assert item["action"] == "request.approved"
        assert item["actor"] == "admin@acme.example"
        assert item["actor_type"] == "user"
        assert item["provider"] == "aws"
        assert item["request_id"] == "req-1"
        assert item["details"] == {"previous_status": "pending"}

    @patch("src.core.audit.put_audit_event")
    def test_partition_and_sort_keys_are_derived_from_utc_now(self, mock_put):
        from src.core.audit import emit

        event_id = emit("grant.created", "system", "system", request_id="req-1")
        item = mock_put.call_args.args[0]

        assert item["date"] == item["event_time"][:10]
        assert item["timestamp"] == f"{item['event_time']}#{event_id}"
        assert item["event_time"].endswith("+00:00")

    @patch("src.core.audit.put_audit_event")
    def test_optional_fields_are_omitted_not_null(self, mock_put):
        from src.core.audit import emit

        emit("sync.completed", "system", "system")
        item = mock_put.call_args.args[0]

        assert "provider" not in item
        assert "request_id" not in item
        assert "details" not in item

    @patch("src.core.audit.put_audit_event")
    def test_unknown_action_is_rejected_without_writing(self, mock_put):
        from src.core.audit import emit

        assert emit("request.exploded", "a@b.c", "user") is None
        mock_put.assert_not_called()

    @patch("src.core.audit.put_audit_event")
    def test_unknown_actor_type_is_rejected_without_writing(self, mock_put):
        from src.core.audit import emit

        assert emit("request.created", "a@b.c", "robot") is None
        mock_put.assert_not_called()

    @patch("src.core.audit.put_audit_event")
    def test_empty_actor_is_rejected_without_writing(self, mock_put):
        from src.core.audit import emit

        assert emit("request.created", "", "user") is None
        mock_put.assert_not_called()

    @patch("src.core.audit.put_audit_event")
    def test_write_failure_is_swallowed_and_returns_none(self, mock_put):
        """Non-fatal is the whole contract: the lifecycle must never break."""
        from src.core.audit import emit

        mock_put.side_effect = RuntimeError("dynamo down")
        assert emit("request.created", "a@b.c", "user", request_id="req-1") is None

    @patch("src.core.audit.put_audit_event")
    def test_unserializable_details_are_coerced_not_fatal(self, mock_put):
        from src.core.audit import emit

        assert emit("request.created", "a@b.c", "user", details={"obj": object()}) is not None
        item = mock_put.call_args.args[0]
        assert isinstance(item["details"]["obj"], str)

    @patch("src.core.audit.put_audit_event")
    def test_floats_in_details_become_strings(self, mock_put):
        """DynamoDB rejects float; coercion must happen before the write."""
        from src.core.audit import emit

        emit("sync.completed", "system", "system", details={"seconds": 1.5})
        assert mock_put.call_args.args[0]["details"]["seconds"] == "1.5"


class TestPhase6Vocabulary:
    """core.audit.emit returns None for an unknown action and logs only a
    warning -- so an action missing from ACTIONS is a silent data-loss bug that
    no other test would catch. These assertions are the fence."""

    @pytest.mark.parametrize(
        "action",
        [
            "scim.user_provisioned",
            "scim.user_updated",
            "scim.user_deactivated",
            "scim.user_deleted",
            "scim.group_created",
            "scim.group_updated",
            "scim.group_member_added",
            "scim.group_member_removed",
            "scim.group_deleted",
            "scim.token_created",
            "scim.token_revoked",
            "policy.created",
            "policy.updated",
            "policy.deleted",
            "request.eligibility_denied",
        ],
    )
    def test_phase6_action_is_a_member_of_ACTIONS(self, action):
        from src.core.audit import ACTIONS

        assert action in ACTIONS

    def test_scim_actor_type_is_accepted(self):
        from src.core.audit import ACTOR_TYPES

        assert "scim" in ACTOR_TYPES

    @patch("src.core.audit.put_audit_event")
    def test_a_scim_event_actually_writes_a_row(self, mock_put):
        """The end-to-end proof, not just set membership.

        No shared ``audit_table`` fixture exists in this repo's test suite
        (searched tests/conftest.py, tests/api/conftest.py, and every other
        conftest -- absent everywhere). The repo's own idiom for this exact
        proof is ``@patch("src.core.audit.put_audit_event")`` (see
        ``TestEmit`` above in this file and ``real_audit`` in
        tests/api/test_admin_actions.py), so that idiom is used here in place
        of the plan's ``audit_table`` fixture name.
        """
        from src.core import audit

        event_id = audit.emit(
            "scim.group_member_removed",
            "scim-abcdef0123456789",
            "scim",
            details={"group_id": "g1", "user_id": "u1"},
        )
        assert event_id is not None
        mock_put.assert_called_once()

    def test_an_unknown_scim_action_still_returns_None(self):
        """Guard the guard: the closed-vocabulary behavior itself is intact."""
        from src.core import audit

        assert audit.emit("scim.invented_action", "scim-x", "scim") is None

    def test_oauth_user_actor_type_is_accepted(self):
        """2026-08-13 MCP OAuth spec section 5: an oauth_user's audit rows
        must actually land, not just be constructed with the right kwargs.
        Without this membership, emit()'s ACTOR_TYPES gate (line ~115) would
        silently drop every audit row for every OAuth caller in production --
        the Task 8 mcp_tools.py actor_type=principal.actor_type threading
        would pass a string emit() then discards, nullifying the fix."""
        from src.core.audit import ACTOR_TYPES

        assert "oauth_user" in ACTOR_TYPES

    @patch("src.core.audit.put_audit_event")
    def test_an_oauth_user_event_actually_writes_a_row(self, mock_put):
        """The end-to-end proof, not just set membership -- mirrors
        test_a_scim_event_actually_writes_a_row above exactly."""
        from src.core import audit

        event_id = audit.emit(
            "request.created",
            "alice@acme.example",
            "oauth_user",
            details={"source": "mcp"},
        )
        assert event_id is not None
        mock_put.assert_called_once()
        item = mock_put.call_args.args[0]
        assert item["actor_type"] == "oauth_user"


class TestWorkflowVocabulary:
    """Sibling of TestPhase6Vocabulary, not a widening of it: that class's
    parametrize list is genuinely scoped to Phase 6's SCIM/policy actions
    (see its own docstring). The three workflow.* actions (Task 10,
    src/api/routers/workflows.py) get their own parametrized fence for the
    same reason -- an action missing from the CLOSED ACTIONS allowlist is a
    silent data-loss bug (emit() drops it and returns None with only a
    warning logged) that no other test would catch."""

    @pytest.mark.parametrize(
        "action",
        [
            "workflow.created",
            "workflow.updated",
            "workflow.deleted",
        ],
    )
    def test_workflow_action_is_a_member_of_ACTIONS(self, action):
        from src.core.audit import ACTIONS

        assert action in ACTIONS


class TestSessionIdOnAuditRows:
    def test_a_row_carries_session_id_when_the_contextvar_is_set(self, monkeypatch):
        from src.core import audit

        written = {}
        monkeypatch.setattr(audit, "put_audit_event", lambda item: written.update(item))
        token = audit.current_session_id.set("sess-abc")
        try:
            audit.emit("request.created", "user@acme.example", "oauth_user")
        finally:
            audit.current_session_id.reset(token)

        assert written["session_id"] == "sess-abc"

    def test_a_row_omits_session_id_entirely_when_unset(self, monkeypatch):
        """The Slack path sets nothing. An empty-string session_id on every
        Slack row would be noise in the audit table and a false signal in the
        console's filters -- absent must mean absent."""
        from src.core import audit

        written = {}
        monkeypatch.setattr(audit, "put_audit_event", lambda item: written.update(item))
        audit.emit("request.created", "user@acme.example", "user")

        assert "session_id" not in written

    def test_a_blank_session_id_is_treated_as_absent(self, monkeypatch):
        from src.core import audit

        written = {}
        monkeypatch.setattr(audit, "put_audit_event", lambda item: written.update(item))
        token = audit.current_session_id.set("")
        try:
            audit.emit("request.created", "user@acme.example", "user")
        finally:
            audit.current_session_id.reset(token)

        assert "session_id" not in written


@patch("src.core.audit.put_audit_event")
def test_sync_requested_writes_a_row(mock_put):
    from src.core.audit import emit

    assert emit("sync.requested", "admin@acme.example", "oauth_user", details={"trigger": "manual"}) is not None
    item = mock_put.call_args.args[0]
    assert item["action"] == "sync.requested" and item["actor_type"] == "oauth_user"
    assert item["details"] == {"trigger": "manual"} and "provider" not in item


def test_every_literal_action_passed_to_emit_is_listed():
    """emit drops an unlisted action with only a warning, so a missing name loses the event."""
    emitted = {}
    for path in (Path(__file__).resolve().parents[2] / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
            is_audit = name == "emit" and (
                isinstance(node.func, ast.Name) or getattr(node.func.value, "id", None) == "audit"
            )
            first = node.args[0]
            if is_audit and isinstance(first, ast.Constant) and isinstance(first.value, str):
                emitted[first.value] = path.name

    assert "agent.request.create_failed" in emitted
    assert {action: where for action, where in emitted.items() if action not in audit.ACTIONS} == {}
