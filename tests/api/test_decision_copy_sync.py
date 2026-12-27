"""Issue #44: a decision made in the web console or over MCP redraws every
stored Slack copy of the approval message, best effort.

These run the REAL approve_for_actor / deny_for_actor, the REAL core engines
and the REAL StoredCopiesPresenter. Only DynamoDB, the rules read, the
requester DM and the audit write are faked, so a green test means the entry
point really reaches chat.update through core -- not that a mock was called.
"""

import logging
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest
from mcp import Client

from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal
from src.core.policies import RuleDecision
from src.models.request import AccessRequest

CHANNEL = {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"}
DM1 = {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"}
DM2 = {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"}
ALL_COPIES = [("C_APPROVALS", "1.1"), ("D_ADMIN1", "2.2"), ("D_ADMIN2", "3.3")]
LEGACY_ONLY = [("C_APPROVALS", "1.1")]
# The exact line src/handlers/slack_presenter.py::_update_copies logs.
COPY_FAILURE_PREFIX = "Failed to update a stored approval message copy"
ACCOUNT = {
    "account_id": "900000001000",
    "account_name": "test-account",
    "cloud_provider": "tencent",
    "approval_required": True,
    "available_roles": [{"name": "Billing", "time_limited": False}],
}

# (operation, status before, status after, marker every redrawn copy shows)
# "granted" -> approved is the synchronous resume through finalize_approval;
# "grant_pending" is the async interim view (Check grant status, no Deny).
SCENARIOS = [
    pytest.param("approve", "granted", "approved", "*Approved*", id="approve"),
    pytest.param("approve", "grant_pending", "grant_pending", "still pending", id="approve-grant-pending"),
    pytest.param("deny", "pending", "denied", "*Denied*", id="deny"),
]
TERMINAL = [s for s in SCENARIOS if s.id != "approve-grant-pending"]


def _row(status, *, refs=(CHANNEL, DM1, DM2), legacy=("C_APPROVALS", "1.1")):
    row = AccessRequest(
        request_id="r-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="Billing",
        justification="testing",
        status=status,
        created_at="2026-10-01T08:00:00+00:00",
    )
    row.approval_message_refs = list(refs) if refs is not None else None
    row.approval_message_channel, row.approval_message_ts = legacy
    if status == "grant_pending":
        row.processing_attempt_id = "attempt-1"
        row.provider_operation_id = "op-1"
        row.reconciliation_generation = 0
    return row


@contextmanager
def core_seams(row):
    def transition(_request_id, *, expected_statuses, status, **_kwargs):
        if row.status not in expected_statuses:
            return False
        row.status = status
        return True

    def deny_write(_request_id, **_kwargs):
        if row.status not in ("pending", "failed"):
            return False
        row.status = "denied"
        return True

    with (
        patch("src.core.approvals.get_access_request", return_value=row),
        patch("src.core.approvals.evaluate_request", return_value=RuleDecision(action="allow", rule_id="r_ok")),
        patch("src.core.approvals.verification_enabled", return_value=False),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.transition_request_status", side_effect=transition),
        patch("src.core.approvals.deny_access_request", side_effect=deny_write),
        patch("src.core.approvals.get_account", return_value=ACCOUNT),
        patch("src.core.approvals.send_request_result"),
        patch("src.core.approvals.enqueue_grant_reconciliation"),
        patch("src.core.audit.put_audit_event"),
    ):
        yield


def assert_each_copy_redrawn_once(slack, expected, marker, end_status):
    updates = slack.chat_update.call_args_list
    assert [(c.kwargs["channel"], c.kwargs["ts"]) for c in updates] == expected
    for call in updates:
        rendered = str(call.kwargs["blocks"])
        assert marker in rendered
        assert "deny_request" not in rendered
        if end_status != "grant_pending":
            assert "approve_request" not in rendered
    # The off-Slack presenter messages nobody (the requester DM is patched).
    slack.chat_postMessage.assert_not_called()
    slack.chat_postEphemeral.assert_not_called()


def _console(make_client, op):
    client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
    if op == "approve":
        return client.post("/v1/requests/r-1/approve", json={})
    return client.post("/v1/requests/r-1/deny", json={"reason": "not justified"})


class TestConsole:
    @pytest.mark.parametrize("op, start, end, marker", SCENARIOS)
    def test_every_stored_copy_is_redrawn_once(self, make_client, op, start, end, marker):
        row, slack = _row(start), MagicMock()
        with core_seams(row), patch("src.api.routers.admin_actions.get_slack_client", return_value=slack):
            response = _console(make_client, op)

        assert response.status_code == 200
        assert response.json()["status"] == end
        assert_each_copy_redrawn_once(slack, ALL_COPIES, marker, end)

    @pytest.mark.parametrize("op, start, end, marker", TERMINAL)
    def test_the_slack_client_is_built_once_and_shared(self, make_client, op, start, end, marker):
        row, slack = _row(start), MagicMock()
        with core_seams(row), patch("src.api.routers.admin_actions.get_slack_client", return_value=slack) as factory:
            _console(make_client, op)

        factory.assert_called_once_with()

    @pytest.mark.parametrize("op, start, end, marker", TERMINAL)
    def test_a_legacy_only_row_redraws_its_one_copy(self, make_client, op, start, end, marker):
        row, slack = _row(start, refs=None), MagicMock()
        with core_seams(row), patch("src.api.routers.admin_actions.get_slack_client", return_value=slack):
            response = _console(make_client, op)

        assert response.status_code == 200
        assert_each_copy_redrawn_once(slack, LEGACY_ONLY, marker, end)

    @pytest.mark.parametrize("op, start, end, marker", SCENARIOS)
    def test_a_failing_chat_update_never_fails_the_decision(self, make_client, caplog, op, start, end, marker):
        row, slack = _row(start), MagicMock()
        slack.chat_update.side_effect = RuntimeError("ratelimited")
        with (
            caplog.at_level(logging.WARNING),
            core_seams(row),
            patch("src.api.routers.admin_actions.get_slack_client", return_value=slack),
        ):
            response = _console(make_client, op)

        assert response.status_code == 200
        assert response.json()["status"] == end
        assert row.status == end
        assert slack.chat_update.call_count == len(ALL_COPIES)  # once each, never retried
        copy_failures = [r.getMessage() for r in caplog.records if r.getMessage().startswith(COPY_FAILURE_PREFIX)]
        assert len(copy_failures) == len(ALL_COPIES)  # one line per copy
        assert all("request_id=r-1" in m and "exception_class=RuntimeError" in m for m in copy_failures)
        assert "ratelimited" not in caplog.text


ADMIN_KEY = ApiPrincipal(
    "keyadmin", "api_key", "admin-agent@acme.example", frozenset({"requests:read", "approvals:write"}), True
)


async def _mcp(op):
    current_principal.set(ADMIN_KEY)
    try:
        async with Client(build_mcp_server()) as client:
            if op == "approve":
                return await client.call_tool("approve_request", {"request_id": "r-1"})
            return await client.call_tool("deny_request", {"request_id": "r-1", "reason": "not justified"})
    finally:
        current_principal.set(None)


@contextmanager
def mcp_seams(row, slack):
    # get_grant feeds _refuse_self_decision: the requester is not the key owner.
    with (
        core_seams(row),
        patch("src.api.mcp_tools.get_grant", return_value=row),
        patch("src.api.mcp_tools.get_slack_client", return_value=slack) as factory,
    ):
        yield factory


class TestMcp:
    @pytest.mark.anyio
    @pytest.mark.parametrize("op, start, end, marker", SCENARIOS)
    async def test_every_stored_copy_is_redrawn_once(self, op, start, end, marker):
        row, slack = _row(start), MagicMock()
        with mcp_seams(row, slack):
            result = await _mcp(op)

        assert result.is_error is False
        assert result.structured_content["status"] == end
        assert_each_copy_redrawn_once(slack, ALL_COPIES, marker, end)

    @pytest.mark.anyio
    @pytest.mark.parametrize("op, start, end, marker", TERMINAL)
    async def test_the_slack_client_is_built_once_and_shared(self, op, start, end, marker):
        row, slack = _row(start), MagicMock()
        with mcp_seams(row, slack) as factory:
            await _mcp(op)

        factory.assert_called_once_with()

    @pytest.mark.anyio
    @pytest.mark.parametrize("op, start, end, marker", TERMINAL)
    async def test_a_legacy_only_row_redraws_its_one_copy(self, op, start, end, marker):
        row, slack = _row(start, refs=None), MagicMock()
        with mcp_seams(row, slack):
            result = await _mcp(op)

        assert result.is_error is False
        assert_each_copy_redrawn_once(slack, LEGACY_ONLY, marker, end)

    @pytest.mark.anyio
    @pytest.mark.parametrize("op, start, end, marker", SCENARIOS)
    async def test_a_failing_chat_update_never_fails_the_decision(self, caplog, op, start, end, marker):
        row, slack = _row(start), MagicMock()
        slack.chat_update.side_effect = RuntimeError("ratelimited")
        with caplog.at_level(logging.WARNING), mcp_seams(row, slack):
            result = await _mcp(op)

        assert result.is_error is False
        assert result.structured_content["status"] == end
        assert row.status == end
        assert slack.chat_update.call_count == len(ALL_COPIES)
        copy_failures = [r.getMessage() for r in caplog.records if r.getMessage().startswith(COPY_FAILURE_PREFIX)]
        assert len(copy_failures) == len(ALL_COPIES)  # one line per copy
        assert all("request_id=r-1" in m and "exception_class=RuntimeError" in m for m in copy_failures)
        assert "ratelimited" not in caplog.text
