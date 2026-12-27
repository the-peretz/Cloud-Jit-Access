"""Issue #49 gap 1, console and MCP: an approve the provider declines
synchronously redraws every stored copy to "Access grant failed" (Retry
approval / Deny), once each, and the response still reports ``failed``.

Real approve_for_actor, real approve engine, real StoredCopiesPresenter. Only
DynamoDB, the rules read, the provider call, the ops alert and the audit write
are faked.
"""

import logging
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest

from src.core.policies import RuleDecision
from tests.api.test_decision_copy_sync import (
    ACCOUNT,
    ALL_COPIES,
    COPY_FAILURE_PREFIX,
    LEGACY_ONLY,
    _console,
    _mcp,
    _row,
)

DECLINED = {"status": "failure", "success": False}


@contextmanager
def failure_seams(row):
    def transition(_request_id, *, attempt_id, status, **_kwargs):
        if row.status != "processing" or row.processing_attempt_id != attempt_id:
            return False
        row.status = status
        return True

    with (
        patch("src.core.approvals.get_access_request", return_value=row),
        patch("src.core.approvals.evaluate_request", return_value=RuleDecision(action="allow", rule_id="r_ok")),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=ACCOUNT),
        patch("src.core.approvals.get_provider", return_value=MagicMock()),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
        patch("src.core.approvals.transition_processing_request", side_effect=transition),
        patch("src.core.approvals.notify_reconciliation_operators"),
        patch("src.core.approvals.execute_assign_role", return_value=DECLINED),
        patch("src.core.audit.put_audit_event"),
    ):
        yield


def assert_failed_view_once_each(slack, expected):
    assert [(c.kwargs["channel"], c.kwargs["ts"]) for c in slack.chat_update.call_args_list] == expected
    for call in slack.chat_update.call_args_list:
        rendered = str(call.kwargs["blocks"])
        assert "Access grant failed" in rendered
        assert "approve_request" in rendered and "deny_request" in rendered
    slack.chat_postMessage.assert_not_called()
    slack.chat_postEphemeral.assert_not_called()


class TestConsole:
    @pytest.mark.parametrize("refs, expected", [(None, LEGACY_ONLY), ("all", ALL_COPIES)], ids=["legacy-only", "refs"])
    def test_a_declined_approve_redraws_every_copy_once(self, make_client, refs, expected):
        row = _row("pending") if refs == "all" else _row("pending", refs=None)
        slack = MagicMock()
        with failure_seams(row), patch("src.api.routers.admin_actions.get_slack_client", return_value=slack):
            response = _console(make_client, "approve")

        assert response.status_code == 200
        assert response.json()["status"] == "failed"
        assert_failed_view_once_each(slack, expected)

    def test_a_failing_chat_update_never_changes_the_answer(self, make_client, caplog):
        row, slack = _row("pending"), MagicMock()
        slack.chat_update.side_effect = RuntimeError("ratelimited")
        with (
            caplog.at_level(logging.WARNING),
            failure_seams(row),
            patch("src.api.routers.admin_actions.get_slack_client", return_value=slack),
        ):
            response = _console(make_client, "approve")

        assert response.status_code == 200
        assert response.json()["status"] == "failed"
        assert slack.chat_update.call_count == len(ALL_COPIES)
        lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith(COPY_FAILURE_PREFIX)]
        assert len(lines) == len(ALL_COPIES)
        assert "ratelimited" not in caplog.text


class TestMcp:
    @pytest.mark.anyio
    @pytest.mark.parametrize("refs, expected", [(None, LEGACY_ONLY), ("all", ALL_COPIES)], ids=["legacy-only", "refs"])
    async def test_a_declined_approve_redraws_every_copy_once(self, refs, expected):
        row = _row("pending") if refs == "all" else _row("pending", refs=None)
        slack = MagicMock()
        with (
            failure_seams(row),
            patch("src.api.mcp_tools.get_grant", return_value=row),
            patch("src.api.mcp_tools.get_slack_client", return_value=slack),
        ):
            result = await _mcp("approve")

        assert result.is_error is False
        assert result.structured_content["status"] == "failed"
        assert_failed_view_once_each(slack, expected)
