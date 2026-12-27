"""Issue #44, core half: the real engines drive the off-Slack presenter.

Only DynamoDB, the provider call and the reconciliation enqueue are faked
(the same seams tests/core/test_approvals_create_conflict.py patches)."""

from unittest.mock import MagicMock, patch

from src.core import approvals
from src.models.request import AccessRequest
from src.services.approval_presenter import stored_copies_presenter

ACCOUNT = {
    "account_id": "900000001003",
    "account_name": "dev",
    "cloud_provider": "aws",
    "available_roles": [{"name": "DevAdministratorAccess", "time_limited": True, "duration_hours": 12}],
}
PENDING_RESULT = {"status": "pending", "success": False, "operation_id": "op-1"}
COPIES = [("C_APPROVALS", "1.1"), ("D_ADMIN1", "2.2")]


def _row():
    row = AccessRequest(
        request_id="req-p",
        user_email="joel@acme.example",
        slack_user_id="U_JOEL",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="User Work",
        status="pending",
        created_at="2026-10-01T08:00:00+00:00",
    )
    row.approval_message_refs = [
        {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"},
        {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"},
    ]
    row.approval_message_channel, row.approval_message_ts = "C_APPROVALS", "1.1"
    return row


def _approve_to_grant_pending(client):
    row = _row()
    with (
        patch.object(approvals, "get_access_request", return_value=row),
        patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
        patch.object(approvals, "claim_request_processing", return_value=True),
        patch.object(approvals, "get_account", return_value=ACCOUNT),
        patch.object(approvals, "get_provider", return_value=MagicMock()),
        patch.object(approvals, "maybe_schedule_revocation"),
        patch.object(approvals, "persist_processing_grant_safety", return_value=True),
        patch.object(approvals, "transition_processing_request", return_value=True),
        patch.object(approvals, "enqueue_grant_reconciliation") as enqueue,
        patch.object(approvals, "notify_reconciliation_operators"),
        patch.object(approvals, "execute_assign_role", return_value=PENDING_RESULT),
    ):
        approvals.approve(
            request_id="req-p",
            approver_id="admin@acme.example",
            client=client,
            presenter=stored_copies_presenter(client),
            source="web",
        )
    return row, enqueue


def test_an_async_approve_draws_the_pending_view_once_on_every_copy():
    client = MagicMock()
    row, enqueue = _approve_to_grant_pending(client)

    assert row.status == "grant_pending"
    enqueue.assert_called_once_with("req-p", expected_generation=0)
    assert [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list] == COPIES
    for call in client.chat_update.call_args_list:
        assert "still pending" in str(call.kwargs["blocks"])
        assert "deny_request" not in str(call.kwargs["blocks"])
    client.chat_postMessage.assert_not_called()
    client.chat_postEphemeral.assert_not_called()


def test_a_failing_chat_update_never_undoes_the_async_hand_off():
    client = MagicMock()
    client.chat_update.side_effect = RuntimeError("ratelimited")
    row, enqueue = _approve_to_grant_pending(client)

    assert row.status == "grant_pending"
    enqueue.assert_called_once()
    assert client.chat_update.call_count == len(COPIES)  # once each, no retry


def test_a_denial_redraws_every_copy_as_denied_and_messages_no_one_in_slack():
    client = MagicMock()
    row = _row()
    with (
        patch.object(approvals, "get_access_request", return_value=row),
        patch.object(approvals, "deny_access_request", return_value=True),
        patch.object(approvals, "get_account", return_value=ACCOUNT),
        patch.object(approvals, "send_request_result"),
        patch.object(approvals, "_emit_denial_audit"),
    ):
        approvals.deny(
            request_id="req-p",
            approver_id="admin@acme.example",
            reason="not now",
            client=client,
            presenter=stored_copies_presenter(client),
            source="web",
        )

    assert row.status == "denied"
    assert [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list] == COPIES
    for call in client.chat_update.call_args_list:
        assert "*Denied*" in str(call.kwargs["blocks"])
        assert "deny_request" not in str(call.kwargs["blocks"])
    client.chat_postMessage.assert_not_called()
