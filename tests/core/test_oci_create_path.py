"""Task 7: the main/api `-> granted` write for Oracle Cloud goes through the fenced transaction (spec 5.1a)."""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.core import approvals
from src.models.request import AccessRequest
from src.services import grant_execution
from src.services import lane_request_store as store

pytestmark = [
    pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("oci_flag_state"),
]

ACCOUNT = {
    "account_id": "DEFAULT",
    "account_name": "prod",
    "cloud_provider": "oci",
    "available_roles": [{"name": "Admin", "time_limited": True, "duration_hours": 4}],
}
SUCCESS = {"status": "success", "success": True, "error": None}
PENDING_OP = {"status": "pending", "success": False, "error": None, "operation_id": "oci:DEFAULT:g1:u1:1795089600"}


def _row():
    return AccessRequest(
        request_id="req-o",
        user_email="a@example.com",
        slack_user_id="U1",
        account_id="DEFAULT",
        cloud_provider="oci",
        permission="Admin",
        justification="work",
        status="pending",
        created_at="2026-11-19T09:00:00+00:00",
        expires_at="2026-11-19T12:00:00+00:00",
        provider_principal_id="u1",
        provider_permission_id="g1",
    )


def _cancel(*codes):
    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "x"},
            "CancellationReasons": [{"Code": code} for code in codes],
        },
        "TransactWriteItems",
    )


def _run(execute, *, client_error=None, transact_error=None):
    row = _row()
    ctx = {"client": MagicMock(), "presenter": MagicMock()}
    fake_client = MagicMock()
    if transact_error is not None:
        fake_client.transact_write_items.side_effect = transact_error
    with (
        patch.object(approvals, "get_access_request", return_value=row),
        patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
        patch.object(approvals, "claim_request_processing", return_value=True),
        patch.object(approvals, "get_account", return_value=ACCOUNT),
        patch.object(approvals, "get_provider", return_value=MagicMock()),
        patch.object(approvals, "maybe_schedule_revocation"),
        patch.object(approvals, "persist_processing_grant_safety", return_value=True),
        patch.object(approvals, "transition_processing_request", return_value=True) as plain,
        patch.object(approvals, "enqueue_grant_reconciliation") as enqueue,
        patch.object(approvals, "notify_reconciliation_operators"),
        patch.object(approvals, "finalize_approval") as finalize,
        patch.object(approvals, "refresh_and_render") as refresh,
        patch.object(approvals, "verification_enabled", return_value=False),
        patch.object(approvals, "execute_assign_role", side_effect=execute),
        patch.object(store, "_get_client", return_value=fake_client),
        patch.object(store.dynamo, "get_access_request", return_value=row),
    ):
        approvals.approve(
            request_id="req-o",
            approver_id=approvals.SYSTEM_APPROVER_ID,
            client=ctx["client"],
            presenter=ctx["presenter"],
            source="auto_approve",
        )
    return SimpleNamespaceLike(
        row=row, plain=plain, enqueue=enqueue, finalize=finalize, refresh=refresh, fake_client=fake_client, **ctx
    )


class SimpleNamespaceLike:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_oci_success_commits_granted_through_transaction():
    out = _run(lambda *a, **k: SUCCESS)
    out.plain.assert_not_called()
    items = out.fake_client.transact_write_items.call_args.kwargs["TransactItems"]
    update = items[0]["Update"]
    assert "lane_add_confirmed_at" in update["UpdateExpression"]
    assert "ConditionCheck" in items[1]
    out.finalize.assert_called_once()
    out.refresh.assert_not_called()


def test_oci_pending_with_op_id_reaches_grant_pending():
    out = _run(lambda *a, **k: PENDING_OP)
    out.enqueue.assert_called_once_with("req-o", expected_generation=0)
    out.fake_client.transact_write_items.assert_not_called()
    out.plain.assert_called_once()
    assert out.plain.call_args.kwargs["status"] == "grant_pending"
    assert out.plain.call_args.kwargs["operation_id"] == PENDING_OP["operation_id"]
    out.finalize.assert_not_called()


def test_granted_write_refused_by_end_mark_leaves_row_unfinalized():
    out = _run(lambda *a, **k: SUCCESS, transact_error=_cancel("ConditionalCheckFailed", "None"))
    out.finalize.assert_not_called()
    out.refresh.assert_called_once()


def test_granted_write_refused_by_marker_leaves_row_unfinalized():
    out = _run(lambda *a, **k: SUCCESS, transact_error=_cancel("None", "ConditionalCheckFailed"))
    out.finalize.assert_not_called()
    out.refresh.assert_called_once()


def test_oci_worker_hop_failure_leaves_processing():
    out = _run(_raise(grant_execution.GrantWorkerOutcomeUncertain("x")))
    out.presenter.render_status.assert_called_once()
    out.plain.assert_not_called()
    out.fake_client.transact_write_items.assert_not_called()
    out.finalize.assert_not_called()


def _raise(error):
    def inner(*_a, **_k):
        raise error

    return inner


def test_ambiguous_granted_write_rereads_and_never_finalizes_on_unknown(monkeypatch):
    conflict = ClientError({"Error": {"Code": "TransactionConflictException", "Message": "x"}}, "TransactWriteItems")
    out = _run(lambda *a, **k: SUCCESS, transact_error=conflict)
    # The re-read shows the row still "pending" (not granted), so it is treated as not transitioned.
    out.finalize.assert_not_called()


def test_non_oci_granted_uses_plain_transition():
    with patch.object(approvals, "is_lane_provider", return_value=False):
        out = _run(lambda *a, **k: SUCCESS)
    out.plain.assert_called_once()
    out.fake_client.transact_write_items.assert_not_called()
