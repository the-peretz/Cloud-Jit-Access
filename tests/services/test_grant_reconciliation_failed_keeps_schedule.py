from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest
from src.services import grant_reconciliation as reconciliation


@pytest.mark.parametrize(("state", "kept"), [("on", True), ("off", False), ("killed", False)])
def test_resolved_failed_reconciliation_respects_keep_schedule_flag(monkeypatch, state, kept):
    from src.core import flags, kill_switches

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true" if state != "off" else "false")
    monkeypatch.setattr(flags, "_killed", lambda name: state == "killed" and name == "grants.keep_schedule_on_decline")
    if state == "off":
        monkeypatch.delenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", raising=False)
    request = AccessRequest(
        request_id="req-1",
        user_email="u@example.com",
        slack_user_id="U1",
        account_id="a1",
        cloud_provider="tencent",
        permission="Billing",
        justification="test",
        status="grant_pending",
        created_at="2026-10-01T00:00:00+00:00",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "op-1"
    request.scheduler_arn = "arn:schedule"
    request.scheduler_name = "revoke-req-1"
    request.expires_at = "2026-10-02T00:00:00+00:00"
    request.grant_expiry_due_at = "2026-10-02T00:00:00+00:00"
    request.reconciliation_generation = 0
    request.reconciliation_owner = "owner-1"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {"status": "failure", "success": False}
    with (
        patch.object(reconciliation, "get_access_request", return_value=request),
        patch.object(reconciliation, "get_provider", return_value=provider),
        patch.object(reconciliation, "claim_grant_reconciliation", return_value=True),
        patch.object(reconciliation, "transition_grant_pending_request", return_value=True) as transition,
        patch.object(reconciliation, "cancel_revocation_schedule", return_value=True) as cancel,
        patch.object(reconciliation, "_notify_ops"),
    ):
        result = reconciliation.handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "req-1", "generation": 0},
            MagicMock(),
            owner_id="owner-1",
        )
    assert result["result"] == "failed"
    assert cancel.called is (not kept)
    assert transition.call_args.kwargs.get("clear_schedule", False) is (not kept)
    assert (request.scheduler_arn, request.scheduler_name, request.expires_at, request.grant_expiry_due_at) == (
        ("arn:schedule", "revoke-req-1", "2026-10-02T00:00:00+00:00", "2026-10-02T00:00:00+00:00")
        if kept
        else (None, None, None, None)
    )
    kill_switches.reset_cache()


def test_keep_schedule_reader_defaults_off(monkeypatch):
    monkeypatch.delenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", raising=False)
    assert reconciliation.keep_schedule_on_decline() is False


def test_ambiguous_kept_schedule_reconciliation_write_is_recognized():
    request = AccessRequest(
        request_id="req-1",
        user_email="u@example.com",
        slack_user_id="U1",
        account_id="a1",
        cloud_provider="tencent",
        permission="Billing",
        justification="test",
        status="grant_pending",
        created_at="2026-10-01T00:00:00+00:00",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "op-1"
    request.scheduler_arn = "arn:schedule"
    request.scheduler_name = "revoke-req-1"
    request.expires_at = "2026-10-02T00:00:00+00:00"
    request.grant_expiry_due_at = "2026-10-02T00:00:00+00:00"
    request.reconciliation_generation = 1
    request.reconciliation_owner = "owner-1"
    durable = AccessRequest.from_item(request.to_item())
    durable.status = "failed"
    with (
        patch.object(reconciliation, "transition_grant_pending_request", side_effect=RuntimeError("timeout")),
        patch.object(reconciliation, "get_access_request", return_value=durable),
    ):
        assert reconciliation._transition_reconciled(request, "failed", clear_schedule=False)
