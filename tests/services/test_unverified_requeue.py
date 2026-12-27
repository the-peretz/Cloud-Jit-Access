"""A grant that exists in AWS but is not yet listed must never be stranded.

The creation counter answers "has AWS confirmed it created this?". Verified
attempts answer a different question -- "is it visible yet?" -- and must not
share a counter, or the first unverified check can land on an alert
generation and terminate the loop while the assignment is live.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.models.request import AccessRequest
from src.services.grant_reconciliation import MAX_RECONCILE_ATTEMPTS


def pending_request(generation):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="aws",
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.provider_principal_id = "user-abc"
    request.provider_permission_id = "arn:ps"
    request.reconciliation_generation = generation
    return request


def _run(generation):
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request(generation)
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.verify_role_assignment.return_value = {"verified": False}
    client = MagicMock()
    config = {"aws_verify_assignments": True, "admin_users": ["U_ADMIN"], "ops_channel": "C_OPS"}
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True),
        patch(
            "src.services.grant_reconciliation.get_config_value",
            side_effect=lambda key: config.get(key),
        ),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        result = handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "req-1", "generation": generation},
            client,
            owner_id="lambda-1",
        )
    texts = [c.kwargs["text"] for c in client.chat_postMessage.call_args_list]
    return result, enqueue, finalize, texts


def test_unverified_grant_on_an_alert_generation_is_still_requeued():
    """The blocker: alerting must not end the loop while the assignment is
    live in AWS. Stranding it leaves silent access with no user-visible
    record and no DM, while the revoke still fires later.
    """
    _, enqueue, finalize, _ = _run(MAX_RECONCILE_ATTEMPTS - 1)

    assert enqueue.called, "an unverified-but-created grant must keep reconciling"
    finalize.assert_not_called()


def test_every_creation_alert_generation_still_requeues_when_unverified():
    for generation in (
        MAX_RECONCILE_ATTEMPTS - 1,
        2 * MAX_RECONCILE_ATTEMPTS - 1,
        3 * MAX_RECONCILE_ATTEMPTS - 1,
    ):
        _, enqueue, _, _ = _run(generation)
        assert enqueue.called, f"generation {generation} stranded the grant"


def test_first_unverified_check_does_not_claim_three_minutes_elapsed():
    """The alert copy must reflect real unverified time, not the creation
    counter that happened to land on a multiple.
    """
    _, _, _, texts = _run(MAX_RECONCILE_ATTEMPTS - 1)

    assert not any("3 minutes" in t for t in texts), texts


def test_elapsed_time_not_generation_count_drives_the_alert():
    """The immediate-invoke fallback (no scheduler configured, or a schedule
    name collision) advances generations in a sub-second burst. The alert must
    not claim minutes that never elapsed -- the 2026-08-16 retry-burst shape.
    """
    from src.services.grant_reconciliation import _seconds_since_grant_started

    request = pending_request(generation=99)
    request.grant_started_at = "2026-07-13T11:59:30+00:00"
    with patch(
        "src.services.grant_reconciliation._utc_now",
        return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
    ):
        assert _seconds_since_grant_started(request) == 30


def test_missing_grant_started_at_never_fabricates_elapsed_time():
    from src.services.grant_reconciliation import _seconds_since_grant_started

    request = pending_request(generation=1)
    request.grant_started_at = None

    assert _seconds_since_grant_started(request) is None


def test_overdue_unverified_grant_alerts_and_still_requeues():
    """Escalation must not be terminal: the grant is live in AWS."""
    request = pending_request(generation=1)
    request.grant_started_at = "2026-07-13T11:50:00+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.verify_role_assignment.return_value = {"verified": False}
    client = MagicMock()
    config = {"aws_verify_assignments": True, "admin_users": ["U_ADMIN"], "ops_channel": "C_OPS"}
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True),
        patch(
            "src.services.grant_reconciliation.get_config_value",
            side_effect=lambda key: config.get(key),
        ),
        patch(
            "src.services.ops_notify.get_config_value",
            side_effect=lambda key: config.get(key),
        ),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        patch("src.services.grant_reconciliation.mark_grant_reconciliation_alerted") as mark_alerted,
    ):
        handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "req-1", "generation": 1},
            client,
            owner_id="lambda-1",
        )

    admin_text = [c.kwargs["text"] for c in client.chat_postMessage.call_args_list if c.kwargs["channel"] == "U_ADMIN"]
    assert admin_text and "10 minutes" in admin_text[0]
    assert enqueue.called, "escalation must not stop the loop"
    # Never marks the row alerted: that would fence the claim and hide the row
    # from redrive, stranding a grant that is live at the provider.
    mark_alerted.assert_not_called()
