import json
import logging
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest


def pending_request():
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.grant_started_at = "2026-07-13T08:01:00+00:00"
    request.granted_at = request.grant_started_at
    request.scheduler_arn = "arn:schedule"
    request.scheduler_name = "revoke-req-1"
    request.expires_at = "2026-07-13T20:01:00+00:00"
    request.reconciliation_generation = 0
    return request


def event(generation=0):
    return {
        "action": "reconcile_grant",
        "request_id": "req-1",
        "generation": generation,
    }


def test_enqueue_uses_async_self_invocation_with_bounded_payload(caplog):
    # expected_generation=0 -> the next worker claims generation 1, which
    # stays an immediate async invoke (see
    # tests/services/test_grant_reconciliation_service.py for the >=1
    # delayed-scheduling coverage this bug fix added).
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 202}
    with (
        patch.dict("os.environ", {"AWS_LAMBDA_FUNCTION_NAME": "cloud-access"}),
        patch("src.services.grant_reconciliation.boto3.client", return_value=lambda_client),
    ):
        enqueue_grant_reconciliation("secret-request-id", expected_generation=0)

    kwargs = lambda_client.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "cloud-access"
    assert kwargs["Qualifier"] == "live"
    assert kwargs["InvocationType"] == "Event"
    assert json.loads(kwargs["Payload"]) == {
        "action": "reconcile_grant",
        "request_id": "secret-request-id",
        "generation": 0,
    }
    assert "secret-request-id" not in caplog.text


def test_reconcile_success_polls_existing_operation_and_finalizes():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    client = MagicMock()
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ) as claim,
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            return_value=True,
        ) as transition,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    provider.assign_role.assert_not_called()
    provider.check_role_assignment.assert_called_once_with("task-1")
    claim.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        expected_generation=0,
        owner_id="lambda-1",
        lease_seconds=60,
        claimed_at="2026-07-13T12:00:00+00:00",
    )
    transition.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=1,
        reconciliation_owner="lambda-1",
        status="granted",
    )
    finalize.assert_called_once()
    finalized_request = finalize.call_args.args[0]
    assert finalized_request.grant_started_at == "2026-07-13T08:01:00+00:00"
    assert finalized_request.expires_at == "2026-07-13T20:01:00+00:00"
    assert finalized_request.scheduler_arn == "arn:schedule"
    assert result == {"statusCode": 200, "result": "granted"}


def test_reconcile_definitive_failure_uses_fenced_failed_transition():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "operation_id": "task-1",
    }
    events = []
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            side_effect=lambda *_args, **_kwargs: events.append("transition") or True,
        ) as transition,
        patch(
            "src.services.grant_reconciliation.cancel_revocation_schedule",
            side_effect=lambda *_args: events.append("cancel") or True,
        ) as cancel,
        patch("src.services.grant_reconciliation.get_config_value", return_value=None),
        patch("src.services.ops_notify.get_config_value", return_value=None),
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-failure")

    assert events == ["cancel", "transition"]
    provider.revoke_role.assert_not_called()
    cancel.assert_called_once_with("arn:schedule")
    transition.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=1,
        reconciliation_owner="lambda-failure",
        status="failed",
        clear_schedule=True,
    )
    assert result == {"statusCode": 200, "result": "failed"}


def test_reconcile_definitive_failure_logs_provider_error_and_notifies_ops(caplog):
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "operation_id": "task-1",
        "error": (
            "AWS rejected the assignment: Received a 404 status error: "
            "Not supported policy arn:aws:iam::100012345678:policy/Cluster_Debug_Policy."
        ),
    }
    client = MagicMock()
    with (
        caplog.at_level(logging.ERROR, logger="src.services.grant_reconciliation"),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            return_value=True,
        ),
        patch(
            "src.services.grant_reconciliation.cancel_revocation_schedule",
            return_value=True,
        ),
        patch(
            "src.services.grant_reconciliation.get_config_value",
            return_value="C_OPS",
        ),
        patch(
            "src.services.ops_notify.get_config_value",
            return_value="C_OPS",
        ),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-failure")

    assert result == {"statusCode": 200, "result": "failed"}

    error_records = [r for r in caplog.records if r.levelname == "ERROR"]
    assert any(
        "req-1" in r.getMessage()
        and "Not supported policy arn:aws:iam::100012345678:policy/Cluster_Debug_Policy" in r.getMessage()
        for r in error_records
    ), caplog.text

    notify_call = next(call for call in client.chat_postMessage.call_args_list if call.kwargs.get("channel") == "C_OPS")
    notified_text = notify_call.kwargs["text"]
    assert notified_text.startswith("A cloud access assignment finished with a definitive failure.")
    assert "Provider error:" in notified_text
    assert "Not supported policy arn:aws:iam::100012345678:policy/Cluster_Debug_Policy" in notified_text


def test_reconcile_definitive_failure_without_provider_error_keeps_original_ops_text():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "operation_id": "task-1",
    }
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            return_value=True,
        ),
        patch(
            "src.services.grant_reconciliation.cancel_revocation_schedule",
            return_value=True,
        ),
        patch(
            "src.services.grant_reconciliation.get_config_value",
            return_value="C_OPS",
        ),
        patch(
            "src.services.ops_notify.get_config_value",
            return_value="C_OPS",
        ),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-failure")

    assert result == {"statusCode": 200, "result": "failed"}

    notify_call = next(call for call in client.chat_postMessage.call_args_list if call.kwargs.get("channel") == "C_OPS")
    assert notify_call.kwargs["text"] == ("A cloud access assignment finished with a definitive failure.")


def test_reconcile_definitive_failure_stays_pending_when_cancel_is_ambiguous():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "operation_id": "task-1",
    }
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.cancel_revocation_schedule",
            side_effect=RuntimeError("ambiguous cancellation"),
        ),
        patch("src.services.grant_reconciliation.transition_grant_pending_request") as transition,
        patch("src.services.grant_reconciliation.get_config_value", return_value="C_OPS"),
        patch("src.services.ops_notify.get_config_value", return_value="C_OPS"),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            return_value=True,
        ),
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-failure")

    transition.assert_not_called()
    assert result == {"statusCode": 202, "result": "manual_review"}


def test_reconcile_pending_reenqueues_with_incremented_attempt():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
    ):
        result = handle_grant_reconciliation_event(event(generation=0), MagicMock(), owner_id="lambda-1")

    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}


def test_pending_successor_enqueue_releases_exact_claim_after_acceptance():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    events = []
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.enqueue_grant_reconciliation",
            side_effect=lambda *_args, **_kwargs: events.append("enqueue"),
        ),
        patch(
            "src.services.grant_reconciliation.release_grant_reconciliation_claim",
            side_effect=lambda *_args, **_kwargs: events.append("release") or True,
        ) as release,
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-release")

    assert events == ["enqueue", "release"]
    release.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=1,
        reconciliation_owner="lambda-release",
        reconciliation_claimed_at="2026-07-13T12:00:00+00:00",
    )
    assert result == {"statusCode": 202, "result": "pending"}


def test_enqueue_failure_marks_exact_claim_for_manual_review_without_release():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.enqueue_grant_reconciliation",
            side_effect=RuntimeError("enqueue failed"),
        ),
        patch(
            "src.services.grant_reconciliation.release_grant_reconciliation_claim",
        ) as release,
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            return_value=True,
        ) as mark_manual,
        patch("src.services.grant_reconciliation.get_config_value", return_value="C_OPS"),
        patch("src.services.ops_notify.get_config_value", return_value="C_OPS"),
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-manual")

    release.assert_not_called()
    mark_manual.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=1,
        reconciliation_owner="lambda-manual",
        reconciliation_claimed_at="2026-07-13T12:00:00+00:00",
    )
    assert result == {"statusCode": 202, "result": "manual_review"}


def test_manual_review_notification_failure_raises_before_marker(caplog):
    from src.services.grant_reconciliation import _manual_review

    request = pending_request()
    request.reconciliation_generation = 1
    request.reconciliation_owner = "lambda-manual"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    with (
        patch("src.services.grant_reconciliation._notify_ops", return_value=False),
        patch("src.services.grant_reconciliation.mark_grant_reconciliation_manual_review") as mark_manual,
    ):
        with pytest.raises(RuntimeError, match="hold could not be confirmed"):
            _manual_review(MagicMock(), request)

    mark_manual.assert_not_called()
    assert "req-1" not in caplog.text
    assert "task-1" not in caplog.text


def test_manual_review_marker_failure_raises_after_confirmed_notification(caplog):
    from src.services.grant_reconciliation import _manual_review

    request = pending_request()
    request.reconciliation_generation = 1
    request.reconciliation_owner = "lambda-manual"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    events = []
    with (
        patch(
            "src.services.grant_reconciliation._notify_ops",
            side_effect=lambda *_args: events.append("notify") or True,
        ),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            side_effect=lambda *_args, **_kwargs: events.append("mark") or False,
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=None),
    ):
        with pytest.raises(RuntimeError, match="hold could not be confirmed"):
            _manual_review(MagicMock(), request)

    assert events == ["notify", "mark"]
    assert "req-1" not in caplog.text
    assert "task-1" not in caplog.text


def test_manual_review_ambiguous_marker_reread_confirms_exact_hold():
    from src.services.grant_reconciliation import _manual_review

    request = pending_request()
    request.reconciliation_generation = 1
    request.reconciliation_owner = "lambda-manual"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    held = pending_request()
    held.reconciliation_generation = 1
    held.reconciliation_owner = "lambda-manual"
    held.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    held.reconciliation_manual_review_at = "2026-07-13T12:00:01+00:00"
    events = []

    def ambiguous_marker(*_args, **_kwargs):
        events.append("mark")
        raise RuntimeError("response lost")

    with (
        patch(
            "src.services.grant_reconciliation._notify_ops",
            side_effect=lambda *_args: events.append("notify") or True,
        ),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            side_effect=ambiguous_marker,
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=held),
    ):
        result = _manual_review(MagicMock(), request)

    assert events == ["notify", "mark"]
    assert result == {"statusCode": 202, "result": "manual_review"}


def test_redriver_attempts_every_candidate_and_persists_cursor_on_partial_failure():
    from src.services.grant_reconciliation import redrive_grant_reconciliations

    first = pending_request()
    first.request_id = "redrive-1"
    second = pending_request()
    second.request_id = "redrive-poison"
    third = pending_request()
    third.request_id = "redrive-3"
    cursor = {"request_id": "next-page", "status": "grant_pending"}
    attempted = []

    def enqueue(request_id, *, expected_generation):
        attempted.append((request_id, expected_generation))
        if request_id == "redrive-poison":
            raise RuntimeError("queue unavailable")

    with (
        patch(
            "src.services.grant_reconciliation.get_grant_reconciliation_redrive_cursor",
            return_value=None,
        ),
        patch(
            "src.services.grant_reconciliation.list_grant_reconciliations_for_redrive",
            return_value=([(first, 2), (second, 3), (third, 4)], cursor),
        ) as list_redrive,
        patch(
            "src.services.grant_reconciliation.enqueue_grant_reconciliation",
            side_effect=enqueue,
        ),
        patch(
            "src.services.grant_reconciliation.save_grant_reconciliation_redrive_cursor",
        ) as save_cursor,
    ):
        with pytest.raises(RuntimeError, match="Failed to enqueue 1 grant"):
            redrive_grant_reconciliations()

    list_redrive.assert_called_once_with(
        lease_seconds=60,
        start_key=None,
    )
    assert attempted == [
        ("redrive-1", 2),
        ("redrive-poison", 3),
        ("redrive-3", 4),
    ]
    save_cursor.assert_called_once_with(cursor)


def test_expiry_due_pending_grant_keeps_polling_without_second_revoke():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-expiry-pending")

    provider.revoke_role.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert request.status == "grant_pending"
    assert result == {"statusCode": 202, "result": "pending"}


def test_expiry_due_terminal_success_revokes_again_then_marks_expired():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    events = []
    provider.revoke_role.side_effect = lambda *_args: events.append("second_revoke") or {"success": True}
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
            side_effect=lambda *_args, **_kwargs: events.append("expire") or True,
        ) as expire,
        patch("src.services.grant_reconciliation.transition_grant_pending_request") as transition,
        patch("src.core.approvals.finalize_approval") as finalize,
        patch("src.core.grants.get_account", return_value=None),
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-expiry-success")

    assert events == ["second_revoke", "expire"]
    provider.revoke_role.assert_called_once_with("user@example.com", "100012345678", "AdminAccess")
    expire.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=1,
        reconciliation_owner="lambda-expiry-success",
        schedule_name="revoke-req-1",
        expires_at="2026-07-13T20:01:00+00:00",
    )
    transition.assert_not_called()
    finalize.assert_not_called()
    assert result == {"statusCode": 200, "result": "expired"}


def test_reconciled_expiry_sends_exactly_one_access_ended_dm():
    """The plan's one intentional user-visible change: successful reconciliation
    expiry now DMs the requester with the standard access-ended blocks, matching
    the notification already sent on scheduled expiry via app_revoke."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.revoke_role.return_value = {"success": True}
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.transition_grant_pending_request"),
        patch("src.core.grants.get_account", return_value=None),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-expiry-dm")

    assert result == {"statusCode": 200, "result": "expired"}
    client.chat_postMessage.assert_called_once()
    kwargs = client.chat_postMessage.call_args.kwargs
    assert kwargs["channel"] == "U_REQUESTER"
    # Bare-phrase contract: emit_access_ended appends the em dash + trailing
    # period to `text` itself -- the reason we pass must NOT already carry
    # them, or the message doubles up ("has ended — — expired...").
    assert kwargs["text"].endswith("has ended — expired after reconciliation.")
    assert "AdminAccess" in kwargs["text"]  # pins role_name=request.permission
    assert kwargs["blocks"][0]["text"]["text"].endswith("has ended — expired after reconciliation.")
    assert kwargs["blocks"][1]["elements"][0]["action_id"] == "re_request_access"
    assert kwargs["blocks"][1]["elements"][0]["value"] == "req-1"


def test_reconciled_expiry_dm_failure_does_not_fail_reconciliation():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.revoke_role.return_value = {"success": True}
    client = MagicMock()
    client.chat_postMessage.side_effect = RuntimeError("slack is down")
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.transition_grant_pending_request"),
        patch("src.core.grants.get_account", return_value=None),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-expiry-dm-fail")

    assert result == {"statusCode": 200, "result": "expired"}
    client.chat_postMessage.assert_called_once()


def test_expiry_manual_review_path_stays_silent():
    """Pins the scope of the behavior change: the manual-review exit taken when
    the second revoke is ambiguous must NOT DM the user."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.revoke_role.side_effect = RuntimeError("ambiguous revoke")
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
        ),
        patch("src.services.grant_reconciliation.transition_grant_pending_request"),
        patch("src.services.grant_reconciliation.get_config_value", return_value="C_OPS"),
        patch("src.services.ops_notify.get_config_value", return_value="C_OPS"),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            return_value=True,
        ),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-expiry-manual-review-silent")

    assert result == {"statusCode": 202, "result": "manual_review"}
    # The only chat_postMessage call allowed here is the ops notification, sent
    # to the ops channel/admins -- never a DM to the requester's user id.
    for call in client.chat_postMessage.call_args_list:
        assert call.kwargs.get("channel") != "U_REQUESTER"
        assert "blocks" not in call.kwargs


def test_expiry_ambiguous_write_not_confirmed_stays_silent():
    """Pins the scope of the behavior change: when the expiry write itself is
    ambiguous AND the re-read does not confirm expiry, the function falls into
    _manual_review (the :278 exit) -- immediately adjacent to the emit call --
    and must NOT DM the user."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.revoke_role.return_value = {"success": True}
    client = MagicMock()
    unconfirmed = pending_request()
    unconfirmed.status = "grant_pending"
    with (
        patch(
            "src.services.grant_reconciliation.get_access_request",
            side_effect=[request, unconfirmed],
        ),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
            side_effect=RuntimeError("ambiguous write"),
        ),
        patch("src.services.grant_reconciliation.transition_grant_pending_request"),
        patch("src.services.grant_reconciliation.get_config_value", return_value="C_OPS"),
        patch("src.services.ops_notify.get_config_value", return_value="C_OPS"),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            return_value=True,
        ),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-expiry-ambiguous-write-silent")

    assert result == {"statusCode": 202, "result": "manual_review"}
    for call in client.chat_postMessage.call_args_list:
        assert call.kwargs.get("channel") != "U_REQUESTER"
        assert "blocks" not in call.kwargs


def test_expiry_stale_write_path_stays_silent():
    """Pins the scope of the behavior change: the 'stale' exit (write did not
    confirm expiry, and re-read also did not confirm it) must NOT DM the user."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.revoke_role.return_value = {"success": True}
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
            return_value=False,
        ),
        patch("src.services.grant_reconciliation.transition_grant_pending_request"),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-expiry-stale-silent")

    assert result == {"statusCode": 200, "result": "stale"}
    client.chat_postMessage.assert_not_called()


def test_expiry_due_ambiguous_second_revoke_stays_pending_for_manual_review():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.revoke_role.side_effect = RuntimeError("ambiguous revoke")
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
        ) as expire,
        patch("src.services.grant_reconciliation.transition_grant_pending_request") as transition,
        patch("src.services.grant_reconciliation.get_config_value", return_value="C_OPS"),
        patch("src.services.ops_notify.get_config_value", return_value="C_OPS"),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_manual_review",
            return_value=True,
        ),
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-expiry-ambiguous")

    expire.assert_not_called()
    transition.assert_not_called()
    assert request.status == "grant_pending"
    message = client.chat_postMessage.call_args.kwargs["text"]
    assert "manual review" in message.lower()
    assert "req-1" not in message
    assert "task-1" not in message
    assert result == {"statusCode": 202, "result": "manual_review"}


def test_expiry_tombstone_racing_normal_success_is_requeued():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    raced = pending_request()
    raced.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    raced.reconciliation_generation = 1
    raced.reconciliation_owner = "lambda-race"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    with (
        patch(
            "src.services.grant_reconciliation.get_access_request",
            side_effect=[request, raced],
        ),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            return_value=False,
        ),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-race")

    provider.revoke_role.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    finalize.assert_not_called()
    assert result == {"statusCode": 202, "result": "pending"}


def test_duplicate_or_stale_event_stops_before_provider_poll():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.grant_expiry_due_at = "2026-07-13T20:01:01+00:00"
    provider = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=False,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
    ):
        result = handle_grant_reconciliation_event(event(generation=0), MagicMock(), owner_id="lambda-duplicate")

    provider.check_role_assignment.assert_not_called()
    provider.revoke_role.assert_not_called()
    assert result == {"statusCode": 200, "result": "stale"}


def test_already_advanced_duplicate_stops_without_manual_review_notification():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.reconciliation_generation = 1
    provider = MagicMock()
    client = MagicMock()
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=False,
        ) as claim,
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.get_config_value") as get_config,
    ):
        result = handle_grant_reconciliation_event(event(generation=0), client, owner_id="lambda-duplicate")

    claim.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        expected_generation=0,
        owner_id="lambda-duplicate",
        lease_seconds=60,
        claimed_at="2026-07-13T12:00:00+00:00",
    )
    provider.check_role_assignment.assert_not_called()
    get_config.assert_not_called()
    client.chat_postMessage.assert_not_called()
    assert result == {"statusCode": 200, "result": "stale"}


def test_original_event_reclaims_stale_post_claim_generation_after_crash():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    request.reconciliation_generation = 1
    request.reconciliation_owner = "crashed-owner"
    request.reconciliation_claimed_at = "2026-07-13T11:58:00+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    claimed_at = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=claimed_at,
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ) as claim,
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        patch(
            "src.services.grant_reconciliation.release_grant_reconciliation_claim",
            return_value=True,
        ),
    ):
        result = handle_grant_reconciliation_event(event(generation=0), MagicMock(), owner_id="retry-owner")

    claim.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        expected_generation=0,
        owner_id="retry-owner",
        lease_seconds=60,
        claimed_at="2026-07-13T12:00:00+00:00",
    )
    provider.check_role_assignment.assert_called_once_with("task-1")
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}


def test_ambiguous_claim_requires_exact_claim_timestamp_evidence():
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    initial = pending_request()
    claimed = pending_request()
    claimed.reconciliation_generation = 1
    claimed.reconciliation_owner = "lambda-ambiguous"
    claimed.reconciliation_claimed_at = "2026-07-13T11:59:59+00:00"
    provider = MagicMock()
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch(
            "src.services.grant_reconciliation.get_access_request",
            side_effect=[initial, claimed],
        ),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            side_effect=RuntimeError("claim response lost"),
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
    ):
        result = handle_grant_reconciliation_event(event(), MagicMock(), owner_id="lambda-ambiguous")

    provider.check_role_assignment.assert_not_called()
    assert result == {"statusCode": 200, "result": "stale"}


def test_reconcile_alert_threshold_never_revokes_or_marks_pending_task_failed():
    from src.services.grant_reconciliation import (
        MAX_RECONCILE_ATTEMPTS,
        handle_grant_reconciliation_event,
    )

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    request.reconciliation_generation = MAX_RECONCILE_ATTEMPTS - 1
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.transition_grant_pending_request") as transition,
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
            return_value=True,
        ) as mark_alerted,
        patch("src.services.grant_reconciliation.get_config_value", return_value="C_OPS"),
        patch("src.services.ops_notify.get_config_value", return_value="C_OPS"),
    ):
        result = handle_grant_reconciliation_event(
            event(generation=MAX_RECONCILE_ATTEMPTS - 1),
            client,
            owner_id="lambda-threshold",
        )

    provider.revoke_role.assert_not_called()
    transition.assert_not_called()
    mark_alerted.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=MAX_RECONCILE_ATTEMPTS,
        reconciliation_owner="lambda-threshold",
        reconciliation_claimed_at=request.reconciliation_claimed_at,
    )
    enqueue.assert_not_called()
    message = client.chat_postMessage.call_args.kwargs["text"]
    assert "pending" in message.lower()
    assert "req-1" not in message
    assert "task-1" not in message
    assert result == {"statusCode": 202, "result": "pending_alerted"}


def test_threshold_notification_failure_raises_before_marker(caplog):
    from src.services.grant_reconciliation import _handle_alert_threshold

    request = pending_request()
    request.reconciliation_generation = 5
    request.reconciliation_owner = "lambda-threshold"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    with (
        patch(
            "src.services.grant_reconciliation.notify_reconciliation_operators",
            return_value=False,
        ),
        patch("src.services.grant_reconciliation.mark_grant_reconciliation_alerted") as mark_alerted,
    ):
        with pytest.raises(RuntimeError, match="hold could not be confirmed"):
            _handle_alert_threshold(request, MagicMock())

    mark_alerted.assert_not_called()
    assert "req-1" not in caplog.text
    assert "task-1" not in caplog.text


def test_threshold_marker_failure_raises_after_confirmed_notification(caplog):
    from src.services.grant_reconciliation import _handle_alert_threshold

    request = pending_request()
    request.reconciliation_generation = 5
    request.reconciliation_owner = "lambda-threshold"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    events = []
    with (
        patch(
            "src.services.grant_reconciliation.notify_reconciliation_operators",
            side_effect=lambda *_args, **_kwargs: events.append("notify") or True,
        ),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
            side_effect=lambda *_args, **_kwargs: events.append("mark") or False,
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=None),
    ):
        with pytest.raises(RuntimeError, match="hold could not be confirmed"):
            _handle_alert_threshold(request, MagicMock())

    assert events == ["notify", "mark"]
    assert "req-1" not in caplog.text
    assert "task-1" not in caplog.text


def test_threshold_ambiguous_marker_reread_confirms_exact_hold():
    from src.services.grant_reconciliation import _handle_alert_threshold

    request = pending_request()
    request.reconciliation_generation = 5
    request.reconciliation_owner = "lambda-threshold"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    held = pending_request()
    held.reconciliation_generation = 5
    held.reconciliation_owner = "lambda-threshold"
    held.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    held.reconciliation_alerted_at = "2026-07-13T12:00:01+00:00"
    events = []

    def ambiguous_marker(*_args, **_kwargs):
        events.append("mark")
        raise RuntimeError("response lost")

    with (
        patch(
            "src.services.grant_reconciliation.notify_reconciliation_operators",
            side_effect=lambda *_args, **_kwargs: events.append("notify") or True,
        ),
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
            side_effect=ambiguous_marker,
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=held),
    ):
        result = _handle_alert_threshold(request, MagicMock())

    assert events == ["notify", "mark"]
    assert result == {"statusCode": 202, "result": "pending_alerted"}


def test_reconcile_threshold_durable_alert_blocks_duplicate_before_provider_poll(caplog):
    from src.services.grant_reconciliation import (
        MAX_RECONCILE_ATTEMPTS,
        handle_grant_reconciliation_event,
    )

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    request.reconciliation_generation = MAX_RECONCILE_ATTEMPTS - 1
    request.reconciliation_alerted_at = "2026-07-13T08:05:00+00:00"
    client = MagicMock()
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=False,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.transition_grant_pending_request") as transition,
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
            return_value=False,
        ),
    ):
        result = handle_grant_reconciliation_event(
            event(generation=MAX_RECONCILE_ATTEMPTS - 1),
            client,
            owner_id="lambda-threshold",
        )

    transition.assert_not_called()
    provider.revoke_role.assert_not_called()
    provider.check_role_assignment.assert_not_called()
    client.chat_postMessage.assert_not_called()
    assert "req-1" not in caplog.text
    assert result == {"statusCode": 200, "result": "stale"}


def test_manual_restart_after_alert_opens_next_bounded_generation_window():
    from src.services.grant_reconciliation import (
        MAX_RECONCILE_ATTEMPTS,
        handle_grant_reconciliation_event,
    )

    request = pending_request()
    request.reconciliation_generation = MAX_RECONCILE_ATTEMPTS
    request.reconciliation_alerted_at = "2026-07-13T08:05:00+00:00"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    with (
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        patch("src.services.grant_reconciliation.mark_grant_reconciliation_alerted") as mark_alerted,
    ):
        result = handle_grant_reconciliation_event(
            event(generation=MAX_RECONCILE_ATTEMPTS),
            MagicMock(),
            owner_id="lambda-manual-restart",
        )

    enqueue.assert_called_once_with(
        "req-1",
        expected_generation=MAX_RECONCILE_ATTEMPTS + 1,
    )
    mark_alerted.assert_not_called()
    assert result == {"statusCode": 202, "result": "pending"}


@pytest.mark.parametrize(
    "bad_event",
    [
        {},
        {"action": "reconcile_grant", "request_id": "", "generation": 0},
        {"action": "reconcile_grant", "request_id": "req", "generation": -1},
    ],
)
def test_reconcile_rejects_invalid_internal_event(bad_event):
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    with pytest.raises(ValueError):
        handle_grant_reconciliation_event(bad_event, MagicMock(), owner_id="lambda-1")
