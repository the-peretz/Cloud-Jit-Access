from unittest.mock import ANY, MagicMock, patch
from datetime import datetime, timezone

import pytest

from src.handlers.actions import handle_approve_lazy
from src.models.request import AccessRequest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")


BODY = {
    "user": {"id": "U_ADMIN"},
    "actions": [{"value": "req-1"}],
    "channel": {"id": "C_APPROVALS"},
    "message": {"ts": "123.456"},
}


@pytest.fixture(autouse=True)
def _persist_safety_metadata():
    with patch(
        "src.core.approvals.persist_processing_grant_safety",
        return_value=True,
    ):
        yield


def request(status="pending"):
    value = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
        status=status,
        created_at="2026-07-13T08:00:00+00:00",
    )
    return value


def account():
    return {
        "account_id": "100012345678",
        "account_name": "Production",
        "cloud_provider": "alicloud",
        "available_roles": [
            {"name": "AdminAccess", "time_limited": False},
        ],
    }


def time_limited_account():
    value = account()
    value["available_roles"] = [
        {
            "name": "AdminAccess",
            "time_limited": True,
            "duration_hours": 12,
        }
    ]
    return value


def test_time_limited_safety_is_persisted_before_provider_mutation():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    respond = MagicMock()
    events = []

    def schedule(req, *_args):
        events.append("schedule")
        req.scheduler_arn = "arn:schedule"
        req.expires_at = "2026-07-13T20:00:00+00:00"

    def persist(*_args, **_kwargs):
        events.append("persist")
        return True

    provider.assign_role.side_effect = lambda *_args, **_identifiers: (
        events.append("provider")
        or {
            "status": "pending",
            "success": False,
            "operation_id": "task-1",
        }
    )
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch(
            "src.core.approvals.persist_processing_grant_safety",
            side_effect=persist,
        ),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.enqueue_grant_reconciliation"),
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    assert events == ["schedule", "persist", "provider"]


def test_safety_schedule_failure_stops_before_provider_mutation():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch(
            "src.core.approvals.maybe_schedule_revocation",
            side_effect=RuntimeError("scheduler unavailable"),
        ),
        patch("src.core.approvals.persist_processing_grant_safety") as persist,
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    persist.assert_not_called()
    provider.assign_role.assert_not_called()


def test_verified_synchronous_failure_cancels_schedule_before_failed_write():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    events = []

    def schedule(req, *_args):
        events.append("schedule")
        req.scheduler_arn = "arn:schedule"
        req.expires_at = "2026-07-13T20:00:00+00:00"

    provider.assign_role.side_effect = lambda *_args, **_identifiers: (
        events.append("provider")
        or {
            "status": "failure",
            "success": False,
        }
    )
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch(
            "src.core.approvals.persist_processing_grant_safety",
            side_effect=lambda *_args, **_kwargs: events.append("persist") or True,
        ),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch(
            "src.core.approvals.cancel_revocation_schedule",
            side_effect=lambda *_args: events.append("cancel") or True,
        ),
        patch(
            "src.core.approvals.transition_processing_request",
            side_effect=lambda *_args, **_kwargs: events.append("transition") or True,
        ) as transition,
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    assert events == ["schedule", "persist", "provider", "cancel", "transition"]
    assert transition.call_args.kwargs == {
        "attempt_id": "attempt-1",
        "status": "failed",
        "clear_schedule": True,
    }


def test_unproven_safety_persistence_ambiguity_stops_before_provider_mutation():
    current = request()
    stored = request("processing")
    stored.processing_attempt_id = "attempt-1"
    provider = MagicMock()
    without_existing_assignment(provider)

    def schedule(req, *_args):
        req.scheduler_arn = "arn:schedule"
        req.expires_at = "2026-07-13T20:00:00+00:00"

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[current, stored]),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch(
            "src.core.approvals.persist_processing_grant_safety",
            side_effect=RuntimeError("ambiguous write"),
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    provider.assign_role.assert_not_called()


def test_pending_without_operation_id_is_bounded_before_provider_returns():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    events = []

    def schedule(req, *_args):
        events.append("schedule")
        req.scheduler_arn = "arn:schedule"
        req.expires_at = "2026-07-13T20:00:00+00:00"

    provider.assign_role.side_effect = lambda *_args, **_identifiers: (
        events.append("provider")
        or {
            "status": "pending",
            "success": False,
        }
    )
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch(
            "src.core.approvals.persist_processing_grant_safety",
            side_effect=lambda *_args, **_kwargs: events.append("persist") or True,
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    assert events == ["schedule", "persist", "provider"]


def button_texts(respond):
    calls = [item for item in respond.call_args_list if item.kwargs.get("replace_original") is True]
    blocks = calls[-1].kwargs["blocks"]
    return {
        element["text"]["text"]
        for block in blocks
        for element in block.get("elements", [])
        if element.get("type") == "button"
    }


def test_fresh_processing_click_only_refreshes_check_action():
    current = request("processing")
    current.processing_attempt_id = "active-attempt"
    current.processing_started_at = "2026-07-13T12:00:00+00:00"
    provider = MagicMock()
    without_existing_assignment(provider)
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="new-attempt"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=False) as claim_processing,
        patch("src.core.approvals.get_provider", return_value=provider),
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    claim_processing.assert_called_once_with(
        "req-1",
        approver_id="U_ADMIN",
        attempt_id="new-attempt",
        lease_seconds=600,
        approval_started_at=ANY,
    )
    provider.assign_role.assert_not_called()
    assert button_texts(respond) == {"Check / retry grant"}


def test_stale_processing_is_reclaimed_and_fenced_to_new_attempt():
    current = request("processing")
    current.processing_attempt_id = "old-attempt"
    current.processing_started_at = "2026-07-13T10:00:00+00:00"
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "pending", "success": False}
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="new-attempt"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request") as transition,
        patch(
            "src.core.approvals._utc_now",
            return_value=datetime(2026, 7, 13, 10, 2, tzinfo=timezone.utc),
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    provider.assign_role.assert_called_once()
    transition.assert_not_called()
    assert current.processing_attempt_id == "new-attempt"
    assert button_texts(respond) == {"Check / retry grant"}


def _stale_time_limited_processing(attempt_id="old-attempt"):
    current = request("processing")
    current.processing_attempt_id = attempt_id
    current.processing_started_at = "2026-07-13T10:00:00+00:00"
    current.grant_started_at = "2026-07-13T10:01:00+00:00"
    current.granted_at = current.grant_started_at
    current.scheduler_arn = "arn:schedule/group/revoke-req-1"
    current.scheduler_name = "revoke-req-1"
    current.expires_at = "2026-07-13T22:01:00+00:00"
    return current


def test_stale_no_operation_retry_reuses_original_safety_deadline():
    stale = _stale_time_limited_processing()
    reclaimed = _stale_time_limited_processing("new-attempt")
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "pending", "success": False}
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="new-attempt"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[stale, reclaimed]) as get_request,
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.persist_processing_grant_safety") as persist,
        patch("src.core.approvals.transition_processing_request") as transition,
        patch(
            "src.core.approvals._utc_now",
            return_value=datetime(2026, 7, 13, 10, 2, tzinfo=timezone.utc),
        ),
        patch(
            "src.core.approvals._utc_now",
            return_value=datetime(2026, 7, 13, 10, 2, tzinfo=timezone.utc),
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    assert get_request.call_args_list[-1].kwargs == {"consistent": True}
    schedule.assert_not_called()
    persist.assert_not_called()
    provider.assign_role.assert_called_once()
    transition.assert_not_called()
    assert reclaimed.grant_started_at == "2026-07-13T10:01:00+00:00"
    assert reclaimed.expires_at == "2026-07-13T22:01:00+00:00"
    assert button_texts(respond) == {"Check / retry grant"}


def test_response_lost_stale_retry_reuses_deadline_and_can_finalize():
    stale = _stale_time_limited_processing()
    reclaimed = _stale_time_limited_processing("new-attempt")
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "success", "success": True}

    with (
        patch("src.core.approvals.uuid4", return_value="new-attempt"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[stale, reclaimed]),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.persist_processing_grant_safety") as persist,
        patch("src.core.approvals.transition_processing_request", return_value=True) as transition,
        patch("src.core.approvals.finalize_approval") as finalize,
        patch(
            "src.core.approvals._utc_now",
            return_value=datetime(2026, 7, 13, 10, 2, tzinfo=timezone.utc),
        ),
        patch(
            "src.core.approvals._utc_now",
            return_value=datetime(2026, 7, 13, 10, 2, tzinfo=timezone.utc),
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    schedule.assert_not_called()
    persist.assert_not_called()
    transition.assert_called_once_with(
        "req-1",
        attempt_id="new-attempt",
        status="granted",
        operation_id=None,
    )
    finalized = finalize.call_args.args[0]
    assert finalized.grant_started_at == "2026-07-13T10:01:00+00:00"
    assert finalized.expires_at == "2026-07-13T22:01:00+00:00"


def test_stale_reclaim_stops_when_consistent_reload_loses_attempt_fence():
    stale = _stale_time_limited_processing()
    raced = _stale_time_limited_processing("different-attempt")
    provider = MagicMock()
    without_existing_assignment(provider)

    with (
        patch("src.core.approvals.uuid4", return_value="new-attempt"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[stale, raced]),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    provider.assign_role.assert_not_called()


def test_provider_pending_operation_becomes_non_deniable_grant_pending():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    respond = MagicMock()

    events = []

    def schedule(pending_request, *_args):
        events.append("schedule")
        assert pending_request.grant_started_at is not None
        pending_request.scheduler_arn = "arn:schedule"
        pending_request.expires_at = "2026-07-13T20:00:00+00:00"

    def transition(*_args, **_kwargs):
        events.append("persist")
        return True

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account()) as get_account,
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request", side_effect=transition) as transition,
        patch("src.core.approvals.finalize_approval") as finalize,
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch(
            "src.core.approvals.enqueue_grant_reconciliation",
            side_effect=lambda *_args, **_kwargs: events.append("enqueue"),
        ) as enqueue,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    transition.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        status="grant_pending",
        operation_id="task-1",
        grant_started_at=current.grant_started_at,
        scheduler_arn="arn:schedule",
        expires_at="2026-07-13T20:00:00+00:00",
    )
    assert current.granted_at == current.grant_started_at
    assert events == ["schedule", "persist", "enqueue"]
    get_account.assert_called_once()
    enqueue.assert_called_once_with("req-1", expected_generation=0)
    finalize.assert_not_called()
    assert button_texts(respond) == {"Check grant status"}


def test_grant_pending_click_only_enqueues_fenced_background_check():
    current = request("grant_pending")
    current.processing_attempt_id = "attempt-1"
    current.provider_operation_id = "task-1"
    current.reconciliation_generation = 2
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    provider.assign_role.assert_not_called()
    provider.check_role_assignment.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=2)
    finalize.assert_not_called()


def test_provider_exception_remains_processing_and_never_offers_deny():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.side_effect = RuntimeError("outcome unknown")
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request") as transition,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    transition.assert_not_called()
    assert button_texts(respond) == {"Check / retry grant"}


def test_inconsistent_provider_success_result_stays_processing():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "success", "success": False}
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request") as transition,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    transition.assert_not_called()
    assert button_texts(respond) == {"Check / retry grant"}


def test_old_owner_cannot_finalize_after_processing_reclaim():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "success", "success": True}

    with (
        patch("src.core.approvals.uuid4", return_value="old-attempt"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request", return_value=False),
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    finalize.assert_not_called()


def test_ambiguous_granted_write_is_reconciled_by_exact_attempt_state():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "success", "success": True}

    def load_request(*_args, **_kwargs):
        return current

    def transition(*_args, **_kwargs):
        current.status = "granted"
        current.processing_attempt_id = "attempt-1"
        raise RuntimeError("write response lost")

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=load_request) as get_request,
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request", side_effect=transition),
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    assert get_request.call_args_list[-1].kwargs == {"consistent": True}
    finalize.assert_called_once()


def test_ambiguous_processing_claim_continues_only_for_exact_attempt():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "pending", "success": False}

    def ambiguous_claim(*_args, **_kwargs):
        current.status = "processing"
        current.processing_attempt_id = "attempt-1"
        raise RuntimeError("claim response lost")

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current) as get_request,
        patch("src.core.approvals.claim_request_processing", side_effect=ambiguous_claim),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    assert get_request.call_args_list[-1].kwargs == {"consistent": True}
    provider.assign_role.assert_called_once()


def test_ambiguous_grant_pending_write_reconciles_exact_operation():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    respond = MagicMock()

    def ambiguous_transition(*_args, **_kwargs):
        current.status = "grant_pending"
        current.processing_attempt_id = "attempt-1"
        current.provider_operation_id = "task-1"
        raise RuntimeError("result response lost")

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch(
            "src.core.approvals.transition_processing_request",
            side_effect=ambiguous_transition,
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    assert button_texts(respond) == {"Check grant status"}


def test_schedule_survives_ambiguous_grant_pending_write_and_still_enqueues():
    current = request()
    time_limited_account = {
        **account(),
        "available_roles": [{"name": "AdminAccess", "time_limited": True, "duration_hours": 12}],
    }
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }

    def schedule(pending_request, *_args):
        pending_request.scheduler_arn = "arn:original-schedule"
        pending_request.expires_at = "2026-07-13T20:00:00+00:00"

    def ambiguous_transition(*_args, **_kwargs):
        current.status = "grant_pending"
        current.processing_attempt_id = "attempt-1"
        current.provider_operation_id = "task-1"
        raise RuntimeError("write response lost")

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=time_limited_account),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch(
            "src.core.approvals.transition_processing_request",
            side_effect=ambiguous_transition,
        ),
        patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue,
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    assert current.scheduler_arn == "arn:original-schedule"
    assert current.expires_at == "2026-07-13T20:00:00+00:00"
    enqueue.assert_called_once_with("req-1", expected_generation=0)


def test_manual_click_never_competes_with_background_failure_transition():
    current = request("grant_pending")
    current.processing_attempt_id = "attempt-1"
    current.provider_operation_id = "task-1"
    current.reconciliation_generation = 1
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "operation_id": "task-1",
    }
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    provider.assign_role.assert_not_called()
    provider.check_role_assignment.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert button_texts(respond) == {"Check grant status"}


def test_grant_pending_operation_still_pending_keeps_check_only():
    current = request("grant_pending")
    current.processing_attempt_id = "attempt-1"
    current.provider_operation_id = "task-1"
    current.reconciliation_generation = 3
    provider = MagicMock()
    without_existing_assignment(provider)
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    provider.assign_role.assert_not_called()
    provider.check_role_assignment.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=3)
    assert button_texts(respond) == {"Check grant status"}


def test_manual_click_restarts_alerted_reconciliation_before_enqueue():
    current = request("grant_pending")
    current.processing_attempt_id = "attempt-1"
    current.provider_operation_id = "task-1"
    current.reconciliation_generation = 5
    current.reconciliation_owner = "old-worker"
    current.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    current.reconciliation_alerted_at = "2026-07-13T12:01:00+00:00"
    respond = MagicMock()
    events = []

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch(
            "src.core.approvals.restart_grant_reconciliation_after_manual_review",
            side_effect=lambda *_args, **_kwargs: events.append("restart") or True,
        ) as restart,
        patch(
            "src.core.approvals.enqueue_grant_reconciliation",
            side_effect=lambda *_args, **_kwargs: events.append("enqueue"),
        ) as enqueue,
    ):
        handle_approve_lazy(BODY, MagicMock(), respond)

    restart.assert_called_once_with(
        "req-1",
        attempt_id="attempt-1",
        operation_id="task-1",
        reconciliation_generation=5,
    )
    enqueue.assert_called_once_with("req-1", expected_generation=5)
    assert events == ["restart", "enqueue"]
    assert button_texts(respond) == {"Check grant status"}


def test_manual_check_enqueue_failure_notifies_operators_without_identifiers():
    current = request("grant_pending")
    current.processing_attempt_id = "attempt-1"
    current.provider_operation_id = "task-1"
    current.reconciliation_generation = 4
    client = MagicMock()
    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch(
            "src.core.approvals.enqueue_grant_reconciliation",
            side_effect=RuntimeError("queue unavailable"),
        ),
        patch(
            "src.core.approvals.notify_reconciliation_operators",
        ) as notify_ops,
    ):
        handle_approve_lazy(BODY, client, MagicMock())

    notify_ops.assert_called_once_with(client, reason="enqueue_failed")


def test_initial_enqueue_failure_notifies_operators_without_identifiers():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    client = MagicMock()
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch(
            "src.core.approvals.enqueue_grant_reconciliation",
            side_effect=RuntimeError("queue unavailable"),
        ),
        patch(
            "src.core.approvals.notify_reconciliation_operators",
        ) as notify_ops,
    ):
        handle_approve_lazy(BODY, client, MagicMock())

    notify_ops.assert_called_once_with(client, reason="enqueue_failed")


def test_double_click_during_processing_calls_provider_once():
    current = request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"status": "pending", "success": False}
    claims = iter([True, False])

    def claim(*_args, **_kwargs):
        claimed = next(claims)
        if claimed:
            current.status = "processing"
            current.processing_attempt_id = "attempt-1"
        return claimed

    with (
        patch("src.core.approvals.uuid4", side_effect=["attempt-1", "attempt-2"]),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", side_effect=claim),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    provider.assign_role.assert_called_once()
