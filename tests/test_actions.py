import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, call, patch

import pytest

from src.handlers.actions import (
    ack_deny_submission,
    handle_approve,
    handle_approve_lazy,
    handle_deny_modal_open,
    handle_deny_submission,
    handle_deny_submission_lazy,
)
from src.models.request import AccessRequest

from tests.support.provider_stubs import SNAPSHOT, without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")


APPROVAL_BODY = {
    "user": {"id": "U_ADMIN"},
    "actions": [{"value": "req-1"}],
    "message": {"ts": "123.456"},
    "channel": {"id": "C_APPROVALS"},
}


@pytest.fixture(autouse=True)
def _default_finalization_claim():
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-test"),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
    ):
        yield


def _make_request(status="pending"):
    return AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
        status=status,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def _make_account(*, cloud_provider="tencent", account_id="100012345678"):
    return {
        "account_id": account_id,
        "account_name": "Production-Main",
        "cloud_provider": cloud_provider,
        "available_roles": [
            {
                "name": "AdminPermissions",
                "time_limited": True,
                "duration_hours": 12,
            }
        ],
    }


def _replace_original_calls(respond):
    return [item for item in respond.call_args_list if item.kwargs.get("replace_original") is True]


def _action_ids(blocks):
    return {
        element["action_id"]
        for block in blocks
        if block.get("type") == "actions"
        for element in block.get("elements", [])
    }


def _button_texts(blocks):
    return {
        element["text"]["text"]
        for block in blocks
        if block.get("type") == "actions"
        for element in block.get("elements", [])
    }


def test_reclaimed_processing_safety_rejects_expired_deadline(monkeypatch):
    import src.core.approvals as actions
    from src.core.approvals import _reclaimed_processing_safety_state

    request = _make_request("processing")
    request.grant_started_at = "2026-07-13T08:00:00+00:00"
    request.granted_at = request.grant_started_at
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-1"
    request.scheduler_name = "revoke-req-1"
    request.expires_at = "2026-07-13T20:00:00+00:00"

    monkeypatch.setattr(
        actions,
        "_utc_now",
        lambda: datetime(2026, 7, 13, 20, 0, 1, tzinfo=timezone.utc),
        raising=False,
    )

    assert _reclaimed_processing_safety_state(request, time_limited=True) is None


def test_approve_rejects_non_admin_without_side_effects():
    body = {**APPROVAL_BODY, "user": {"id": "U_OTHER"}}
    client = MagicMock()
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as get_config,
        patch("src.core.approvals.get_access_request") as get_request,
        patch("src.core.approvals.transition_request_status") as transition,
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
    ):
        handle_approve_lazy(body, client, respond)

    get_config.assert_called_once_with("admin_users", consistent=True)
    get_request.assert_not_called()
    transition.assert_not_called()
    get_provider.assert_not_called()
    notify_requester.assert_not_called()
    schedule.assert_not_called()
    respond.assert_called_once_with(
        text="Not authorized to approve access requests.",
        response_type="ephemeral",
        replace_original=False,
    )


@pytest.mark.parametrize(
    "configured_admins",
    [None, "U_ADMIN", [], ["U_ADMIN", ""], ["U_ADMIN", "  "], ["U_ADMIN", 123]],
)
def test_wrong_shaped_admin_config_fails_closed(configured_admins):
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=configured_admins),
        patch("src.core.approvals.get_access_request") as get_request,
        patch("src.core.approvals.transition_request_status") as transition,
        patch("src.core.approvals.get_provider") as get_provider,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_request.assert_not_called()
    transition.assert_not_called()
    get_provider.assert_not_called()
    assert "Not authorized" in respond.call_args.kwargs["text"]
    assert respond.call_args.kwargs["response_type"] == "ephemeral"
    assert respond.call_args.kwargs["replace_original"] is False


def test_missing_request_is_reported_without_work():
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=None),
        patch("src.core.approvals.transition_request_status") as transition,
        patch("src.core.approvals.get_provider") as get_provider,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    transition.assert_not_called()
    get_provider.assert_not_called()
    assert "could not be found" in respond.call_args.kwargs["text"]
    assert respond.call_args.kwargs["response_type"] == "ephemeral"


def test_request_load_exception_notifies_actor_without_downstream_work(caplog):
    secret = "DYNAMO_SECRET_SENTINEL"
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=RuntimeError(secret)),
        patch("src.core.approvals.transition_request_status") as transition,
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    transition.assert_not_called()
    get_provider.assert_not_called()
    notify_requester.assert_not_called()
    schedule.assert_not_called()
    respond.assert_called_once_with(
        text="Unable to load this access request. Please retry or ask for manual review.",
        response_type="ephemeral",
        replace_original=False,
    )
    assert "req-1" in caplog.text
    assert "RuntimeError" in caplog.text
    assert secret not in caplog.text


def test_one_click_approval_grants_and_finalizes_without_duplicate_work():
    request = _make_request()
    account = _make_account()
    events = []
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.side_effect = lambda *_args, **_identifiers: events.append("provider") or {"success": True}

    def respond_action(**kwargs):
        if kwargs.get("replace_original"):
            events.append(kwargs["text"])

    respond = MagicMock(side_effect=respond_action)

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    def schedule_request(scheduled_request, _account, _permission):
        events.append("schedule")
        scheduled_request.scheduler_arn = "arn:aws:scheduler:example"
        scheduled_request.expires_at = "2026-07-14T12:00:00+00:00"

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True) as claim_processing,
        patch("src.core.approvals.transition_processing_request", return_value=True) as provider_transition,
        patch("src.core.approvals.transition_request_status", side_effect=transition_request) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule_request) as schedule,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
            return_value=True,
        ) as persist_schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    provider.assign_role.assert_called_once_with("user@example.com", "100012345678", "AdminPermissions", **SNAPSHOT)
    assert events.index("Approval in progress") < events.index("schedule")
    assert events.index("schedule") < events.index("provider")
    assert events.index("provider") < events.index("Finalizing approved access")
    claim_processing.assert_called_once()
    provider_transition.assert_called_once_with(
        "req-1",
        attempt_id="attempt-test",
        status="granted",
        operation_id=None,
    )
    assert [item.kwargs["status"] for item in transition.call_args_list] == ["approved"]
    schedule.assert_called_once_with(request, account, "AdminPermissions")
    persist_schedule.assert_called_once_with(
        "req-1",
        "arn:aws:scheduler:example",
        "2026-07-14T12:00:00+00:00",
        finalization_attempt_id="attempt-test",
    )
    notify_requester.assert_called_once()
    final_blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _action_ids(final_blocks) == set()
    assert "approved" in str(final_blocks).lower()


def test_time_limited_approval_uses_one_provider_identity_snapshot():
    request = _make_request()
    account = _make_account()
    respond = MagicMock()
    provider_calls = []

    class SnapshotProvider:
        def has_direct_assignment(self, **_kwargs):
            return False

        def prepare_role_assignment(self, email, account_id, role_name):
            provider_calls.append(("prepare", email, account_id, role_name))
            return {
                "success": True,
                "provider_principal_id": "uid-original",
                "provider_permission_id": "rc-original",
            }

        def assign_role(self, email, account_id, role_name, **kwargs):
            provider_calls.append(("assign", email, account_id, role_name, kwargs))
            return {"success": True}

    def schedule_request(scheduled_request, _account, _permission):
        assert scheduled_request.provider_principal_id == "uid-original"
        assert scheduled_request.provider_permission_id == "rc-original"
        scheduled_request.scheduler_arn = "arn:schedule/group/revoke-req-1"
        scheduled_request.scheduler_name = "revoke-req-1"
        scheduled_request.expires_at = "2026-07-14T12:00:00+00:00"

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch(
            "src.core.approvals.persist_processing_grant_safety",
            return_value=True,
        ) as persist_safety,
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=SnapshotProvider()),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule_request),
        patch("src.core.approvals.send_request_result"),
        patch("src.core.approvals.update_request_schedule_metadata", return_value=True),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    assert provider_calls == [
        ("prepare", "user@example.com", "100012345678", "AdminPermissions"),
        (
            "assign",
            "user@example.com",
            "100012345678",
            "AdminPermissions",
            {
                "provider_principal_id": "uid-original",
                "provider_permission_id": "rc-original",
            },
        ),
    ]
    assert persist_safety.call_args.kwargs["provider_principal_id"] == "uid-original"
    assert persist_safety.call_args.kwargs["provider_permission_id"] == "rc-original"


def test_approve_updates_message_before_provider_call():
    request = _make_request()
    events = []
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.side_effect = lambda *_args, **_identifiers: events.append("provider") or {"success": True}

    def respond(**kwargs):
        if kwargs.get("replace_original") is True:
            events.append("replace-original")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.send_request_result"),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    assert events[:2] == ["replace-original", "provider"]


def test_provider_failure_returns_to_failed_with_retry_and_deny(caplog):
    request = _make_request()
    provider = MagicMock()
    without_existing_assignment(provider)
    secret = "PROVIDER_RESULT_SECRET_SENTINEL"
    provider.assign_role.return_value = {"success": False, "error": secret}
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True) as claim_processing,
        patch("src.core.approvals.transition_processing_request", return_value=True) as provider_transition,
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    claim_processing.assert_called_once()
    provider_transition.assert_called_once_with("req-1", attempt_id="attempt-test", status="failed")
    notify_requester.assert_not_called()
    schedule.assert_called_once()
    final_blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _action_ids(final_blocks) == {"approve_request", "deny_request"}
    assert "req-1" in caplog.text
    assert "provider_declined" in caplog.text
    assert secret not in caplog.text
    actor_texts = [
        item.kwargs["text"] for item in respond.call_args_list if item.kwargs.get("response_type") == "ephemeral"
    ]
    assert actor_texts
    assert all(secret not in text for text in actor_texts)


def test_provider_exception_stays_processing_without_deny(caplog):
    request = _make_request()
    provider = MagicMock()
    without_existing_assignment(provider)
    secret = "PROVIDER_EXCEPTION_SECRET_SENTINEL"
    provider.assign_role.side_effect = RuntimeError(secret)
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request") as transition,
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    transition.assert_not_called()
    notify_requester.assert_not_called()
    schedule.assert_called_once()
    final_blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _action_ids(final_blocks) == {"approve_request"}
    assert _button_texts(final_blocks) == {"Check / retry grant"}
    assert "req-1" in caplog.text
    assert "provider_exception" in caplog.text
    assert "RuntimeError" in caplog.text
    assert secret not in caplog.text
    assert "Traceback" not in caplog.text


def test_false_claim_stops_provider_and_refreshes_current_state():
    initial = _make_request("pending")
    current = _make_request("processing")
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[initial, current]) as get_request,
        patch("src.core.approvals.claim_request_processing", return_value=False),
        patch("src.core.approvals.get_provider") as get_provider,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    assert get_request.call_count == 2
    get_provider.assert_not_called()
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert "processing" in str(blocks).lower()


@pytest.mark.parametrize("grant_transition", [False, RuntimeError("database unavailable")])
def test_failed_processing_to_granted_transition_stops_safely(grant_transition):
    request = _make_request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": True}
    respond = MagicMock()

    def transition_request(_request_id, *, status, **_kwargs):
        if isinstance(grant_transition, Exception):
            raise grant_transition
        return grant_transition

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", side_effect=transition_request) as transition,
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    provider.assign_role.assert_called_once()
    assert transition.call_count == 1
    assert transition.call_args.kwargs["status"] == "granted"
    notify_requester.assert_not_called()
    schedule.assert_called_once()
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _button_texts(blocks) == {"Check / retry grant"}


@pytest.mark.parametrize("status", ["processing", "approved", "denied", "executed", "expired"])
def test_stale_approval_states_skip_provider_and_render_current_state(status):
    request = _make_request(status)
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=False),
        patch("src.core.approvals.transition_request_status") as transition,
        patch("src.core.approvals.get_provider") as get_provider,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    transition.assert_not_called()
    get_provider.assert_not_called()
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert status in str(blocks).lower()


def test_granted_click_skips_provider_and_resumes_finalization():
    request = _make_request("granted")
    account = _make_account()
    respond = MagicMock()

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
        ) as persist_schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    assert transition.call_args_list == [
        call(
            "req-1",
            expected_statuses=("finalizing",),
            status="approved",
            approver_id="U_ADMIN",
            resolved=True,
            finalization_attempt_id="attempt-test",
        ),
    ]
    schedule.assert_called_once_with(request, account, "AdminPermissions")
    persist_schedule.assert_not_called()
    notify_requester.assert_called_once()
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _action_ids(blocks) == set()
    assert "approved" in str(blocks).lower()


@pytest.mark.parametrize("failure_stage", ["account", "schedule", "metadata"])
def test_finalization_failure_returns_to_granted_with_retry_only(failure_stage):
    request = _make_request("granted")
    account = _make_account()
    respond = MagicMock()
    schedule = MagicMock()
    persist_schedule = MagicMock(return_value=True)

    if failure_stage == "account":
        account = None
    elif failure_stage == "schedule":
        schedule.side_effect = RuntimeError("scheduler unavailable")
    else:
        schedule.side_effect = lambda req, *_args: (
            setattr(req, "scheduler_arn", "arn:aws:scheduler:example"),
            setattr(req, "expires_at", "2026-07-14T12:00:00+00:00"),
        )
        persist_schedule.return_value = False

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", side_effect=[True, True]) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation", schedule),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
            persist_schedule,
        ),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    assert [item.kwargs["status"] for item in transition.call_args_list] == [
        "granted",
    ]
    notify_requester.assert_not_called()
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _button_texts(blocks) == {"Retry finalization"}
    assert _action_ids(blocks) == {"approve_request"}


@pytest.mark.parametrize("claim_result", [False, RuntimeError("database unavailable")])
def test_failed_finalizing_claim_stops_all_finalization_work(claim_result):
    request = _make_request("granted")
    current = _make_request("finalizing")
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[request, current, current]),
        patch(
            "src.core.approvals.claim_request_finalization",
            return_value=claim_result if not isinstance(claim_result, Exception) else None,
            side_effect=claim_result if isinstance(claim_result, Exception) else None,
        ) as claim_finalization,
        patch("src.core.approvals.transition_request_status") as transition,
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
        ) as persist_schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    claim_finalization.assert_called_once()
    transition.assert_not_called()
    get_provider.assert_not_called()
    get_account.assert_not_called()
    schedule.assert_not_called()
    persist_schedule.assert_not_called()
    notify_requester.assert_not_called()
    assert "finalizing" in str(_replace_original_calls(respond)[-1]).lower()


def test_false_approved_transition_recovers_to_granted_and_stops_notifications():
    request = _make_request("granted")
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", side_effect=[False, True]) as transition,
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
        ),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    assert [item.kwargs["status"] for item in transition.call_args_list] == [
        "approved",
        "granted",
    ]
    notify_requester.assert_not_called()
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _button_texts(blocks) == {"Retry finalization"}


@pytest.mark.parametrize("recovery_result", [False, RuntimeError("database unavailable")])
def test_failed_finalization_recovery_stops_and_requests_manual_review(recovery_result):
    request = _make_request("granted")
    respond = MagicMock()

    def transition_request(_request_id, *, status, **_kwargs):
        if isinstance(recovery_result, Exception):
            raise recovery_result
        return recovery_result

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request) as transition,
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=RuntimeError("scheduler unavailable")),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
        ),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    assert [item.kwargs["status"] for item in transition.call_args_list] == [
        "granted",
    ]
    notify_requester.assert_not_called()
    actor_texts = [
        item.kwargs["text"] for item in respond.call_args_list if item.kwargs.get("response_type") == "ephemeral"
    ]
    assert any("manual review" in text.lower() for text in actor_texts)
    assert "finalizing" in str(_replace_original_calls(respond)[-1]).lower()


@pytest.mark.parametrize("failure_stage", ["notification", "ui"])
def test_post_approved_failure_never_downgrades_or_repeats_work(failure_stage):
    request = _make_request("granted")
    account = _make_account()
    client = MagicMock()
    respond = MagicMock()
    notify_requester = MagicMock()

    if failure_stage == "notification":
        notify_requester.side_effect = RuntimeError("Slack unavailable")
    else:
        respond.side_effect = [None, RuntimeError("response URL unavailable")]
        client.chat_update.side_effect = RuntimeError("Slack unavailable")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", return_value=True) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result", notify_requester),
        patch(
            "src.core.approvals.update_request_schedule_metadata",
        ) as persist_schedule,
    ):
        handle_approve_lazy(APPROVAL_BODY, client, respond)
        handle_approve_lazy(APPROVAL_BODY, client, respond)

    get_provider.assert_not_called()
    assert [item.kwargs["status"] for item in transition.call_args_list] == [
        "approved",
    ]
    schedule.assert_called_once()
    persist_schedule.assert_not_called()
    assert request.status == "approved"


def test_alicloud_requester_notification_preserves_account_id():
    request = _make_request("granted")
    request.cloud_provider = "alicloud"
    request.account_id = "1234567890123456"
    account = _make_account(
        cloud_provider="alicloud",
        account_id="1234567890123456",
    )

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
        ),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), MagicMock())

    get_provider.assert_not_called()
    assert notify_requester.call_args.kwargs["account_id"] == "1234567890123456"
    assert notify_requester.call_args.kwargs["cloud_provider"] == "alicloud"


def test_fresh_finalizing_click_stops_without_side_effects():
    request = _make_request("finalizing")
    request.finalization_started_at = datetime.now(timezone.utc).isoformat()
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            return_value=False,
        ) as claim_finalization,
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    claim_finalization.assert_called_once()
    assert claim_finalization.call_args.kwargs["lease_seconds"] == 600
    get_account.assert_not_called()
    get_provider.assert_not_called()
    schedule.assert_not_called()
    notify_requester.assert_not_called()
    finalizing_update = _replace_original_calls(respond)[-1]
    assert "finalizing" in str(finalizing_update).lower()
    assert _button_texts(finalizing_update.kwargs["blocks"]) == {"Retry finalization"}
    assert _action_ids(finalizing_update.kwargs["blocks"]) == {"approve_request"}


@pytest.mark.parametrize(
    (
        "status",
        "status_updated_at",
        "created_at",
        "expected_fallback",
    ),
    [
        (
            "granted",
            "2026-07-13T08:00:00Z",
            "2026-07-01T07:00:00+00:00",
            "2026-07-13T08:00:00+00:00",
        ),
        (
            "granted",
            "not-a-timestamp",
            "2026-07-01T07:00:00Z",
            "2026-07-01T07:00:00+00:00",
        ),
        (
            "granted",
            None,
            "not-a-timestamp",
            "1970-01-01T00:00:00+00:00",
        ),
        (
            "finalizing",
            "2026-07-13T10:00:00+00:00",
            "2026-07-01T07:00:00Z",
            "2026-07-01T07:00:00+00:00",
        ),
        (
            "finalizing",
            "2026-07-13T10:00:00+00:00",
            "malformed",
            "1970-01-01T00:00:00+00:00",
        ),
    ],
)
def test_finalization_claim_uses_validated_preclaim_grant_fallback(
    status,
    status_updated_at,
    created_at,
    expected_fallback,
):
    request = _make_request(status)
    request.status_updated_at = status_updated_at
    request.created_at = created_at

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            return_value=False,
        ) as claim,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), MagicMock())

    assert claim.call_args.kwargs["grant_timestamp_fallback"] == expected_fallback


def test_crash_after_claim_keeps_action_that_can_reclaim_stale_finalization():
    class SimulatedCrash(BaseException):
        pass

    now = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    request = _make_request("granted")
    request.granted_at = "2026-07-13T08:00:00+00:00"
    account = _make_account()
    respond = MagicMock()
    schedule = MagicMock(side_effect=[SimulatedCrash(), None])

    def claim_finalization(
        _request_id,
        *,
        approver_id,
        attempt_id,
        lease_seconds,
        grant_timestamp_fallback,
    ):
        if request.status == "finalizing":
            started_at = datetime.fromisoformat(request.finalization_started_at)
            if now - started_at < timedelta(seconds=lease_seconds):
                return False
        request.status = "finalizing"
        request.approver_id = approver_id
        request.finalization_started_at = now.isoformat()
        request.finalization_attempt_id = attempt_id
        if request.granted_at is None:
            request.granted_at = grant_timestamp_fallback
        return True

    def transition_request(_request_id, *, status, **_kwargs):
        request.status = status
        return True

    with (
        patch("src.core.approvals.uuid4", side_effect=["attempt-1", "attempt-2"]),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            side_effect=claim_finalization,
        ) as claim,
        patch(
            "src.core.approvals.transition_request_status",
            side_effect=transition_request,
        ),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation", schedule),
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        with pytest.raises(SimulatedCrash):
            handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

        crashed_update = _replace_original_calls(respond)[-1]
        actions = [
            element
            for block in crashed_update.kwargs["blocks"]
            if block.get("type") == "actions"
            for element in block["elements"]
        ]
        assert actions == [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Retry finalization"},
                "style": "primary",
                "action_id": "approve_request",
                "value": "req-1",
            }
        ]

        request.finalization_started_at = (now - timedelta(seconds=601)).isoformat()
        retry_body = {
            **APPROVAL_BODY,
            "actions": [
                {
                    "action_id": actions[0]["action_id"],
                    "value": actions[0]["value"],
                }
            ],
        }
        handle_approve_lazy(retry_body, MagicMock(), respond)

    assert claim.call_count == 2
    assert all(call.kwargs["lease_seconds"] == 600 for call in claim.call_args_list)
    assert schedule.call_count == 2
    get_provider.assert_not_called()
    notify_requester.assert_called_once()
    assert request.status == "approved"


def test_reload_failure_notifies_only_after_finalization_recovery_outcome():
    request = _make_request("granted")
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch(
            "src.core.approvals.get_access_request",
            side_effect=[request, RuntimeError("reload failed")],
        ),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    schedule.assert_not_called()
    notify_requester.assert_not_called()
    actor_texts = [
        item.kwargs["text"] for item in respond.call_args_list if item.kwargs.get("response_type") == "ephemeral"
    ]
    assert actor_texts == ["Access was granted, but finalization needs retry."]


def test_stale_finalizing_click_reclaims_without_repeating_provider():
    request = _make_request("finalizing")
    request.granted_at = "2026-07-13T08:00:00+00:00"
    account = _make_account()
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-2"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            return_value=True,
        ) as claim_finalization,
        patch("src.core.approvals.transition_request_status", return_value=True) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.update_request_schedule_metadata"),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    claim_finalization.assert_called_once_with(
        "req-1",
        approver_id="U_ADMIN",
        attempt_id="attempt-2",
        lease_seconds=600,
        grant_timestamp_fallback=request.created_at,
    )
    schedule.assert_called_once()
    transition.assert_called_once_with(
        "req-1",
        expected_statuses=("finalizing",),
        status="approved",
        approver_id="U_ADMIN",
        resolved=True,
        finalization_attempt_id="attempt-2",
    )
    notify_requester.assert_called_once()


@pytest.mark.parametrize("ambiguous_stage", ["claim", "metadata", "approved"])
def test_ambiguous_finalization_write_is_resolved_by_consistent_state(ambiguous_stage):
    request = _make_request("granted")
    request.granted_at = "2026-07-13T08:00:00+00:00"
    account = _make_account()
    respond = MagicMock()

    def claim_finalization(*_args, **_kwargs):
        request.status = "finalizing"
        request.finalization_attempt_id = "attempt-1"
        if ambiguous_stage == "claim":
            raise RuntimeError("ambiguous claim")
        return True

    def schedule_request(req, *_args):
        if ambiguous_stage == "metadata":
            req.scheduler_arn = "arn:schedule"
            req.expires_at = "2026-07-13T20:00:00+00:00"

    def persist_metadata(*_args, **_kwargs):
        if ambiguous_stage == "metadata":
            raise RuntimeError("ambiguous metadata")
        return True

    def transition_request(_request_id, *, status, **_kwargs):
        if status == "approved" and ambiguous_stage == "approved":
            request.status = "approved"
            request.finalization_attempt_id = "attempt-1"
            raise RuntimeError("ambiguous approval")
        request.status = status
        return True

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request) as get_request,
        patch(
            "src.core.approvals.claim_request_finalization",
            side_effect=claim_finalization,
        ),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule_request),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch(
            "src.core.approvals.update_request_schedule_metadata",
            side_effect=persist_metadata,
        ),
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    assert get_request.call_args_list[-1].kwargs == {"consistent": True}
    assert all(item.kwargs["status"] != "granted" for item in transition.call_args_list)
    notify_requester.assert_called_once()
    assert request.status == "approved"


def test_finalization_claim_error_log_does_not_leak_exception_details(caplog):
    request = _make_request("granted")
    secret = "FINALIZATION_CLAIM_SECRET_SENTINEL"
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            side_effect=RuntimeError(secret),
        ),
        patch("src.core.approvals.get_provider") as get_provider,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    assert "claim_exception" in caplog.text
    assert "RuntimeError" in caplog.text
    assert secret not in caplog.text
    assert "Traceback" not in caplog.text


def test_finalization_recovery_error_log_does_not_leak_exception_details(caplog):
    request = _make_request("granted")
    secret = "FINALIZATION_RECOVERY_SECRET_SENTINEL"
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            return_value=True,
        ),
        patch("src.core.approvals.transition_request_status", side_effect=RuntimeError(secret)),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=RuntimeError("schedule failed")),
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    notify_requester.assert_not_called()
    assert "recovery_exception" in caplog.text
    assert "RuntimeError" in caplog.text
    assert secret not in caplog.text
    assert "Traceback" not in caplog.text


def test_ambiguous_finalization_recovery_is_resolved_without_manual_override():
    request = _make_request("granted")
    respond = MagicMock()

    def recover_then_raise(_request_id, *, status, **_kwargs):
        assert status == "granted"
        request.status = "granted"
        request.finalization_attempt_id = "attempt-1"
        raise RuntimeError("ambiguous recovery")

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.transition_request_status", side_effect=recover_then_raise),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=RuntimeError("schedule failed")),
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    notify_requester.assert_not_called()
    actor_texts = [
        item.kwargs["text"] for item in respond.call_args_list if item.kwargs.get("response_type") == "ephemeral"
    ]
    assert any("needs retry" in text.lower() for text in actor_texts)
    assert all("manual review" not in text.lower() for text in actor_texts)
    blocks = _replace_original_calls(respond)[-1].kwargs["blocks"]
    assert _button_texts(blocks) == {"Retry finalization"}


@pytest.mark.parametrize(
    "account",
    [
        {**_make_account(), "cloud_provider": "alicloud"},
        {**_make_account(), "available_roles": []},
        {
            **_make_account(),
            "available_roles": [
                {"name": "AdminPermissions", "time_limited": False},
                {"name": "AdminPermissions", "time_limited": False},
            ],
        },
    ],
)
def test_invalid_account_policy_stops_before_provider(account):
    request = _make_request("pending")
    respond = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True) as transition,
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    get_provider.assert_not_called()
    schedule.assert_not_called()
    notify_requester.assert_not_called()
    assert [item.kwargs["status"] for item in transition.call_args_list] == ["failed"]


def test_policy_drift_after_grant_returns_to_granted_without_scheduling():
    request = _make_request("pending")
    valid_account = _make_account()
    drifted_account = {**_make_account(), "available_roles": []}
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": True}
    respond = MagicMock()

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch(
            "src.core.approvals.claim_request_finalization",
            return_value=True,
        ),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True) as provider_transition,
        patch("src.core.approvals.transition_request_status", return_value=True) as transition,
        patch("src.core.approvals.get_account", side_effect=[valid_account, drifted_account]),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_approve_lazy(APPROVAL_BODY, MagicMock(), respond)

    provider.assign_role.assert_called_once()
    schedule.assert_called_once_with(request, valid_account, "AdminPermissions")
    notify_requester.assert_not_called()
    assert provider_transition.call_args.kwargs["status"] == "granted"
    assert [item.kwargs["status"] for item in transition.call_args_list] == ["granted"]


def test_synchronous_approve_acks_and_remains_compatible_without_respond():
    request = _make_request()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": True}
    ack = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.send_request_result"),
    ):
        handle_approve(ack, APPROVAL_BODY, MagicMock())

    ack.assert_called_once_with()
    provider.assign_role.assert_called_once()


def _deny_submission_body(
    *,
    actor_id="U_ADMIN",
    metadata=None,
    reason="Not justified",
):
    if metadata is None:
        metadata = {
            "request_id": "req-1",
            "channel_id": "C_APPROVALS",
            "message_ts": "123.456",
        }
    return {
        "user": {"id": actor_id},
        "view": {
            "private_metadata": json.dumps(metadata),
            "state": {"values": {"reason_block": {"reason_input": {"value": reason}}}},
        },
    }


def test_deny_submission_ack_is_separate_from_lazy_processing():
    ack = MagicMock()
    body = _deny_submission_body()
    client = MagicMock()

    ack_deny_submission(ack)
    with patch("src.handlers.actions._dispatch_deny_submission") as process:
        handle_deny_submission_lazy(body, client)

    ack.assert_called_once_with()
    process.assert_called_once_with(body, client)


def test_handle_deny_opens_modal_with_source_metadata():
    ack = MagicMock()
    client = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "user": {"id": "U_ADMIN"},
        "actions": [{"value": "req-1"}],
        "channel": {"id": "C_APPROVALS"},
        "message": {"ts": "123.456"},
    }

    with patch("src.core.config.get_config_value", return_value=["U_ADMIN"]):
        handle_deny_modal_open(ack, body, client)

    ack.assert_called_once()
    view = client.views_open.call_args[1]["view"]
    assert view["callback_id"] == "deny_reason_modal"
    assert json.loads(view["private_metadata"]) == {
        "request_id": "req-1",
        "channel_id": "C_APPROVALS",
        "message_ts": "123.456",
    }


def test_handle_deny_modal_rejects_non_admin_before_opening_view():
    ack = MagicMock()
    client = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "user": {"id": "U_OTHER"},
        "actions": [{"value": "req-1"}],
        "channel": {"id": "C_APPROVALS"},
        "message": {"ts": "123.456"},
    }

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request") as get_request,
    ):
        handle_deny_modal_open(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_not_called()
    client.views_open.assert_not_called()
    client.chat_postEphemeral.assert_called_once_with(
        channel="C_APPROVALS",
        user="U_OTHER",
        text="Not authorized to deny access requests.",
    )


def test_handle_deny_modal_rejects_malformed_action_metadata():
    ack = MagicMock()
    client = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "user": {"id": "U_ADMIN"},
        "actions": [],
        "channel": {"id": "C_APPROVALS"},
        "message": {"ts": "123.456"},
    }

    with patch("src.core.config.get_config_value", return_value=["U_ADMIN"]):
        handle_deny_modal_open(ack, body, client)

    ack.assert_called_once_with()
    client.views_open.assert_not_called()
    client.chat_postEphemeral.assert_called_once_with(
        channel="C_APPROVALS",
        user="U_ADMIN",
        text="Unable to open the denial form. Please try again.",
    )


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {"user": None},
        {"user": []},
        {"user": "U_ADMIN"},
        {
            "trigger_id": "trigger-123",
            "user": {"id": "U_ADMIN"},
            "actions": [None],
            "channel": {"id": "C_APPROVALS"},
            "message": {"ts": "123.456"},
        },
        {
            "trigger_id": "trigger-123",
            "user": {"id": "U_ADMIN"},
            "actions": [{"value": []}],
            "channel": {"id": "C_APPROVALS"},
            "message": {"ts": "123.456"},
        },
        {
            "trigger_id": "trigger-123",
            "user": {"id": "U_ADMIN"},
            "actions": [{"value": "req-1"}],
            "channel": [],
            "message": {"ts": "123.456"},
        },
        {
            "trigger_id": "trigger-123",
            "user": {"id": "U_ADMIN"},
            "actions": [{"value": "req-1"}],
            "channel": {"id": "C_APPROVALS"},
            "message": "invalid",
        },
    ],
)
def test_handle_deny_modal_rejects_malformed_entry_containers(body):
    ack = MagicMock()
    client = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request") as get_request,
    ):
        handle_deny_modal_open(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_not_called()
    client.views_open.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {"user": None},
        {"user": []},
        {"user": "U_ADMIN"},
    ],
)
def test_handle_deny_submission_rejects_malformed_entry_containers(body):
    ack = MagicMock()
    client = MagicMock()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request") as get_request,
        patch("src.core.approvals.get_account") as get_account,
        patch(
            "src.core.approvals.deny_access_request",
        ) as deny_request,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_not_called()
    get_account.assert_not_called()
    deny_request.assert_not_called()
    notify_requester.assert_not_called()


def test_handle_deny_submission_rejects_non_admin_before_sensitive_reads():
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body(actor_id="U_OTHER")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request") as get_request,
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.deny_access_request") as deny_request,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_not_called()
    get_account.assert_not_called()
    deny_request.assert_not_called()
    notify_requester.assert_not_called()
    client.chat_postMessage.assert_called_once_with(
        channel="U_OTHER",
        text="Not authorized to deny access requests.",
    )


@pytest.mark.parametrize(
    "metadata,reason",
    [
        ("not-json", "Not justified"),
        ({"request_id": "req-1"}, "Not justified"),
        (
            {
                "request_id": " req-1",
                "channel_id": "C_APPROVALS",
                "message_ts": "123.456",
            },
            "Not justified",
        ),
        (
            {
                "request_id": "req-1",
                "channel_id": "C_APPROVALS",
                "message_ts": "123.456",
            },
            "   ",
        ),
        (
            {
                "request_id": "req-1",
                "channel_id": "C_APPROVALS",
                "message_ts": "123.456",
            },
            "x" * 2001,
        ),
    ],
)
def test_handle_deny_submission_rejects_malformed_input(metadata, reason):
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body(reason=reason)
    body["view"]["private_metadata"] = metadata if isinstance(metadata, str) else json.dumps(metadata)

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request") as get_request,
        patch("src.core.approvals.deny_access_request") as deny_request,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_not_called()
    deny_request.assert_not_called()
    notify_requester.assert_not_called()
    client.chat_postMessage.assert_called_once_with(
        channel="U_ADMIN",
        text="Unable to process this denial request. Please reopen it and try again.",
    )


@pytest.mark.parametrize(
    "view",
    [
        None,
        [],
        {
            "private_metadata": json.dumps(
                {
                    "request_id": "req-1",
                    "channel_id": "C_APPROVALS",
                    "message_ts": "123.456",
                }
            ),
            "state": None,
        },
        {
            "private_metadata": json.dumps(
                {
                    "request_id": "req-1",
                    "channel_id": "C_APPROVALS",
                    "message_ts": "123.456",
                }
            ),
            "state": [],
        },
        {
            "private_metadata": json.dumps(
                {
                    "request_id": "req-1",
                    "channel_id": "C_APPROVALS",
                    "message_ts": "123.456",
                }
            ),
            "state": {"values": "invalid"},
        },
        {
            "private_metadata": json.dumps(
                {
                    "request_id": "req-1",
                    "channel_id": "C_APPROVALS",
                    "message_ts": "123.456",
                }
            ),
            "state": {"values": {"reason_block": "invalid"}},
        },
        {
            "private_metadata": json.dumps(
                {
                    "request_id": "req-1",
                    "channel_id": "C_APPROVALS",
                    "message_ts": "123.456",
                }
            ),
            "state": {"values": {"reason_block": {"reason_input": "invalid"}}},
        },
    ],
)
def test_handle_deny_submission_rejects_malformed_nested_shapes(view):
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body()
    body["view"] = view

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request") as get_request,
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.deny_access_request") as deny_request,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_not_called()
    get_account.assert_not_called()
    deny_request.assert_not_called()
    notify_requester.assert_not_called()
    client.chat_postMessage.assert_called_once_with(
        channel="U_ADMIN",
        text="Unable to process this denial request. Please reopen it and try again.",
    )


@pytest.mark.parametrize("initial_status", ["pending", "failed"])
def test_handle_deny_submission_atomically_denies_and_updates_source(initial_status):
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body(reason="  Not justified  ")
    request = _make_request(initial_status)
    account = _make_account()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request) as get_request,
        patch("src.core.approvals.deny_access_request", return_value=True) as deny_request,
        patch("src.core.approvals.get_account", return_value=account) as get_account,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    ack.assert_called_once_with()
    get_request.assert_called_once_with("req-1", consistent=True)
    deny_request.assert_called_once_with(
        "req-1",
        approver_id="U_ADMIN",
        denial_attempt_id="attempt-test",
        denial_reason="Not justified",
    )
    get_account.assert_called_once_with("100012345678", consistent=True)
    notify_requester.assert_called_once_with(
        client,
        slack_user_id="U_REQUESTER",
        status="denied",
        account_name="Production-Main",
        permission="AdminPermissions",
        cloud_provider="tencent",
        account_id="100012345678",
        denial_reason="Not justified",
    )
    source_update = client.chat_update.call_args.kwargs
    assert source_update["channel"] == "C_APPROVALS"
    assert source_update["ts"] == "123.456"
    assert _action_ids(source_update["blocks"]) == set()
    assert "denied" in str(source_update["blocks"]).lower()
    assert "U_ADMIN" in str(source_update["blocks"])
    assert "Not justified" not in str(source_update["blocks"])


@pytest.mark.parametrize("current_status", ["processing", "granted", "finalizing", "approved"])
def test_handle_deny_lost_race_preserves_current_state_without_notification(current_status):
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body()
    initial = _make_request("pending")
    current = _make_request(current_status)

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[initial, current]) as get_request,
        patch("src.core.approvals.deny_access_request", return_value=False),
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    assert get_request.call_args_list == [
        call("req-1", consistent=True),
        call("req-1", consistent=True),
    ]
    get_account.assert_not_called()
    notify_requester.assert_not_called()
    assert current_status in str(client.chat_update.call_args.kwargs["blocks"]).lower()
    assert "current state" in client.chat_postEphemeral.call_args.kwargs["text"].lower()
    assert client.chat_postEphemeral.call_args.kwargs["user"] == "U_ADMIN"


def test_handle_deny_transition_exception_refreshes_without_notification():
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body()
    initial = _make_request("pending")
    current = _make_request("processing")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", side_effect=[initial, current]),
        patch(
            "src.core.approvals.deny_access_request",
            side_effect=RuntimeError("database unavailable"),
        ),
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    get_account.assert_not_called()
    notify_requester.assert_not_called()
    assert "processing" in str(client.chat_update.call_args.kwargs["blocks"]).lower()
    assert "current state" in client.chat_postEphemeral.call_args.kwargs["text"].lower()


def test_handle_deny_committed_then_raised_reconciles_owned_attempt():
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body(reason="Local reason")
    initial = _make_request("pending")
    committed = _make_request("denied")
    committed.approver_id = "U_ADMIN"
    committed.denial_attempt_id = "deny-attempt-1"
    committed.denial_reason = "Persisted reason"

    with (
        patch("src.core.approvals.uuid4", return_value="deny-attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch(
            "src.core.approvals.get_access_request",
            side_effect=[initial, committed],
        ) as get_request,
        patch(
            "src.core.approvals.deny_access_request",
            side_effect=RuntimeError("response lost"),
        ) as deny_request,
        patch(
            "src.core.approvals.transition_request_status",
            side_effect=AssertionError("generic transition must not deny"),
        ),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    assert get_request.call_args_list == [
        call("req-1", consistent=True),
        call("req-1", consistent=True),
    ]
    deny_request.assert_called_once_with(
        "req-1",
        approver_id="U_ADMIN",
        denial_attempt_id="deny-attempt-1",
        denial_reason="Local reason",
    )
    notify_requester.assert_called_once_with(
        client,
        slack_user_id="U_REQUESTER",
        status="denied",
        account_name="Production-Main",
        permission="AdminPermissions",
        cloud_provider="tencent",
        account_id="100012345678",
        denial_reason="Persisted reason",
    )
    assert client.chat_update.call_args.kwargs["text"] == "Request denied"


def test_handle_deny_missing_request_stops_before_transition():
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body()

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=None),
        patch("src.core.approvals.deny_access_request") as deny_request,
        patch("src.core.approvals.get_account") as get_account,
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    deny_request.assert_not_called()
    get_account.assert_not_called()
    notify_requester.assert_not_called()
    client.chat_postEphemeral.assert_called_once_with(
        channel="C_APPROVALS",
        user="U_ADMIN",
        text="This access request could not be found.",
    )


@pytest.mark.parametrize(
    "account",
    [
        None,
        {
            "account_id": "different-account",
            "account_name": "Wrong account",
        },
    ],
)
def test_handle_deny_invalid_account_uses_safe_notification_fallback(account):
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body()
    request = _make_request("pending")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.deny_access_request", return_value=True),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    notify_requester.assert_called_once_with(
        client,
        slack_user_id="U_REQUESTER",
        status="denied",
        account_name="requested account",
        permission="AdminPermissions",
        cloud_provider="tencent",
        account_id="100012345678",
        denial_reason="Not justified",
    )
    assert client.chat_update.call_args.kwargs["text"] == "Request denied"


def test_handle_deny_account_lookup_exception_keeps_durable_denial():
    ack = MagicMock()
    client = MagicMock()
    body = _deny_submission_body()
    request = _make_request("pending")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.deny_access_request", return_value=True) as deny_request,
        patch(
            "src.core.approvals.get_account",
            side_effect=RuntimeError("database unavailable"),
        ),
        patch("src.core.approvals.send_request_result") as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    deny_request.assert_called_once_with(
        "req-1",
        approver_id="U_ADMIN",
        denial_attempt_id="attempt-test",
        denial_reason="Not justified",
    )
    notify_requester.assert_called_once_with(
        client,
        slack_user_id="U_REQUESTER",
        status="denied",
        account_name="requested account",
        permission="AdminPermissions",
        cloud_provider="tencent",
        account_id="100012345678",
        denial_reason="Not justified",
    )
    assert client.chat_update.call_args.kwargs["text"] == "Request denied"


def test_handle_deny_post_commit_slack_failures_do_not_rollback():
    ack = MagicMock()
    client = MagicMock()
    client.chat_update.side_effect = RuntimeError("Slack unavailable")
    body = _deny_submission_body()
    request = _make_request("pending")

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.deny_access_request", return_value=True) as deny_request,
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch(
            "src.core.approvals.send_request_result",
            side_effect=RuntimeError("Slack unavailable"),
        ) as notify_requester,
    ):
        handle_deny_submission(ack, body, client)

    deny_request.assert_called_once()
    notify_requester.assert_called_once()
    client.chat_update.assert_called_once()


# --- Global auto-approve toggle ---------------------------------------------

from src.handlers.actions import (  # noqa: E402
    SYSTEM_APPROVER_ID,
    _auto_approve_enabled,
    maybe_auto_approve,
)


def test_auto_approve_enabled_delegates_to_core_config():
    """Truthiness table and fail-closed behavior are pinned in tests/core/test_config.py."""
    with patch("src.core.config.get_config_value", return_value=True) as get_config:
        assert _auto_approve_enabled() is True
    get_config.assert_called_once_with("auto_approve", consistent=True)


def test_maybe_auto_approve_no_op_when_disabled():
    """auto_approve now always loads the request to read its persisted
    approval_mode (the two-gate fix), so a bare-toggle-off case no longer
    means "no load happens" -- it means "the grant engine is never driven".
    Assert on that behavior directly instead of the old load-count proxy.
    """
    client = MagicMock()
    request = _make_request()
    assert request.approval_mode is None
    with (
        patch("src.core.approvals._auto_approve_enabled", return_value=False),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.approve") as approve,
    ):
        assert maybe_auto_approve(client, "req-1") is False
    approve.assert_not_called()
    client.assert_not_called()


def test_maybe_auto_approve_never_messages_slack_on_failure_paths():
    """Auto-approve is headless: it drives the engine with a null presenter.

    Previously a synthetic body carrying the system approver identity was passed
    in, which made the engine's error paths attempt a DM to
    ``chat_postMessage(channel="auto-approve")`` -- never a real Slack user, so
    the call always failed and the exception was always swallowed. Nothing
    user-visible was lost when it went away, but the new contract needs pinning:
    a headless auto-approve emits ZERO Slack calls.
    """
    client = MagicMock()
    with (
        patch("src.core.approvals._auto_approve_enabled", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=None),
    ):
        assert maybe_auto_approve(client, "req-1") is False

    slack_calls = [name for name, _args, _kwargs in client.mock_calls if name.startswith("chat_")]
    assert slack_calls == []


def test_maybe_auto_approve_drives_engine_and_reports_approved():
    request = _make_request()
    account = _make_account()

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": True}

    with (
        patch("src.core.approvals._auto_approve_enabled", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch(
            "src.core.approvals.update_request_schedule_metadata",
            return_value=True,
        ),
    ):
        result = maybe_auto_approve(MagicMock(), "req-1")

    assert result is True
    # System actor drove the grant without an admin identity.
    assert request.approver_id == SYSTEM_APPROVER_ID
    provider.assign_role.assert_called_once()
    notify_requester.assert_called_once()


def test_maybe_auto_approve_returns_false_when_grant_not_approved():
    request = _make_request()
    account = _make_account()
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": False}

    with (
        patch("src.core.approvals._auto_approve_enabled", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result"),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals.cancel_revocation_schedule"),
        patch("src.core.approvals.transition_request_status", return_value=True),
    ):
        result = maybe_auto_approve(MagicMock(), "req-1")

    assert result is False


def test_system_approver_bypasses_admin_authorization():
    # A synthetic body from the system actor must not be rejected even when the
    # requester is absent from admin_users.
    request = _make_request()
    account = _make_account()

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": True}
    body = {"user": {"id": SYSTEM_APPROVER_ID}, "actions": [{"value": "req-1"}]}

    with (
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch(
            "src.core.approvals.update_request_schedule_metadata",
            return_value=True,
        ),
    ):
        handle_approve_lazy(body, MagicMock(), respond=None)

    provider.assign_role.assert_called_once()
    notify_requester.assert_called_once()
