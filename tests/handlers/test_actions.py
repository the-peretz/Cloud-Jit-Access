from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
from src.models.request import AccessRequest

import pytest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")


def _make_request(permission="AdminPermissions"):
    return AccessRequest(
        request_id="req-abc",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission=permission,
        justification="testing",
        status="pending",
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def _make_account(roles=None):
    return {
        "account_id": "900000001000",
        "account_name": "test-account",
        "cloud_provider": "tencent",
        "approval_required": True,
        "available_roles": roles
        or [
            {"name": "AdminPermissions", "time_limited": True, "duration_hours": 12},
            {"name": "Billing", "time_limited": False},
            {"name": "ReadOnly", "time_limited": False},
        ],
    }


def _make_approve_body():
    return {
        "user": {"id": "U_ADMIN"},
        "actions": [{"value": "req-abc"}],
        "channel": {"id": "C123"},
        "message": {"ts": "123.456"},
    }


def test_approve_time_limited_creates_schedule():
    from src.handlers.actions import handle_approve

    request = _make_request(permission="AdminPermissions")
    account = _make_account()
    mock_provider = MagicMock()
    without_existing_assignment(mock_provider)
    mock_provider.assign_role.return_value = {"success": True}

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    ack = MagicMock()
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-test"),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=mock_provider),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request),
        patch("src.core.approvals.update_request_schedule_metadata", return_value=True) as persist_schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.services.revocation.create_revocation_schedule") as create_schedule,
    ):
        create_schedule.return_value = (
            "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-abc",
            "2026-03-13T12:00:00+00:00",
        )
        handle_approve(ack, _make_approve_body(), MagicMock())

    create_schedule.assert_called_once()
    call_kwargs = create_schedule.call_args[1]
    assert call_kwargs["request_id"] == "req-abc"
    assert call_kwargs["role_name"] == "AdminPermissions"
    assert call_kwargs["cloud_provider"] == "tencent"
    assert call_kwargs["duration_hours"] == 12
    persist_schedule.assert_called_once_with(
        "req-abc",
        "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-abc",
        "2026-03-13T12:00:00+00:00",
        finalization_attempt_id="attempt-test",
    )
    notify_requester.assert_called_once()
    assert request.status == "approved"


def test_approve_non_time_limited_does_not_create_schedule():
    from src.handlers.actions import handle_approve

    request = _make_request(permission="Billing")
    account = _make_account()
    mock_provider = MagicMock()
    without_existing_assignment(mock_provider)
    mock_provider.assign_role.return_value = {"success": True}

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    ack = MagicMock()
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-test"),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=mock_provider),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request),
        patch("src.core.approvals.update_request_schedule_metadata") as persist_schedule,
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.services.revocation.create_revocation_schedule") as create_schedule,
    ):
        handle_approve(ack, _make_approve_body(), MagicMock())

    create_schedule.assert_not_called()
    persist_schedule.assert_not_called()
    notify_requester.assert_called_once()
    assert request.status == "approved"
