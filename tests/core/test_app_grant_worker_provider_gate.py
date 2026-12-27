from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

import src.app_grant_worker as worker
from src.core.provider_gate import is_provider_enabled


def _request():
    return MagicMock(
        status="processing",
        processing_attempt_id="attempt-1",
        grant_expiry_due_at=None,
        cloud_provider="aws-gov",
        user_email="user@example.com",
        account_id="900000001000",
        permission="Billing",
        request_id="req-gov",
        sandbox_lease_id=None,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_worker_returns_definitive_failure_without_prepare_or_assign(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is False
    request = _request()
    with (
        patch.object(worker, "_load_request", return_value=request),
        patch.object(worker, "is_grant_tombstoned", return_value=False),
        patch.object(worker, "get_provider") as provider,
    ):
        result = worker._handle_create("req-gov", "attempt-1")
    assert result == {
        "ok": True,
        "result": {"status": "failure", "success": False, "error": worker.PROVIDER_DISABLED_RESULT_ERROR},
    }
    provider.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_worker_create_proceeds_when_enabled(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is True
    request = _request()
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch.object(worker, "_load_request", return_value=request),
        patch.object(worker, "is_grant_tombstoned", return_value=False),
        patch.object(worker, "get_provider", return_value=provider),
    ):
        result = worker._handle_create("req-gov", "attempt-1")
    assert result == {"ok": True, "result": {"status": "success", "success": True}}
    provider.assign_role.assert_called_once()


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize("action", [worker.CHECK_ACTION, worker.VERIFY_ACTION])
def test_worker_read_only_actions_ignore_provider_flag(aws_gov_flag_state, action):
    request = _request()
    request.status = "grant_pending"
    request.provider_operation_id = "operation-1"
    request.provider_principal_id = "principal-1"
    request.provider_permission_id = "permission-1"
    provider = MagicMock()
    provider.check_role_assignment.return_value = {"status": "success"}
    provider.verify_role_assignment.return_value = {"verified": True}

    with (
        patch.object(worker, "_load_pending", return_value=(request, None)),
        patch.object(worker, "get_provider", return_value=provider),
    ):
        event = {"action": action, "request_id": "req-gov", "operation_id": "operation-1"}
        result = worker.lambda_handler(event, None)

    assert result["ok"] is True
    if action == worker.CHECK_ACTION:
        provider.check_role_assignment.assert_called_once_with("operation-1")
    else:
        provider.verify_role_assignment.assert_called_once_with(
            account_id=request.account_id,
            provider_principal_id="principal-1",
            provider_permission_id="permission-1",
        )
