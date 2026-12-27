import logging
from unittest.mock import MagicMock, patch

from src.app_revoke import lambda_handler
from src.models.request import AccessRequest
from src.services import dynamo


def test_failed_row_with_kept_schedule_cannot_be_reclaimed(moto_access_requests_table):
    moto_access_requests_table.put_item(
        Item={
            "request_id": "req-kept",
            "status": "failed",
            "created_at": "2026-10-01T08:00:00+00:00",
            "scheduler_arn": "arn:aws:scheduler:us-east-1:123:schedule/group/revoke-req-kept",
            "scheduler_name": "revoke-req-kept",
            "expires_at": "2026-10-08T00:00:00+00:00",
        }
    )

    assert not dynamo.claim_request_processing(
        "req-kept", approver_id="U_ADMIN", attempt_id="attempt-2", lease_seconds=300
    )


def test_kept_schedule_revoke_deletes_once_then_logs_and_returns_stale(caplog):
    request = AccessRequest(
        request_id="req-kept",
        user_email="user@example.com",
        slack_user_id="U1",
        account_id="123",
        cloud_provider="aws",
        permission="Billing",
        justification="test",
        status="failed",
        created_at="2026-10-01T08:00:00+00:00",
        scheduler_arn="arn:aws:scheduler:us-east-1:123:schedule/group/revoke-req-kept",
        scheduler_name="revoke-req-kept",
        expires_at="2026-10-08T00:00:00+00:00",
    )
    event = {
        "request_id": request.request_id,
        "account_id": request.account_id,
        "user_email": request.user_email,
        "role_name": request.permission,
        "cloud_provider": request.cloud_provider,
        "schedule_name": request.scheduler_name,
        "expires_at": request.expires_at,
    }
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    with (
        caplog.at_level(logging.INFO),
        patch("src.app_revoke.get_access_request", return_value=request),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.expire_request_for_matching_schedule", return_value=False) as fenced_write,
    ):
        result = lambda_handler(event, {})

    provider.revoke_role.assert_called_once_with("user@example.com", "123", "Billing")
    fenced_write.assert_called_once_with(
        "req-kept", schedule_name="revoke-req-kept", expires_at="2026-10-08T00:00:00+00:00"
    )
    assert result == {"statusCode": 200, "body": "stale"}
    assert "Skipped stale scheduled expiry write" in caplog.text
