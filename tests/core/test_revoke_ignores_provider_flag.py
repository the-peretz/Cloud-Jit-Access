from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest
from src.core.provider_gate import is_provider_enabled


def _request():
    request = AccessRequest(
        request_id="req-gov",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="aws-gov",
        permission="Billing",
        justification="test",
        status="approved",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    request.provider_principal_id = "snapshot-user"
    request.provider_permission_id = "snapshot-permission"
    return request


@pytest.mark.parametrize("aws_gov_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_scheduled_revoke_and_provider_revoke_ignore_provider_flag(aws_gov_flag_state):
    import src.app_revoke as app_revoke

    request = _request()
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    event = {
        "request_id": request.request_id,
        "account_id": request.account_id,
        "user_email": request.user_email,
        "role_name": request.permission,
        "cloud_provider": "aws-gov",
        "provider_principal_id": request.provider_principal_id,
        "provider_permission_id": request.provider_permission_id,
    }
    with (
        patch.object(app_revoke, "get_access_request", return_value=request),
        patch.object(app_revoke, "get_provider", return_value=provider),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
        patch(
            "src.core.grants.get_account",
            return_value={"account_id": request.account_id, "account_name": "acct", "cloud_provider": "aws-gov"},
        ),
    ):
        assert is_provider_enabled("aws-gov") is (aws_gov_flag_state == "on")
        scheduled = app_revoke.lambda_handler(event, {})
        assert scheduled["statusCode"] == 200
        provider.revoke_role.assert_called_with(
            request.user_email,
            request.account_id,
            request.permission,
            provider_principal_id="snapshot-user",
            provider_permission_id="snapshot-permission",
        )
        provider.revoke_role.reset_mock()
        result = app_revoke.lambda_handler({"action": "provider_revoke", "request_id": request.request_id}, {})
    assert result == {"statusCode": 200, "result": {"success": True}}
    provider.revoke_role.assert_called_once_with(
        request.user_email,
        request.account_id,
        request.permission,
        provider_principal_id="snapshot-user",
        provider_permission_id="snapshot-permission",
    )
