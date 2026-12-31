"""A full CIC user-sync quota is a definitive refusal with its own alarmed token.

Step 1 (CreateUserSyncProvisioning) is refused, so step 2 (CreateRoleAssignment)
never runs and no access exists from the attempt.
"""

import logging
from unittest.mock import MagicMock, patch

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.services.providers.tencent import (
    TENCENT_USER_SYNC_LIMIT_CODES,
    TencentProvider,
    _is_definitive_assignment_error,
    _reset_org_client,
)

REFUSED = {"status": "failure", "success": False, "error": "Provider rejected the role assignment."}
ACCOUNT = "900000000003"
EMAIL = "p@example.com"


@pytest.fixture
def provider_client():
    _reset_org_client()
    client = MagicMock()
    client.CreateRoleAssignment.return_value = MagicMock(Tasks=[MagicMock(TaskId="t-1")])
    client.GetTaskStatus.return_value = MagicMock(TaskStatus=MagicMock(Status="Success"))
    provider = TencentProvider()
    with (
        patch("src.services.providers.tencent.POLL_INTERVAL_SECONDS", 0),
        patch("src.services.providers.tencent.get_config", return_value={"TENCENT_ZONE_ID": "zone-1"}),
        patch.object(provider, "_get_org_client", return_value=client),
    ):
        yield provider, client
    _reset_org_client()


def _assign(provider):
    return provider.assign_role(EMAIL, ACCOUNT, "Admin", provider_principal_id="u-1", provider_permission_id="rc-1")


def test_codes_are_exactly_the_two_documented_quota_codes():
    assert TENCENT_USER_SYNC_LIMIT_CODES == frozenset(
        {
            "FailedOperation.UserProvisioningOverLimit",
            "LimitExceeded.CreateUserSyncProvisioningLimitExceeded",
        }
    )


@pytest.mark.parametrize("code", sorted(TENCENT_USER_SYNC_LIMIT_CODES))
def test_user_sync_over_quota_is_a_definitive_refusal(provider_client, caplog, code):
    provider, client = provider_client
    client.CreateUserSyncProvisioning.side_effect = TencentCloudSDKException(code, "x")

    with caplog.at_level(logging.ERROR):
        result = _assign(provider)

    assert result == REFUSED
    client.CreateRoleAssignment.assert_not_called()
    assert f"cloud_access.tencent.user_sync_limit code={code} account_id={ACCOUNT}" in caplog.text
    assert EMAIL not in caplog.text
    assert "u-1" not in caplog.text
    assert any(r.levelno == logging.ERROR and "user_sync_limit" in r.getMessage() for r in caplog.records)


def test_role_assignment_limit_on_step_two_stays_pending(provider_client, caplog):
    provider, client = provider_client
    client.CreateRoleAssignment.side_effect = TencentCloudSDKException(
        "LimitExceeded.CreateRoleAssignmentLimitExceeded", "x"
    )

    with caplog.at_level(logging.DEBUG):
        result = _assign(provider)

    assert result["status"] == "pending"
    assert "user_sync_limit" not in caplog.text


@pytest.mark.parametrize(
    "code",
    [
        "FailedOperation.UserProvisioningExists",
        "FailedOperation.UserProvisioningFailed",
        "LimitExceeded.CreateUserLimitExceeded",
        "InternalError",
    ],
)
def test_near_miss_step_one_codes_keep_todays_outcome(provider_client, caplog, code):
    provider, client = provider_client
    err = TencentCloudSDKException(code, "x")
    client.CreateUserSyncProvisioning.side_effect = err

    with caplog.at_level(logging.DEBUG):
        result = _assign(provider)

    expected = "failure" if _is_definitive_assignment_error(err) else "pending"
    assert result["status"] == expected
    assert "user_sync_limit" not in caplog.text
    client.CreateRoleAssignment.assert_not_called()


def test_already_exists_still_proceeds_to_step_two(provider_client):
    provider, client = provider_client
    client.CreateUserSyncProvisioning.side_effect = TencentCloudSDKException(
        "FailedOperation.UserProvisioningAlreadyExists", "x"
    )

    assert _assign(provider)["success"] is True
    client.CreateRoleAssignment.assert_called_once()
