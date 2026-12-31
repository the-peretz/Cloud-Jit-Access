import logging
from unittest.mock import MagicMock, patch

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException


def make_mock_client(user_id="uid-123", role_config_id="rc-abc"):
    client = MagicMock()
    client.CreateUserSyncProvisioning.return_value = MagicMock()
    client.CreateRoleAssignment.return_value = MagicMock(Tasks=[MagicMock(TaskId="t-create")])
    client.DeleteRoleAssignment.return_value = MagicMock(Task=MagicMock(TaskId="t-delete"))
    client.GetTaskStatus.return_value = MagicMock(TaskStatus=MagicMock(Status="Success"))
    return client


MOCK_ROLE_CONFIG_IDS = {"AdminPermissions": "rc-abc", "Billing": "rc-def", "ReadOnly": "rc-ghi"}


@pytest.fixture(autouse=True)
def _no_task_wait(monkeypatch):
    monkeypatch.setattr("src.services.providers.tencent.POLL_INTERVAL_SECONDS", 0)


# NOTE: patch targets are now src.services.providers.tencent since the old
# src.services.tencent module has been removed in favor of the provider abstraction.


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_calls_create_role_assignment(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=make_mock_client()):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")

    assert result["success"] is True


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_already_provisioned_still_assigns(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    err = TencentCloudSDKException("FailedOperation.UserProvisioningAlreadyExists", "already exists")
    client.CreateUserSyncProvisioning.side_effect = err
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")
    assert result["success"] is True
    client.CreateRoleAssignment.assert_called_once()


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_already_assigned_is_success(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    err = TencentCloudSDKException("FailedOperation.RoleAssignmentAlreadyExists", "already assigned")
    client.CreateRoleAssignment.side_effect = err
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")
    assert result["success"] is True


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_authorization_already_exists_is_success(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    err = TencentCloudSDKException(
        "FailedOperation.RoleConfigurationAuthorizationAlreadyExist", "authorization is already exists"
    )
    client.CreateRoleAssignment.side_effect = err
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")
    assert result["success"] is True


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_sdk_exception_is_ambiguous_pending(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {"TENCENT_ZONE_ID": "zone-1"}
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    client.CreateRoleAssignment.side_effect = TencentCloudSDKException("InternalError", "request outcome unknown")
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")

    assert result["status"] == "pending"
    assert result["success"] is False
    assert result.get("operation_id") is None


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_authorization_sdk_error_is_definitive_failure(
    mock_get_user_id, mock_config_value, mock_get_config
):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {"TENCENT_ZONE_ID": "zone-1"}
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    client.CreateRoleAssignment.side_effect = TencentCloudSDKException("UnauthorizedOperation", "not authorized")
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")

    assert result["status"] == "failure"
    assert result["success"] is False


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assignment_success_logs_do_not_include_identity_or_account_ids(
    mock_get_user_id, mock_config_value, mock_get_config, caplog
):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    caplog.set_level(logging.INFO)
    _reset_org_client()
    mock_get_config.return_value = {"TENCENT_ZONE_ID": "zone-1"}
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "user-id-secret"
    provider = TencentProvider()
    with patch.object(provider, "_get_org_client", return_value=make_mock_client()):
        provider.assign_role("email-secret@example.com", "900000001000", "AdminPermissions")

    for secret in ("user-id-secret", "email-secret@example.com", "900000001000"):
        assert secret not in caplog.text


@patch(
    "src.services.providers.tencent.get_config",
    side_effect=AssertionError("full config must not be loaded"),
)
@patch("src.services.providers.tencent._get_ssm_secret", side_effect=KeyError("TENCENT_ZONE_ID"))
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_missing_zone_config_is_definitive_failure(
    mock_get_user_id, _mock_get_ssm_secret, _mock_get_config
):
    from src.services.providers.tencent import TencentProvider

    mock_get_user_id.return_value = "uid-123"
    provider = TencentProvider()
    with (
        patch.object(provider, "_get_role_config_id", return_value="rc-abc"),
        patch.object(provider, "_get_org_client") as get_client,
    ):
        result = provider.assign_role("user@example.com", "900000001000", "AdminPermissions")

    assert result["status"] == "failure"
    assert result["success"] is False
    get_client.assert_not_called()


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_revoke_role_calls_delete_role_assignment(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.revoke_role("user@example.com", "900000001000", "AdminPermissions")

    assert result["success"] is True
    client.DeleteRoleAssignment.assert_called_once()


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config", side_effect=AssertionError("full config must not be loaded"))
@patch("src.services.providers.tencent._get_ssm_secret", return_value="zone-1")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_revoke_role_does_not_require_slack_signing_secret_in_revoke_lambda(
    mock_get_user_id,
    mock_config_value,
    mock_get_ssm_secret,
    _mock_get_config,
):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.revoke_role(
            "user@example.com",
            "900000001000",
            "AdminPermissions",
        )

    assert result["success"] is True
    assert mock_get_ssm_secret.call_args.args == ("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID")
    client.DeleteRoleAssignment.assert_called_once()


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config", side_effect=AssertionError("full config must not be loaded"))
@patch("src.services.providers.tencent._get_ssm_secret", return_value="zone-1")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_assign_role_does_not_load_unrelated_config_secrets(
    mock_get_user_id,
    mock_config_value,
    _mock_get_ssm_secret,
    _mock_get_config,
):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=make_mock_client()):
        result = provider.assign_role(
            "user@example.com",
            "900000001000",
            "AdminPermissions",
        )

    assert result["success"] is True


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent._get_ssm_secret", return_value="zone-1")
def test_revoke_role_uses_exact_provider_snapshot_when_available(_mock_get_ssm_secret):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    client = make_mock_client()
    provider = TencentProvider()

    with (
        patch.object(provider, "_get_org_client", return_value=client),
        patch.object(provider, "_get_user_id", side_effect=AssertionError("must not re-resolve user")),
        patch.object(provider, "_get_role_config_id", side_effect=AssertionError("must not re-resolve role")),
    ):
        result = provider.revoke_role(
            "user@example.com",
            "900000001000",
            "AdminPermissions",
            provider_principal_id="uid-original",
            provider_permission_id="rc-original",
        )

    assert result["success"] is True
    revoke_req = client.DeleteRoleAssignment.call_args.args[0]
    assert revoke_req.PrincipalId == "uid-original"
    assert revoke_req.RoleConfigurationId == "rc-original"


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_config_value")
@patch("src.services.providers.tencent.get_user_id")
def test_revoke_role_not_found_is_success(mock_get_user_id, mock_config_value, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_config_value.return_value = MOCK_ROLE_CONFIG_IDS
    mock_get_user_id.return_value = "uid-123"
    client = make_mock_client()
    err = TencentCloudSDKException("FailedOperation.RoleAssignmentNotExists", "not found")
    client.DeleteRoleAssignment.side_effect = err
    provider = TencentProvider()

    with patch.object(provider, "_get_org_client", return_value=client):
        result = provider.revoke_role("user@example.com", "900000001000", "AdminPermissions")
    assert result["success"] is True


@patch("src.services.providers.tencent._org_client_cache", None)
@patch("src.services.providers.tencent.get_config")
@patch("src.services.providers.tencent.get_user_id")
def test_revoke_role_user_not_found_returns_error(mock_get_user_id, mock_get_config):
    from src.services.providers.tencent import TencentProvider, _reset_org_client

    _reset_org_client()
    mock_get_config.return_value = {
        "TENCENT_ZONE_ID": "zone-1",
        "TENCENTCLOUD_SECRET_ID": "id",
        "TENCENTCLOUD_SECRET_KEY": "key",
    }
    mock_get_user_id.return_value = None
    provider = TencentProvider()

    with patch("src.services.providers.tencent._notify_user_not_found"):
        result = provider.revoke_role("ghost@example.com", "900000001000", "AdminPermissions")
    assert result["success"] is False
    assert "not found" in result["error"]


def test_list_accounts_returns_all_pages():
    """list_accounts() must paginate through all pages and return str account_ids."""
    from src.services.providers.tencent import TencentProvider

    # Page 1: 2 items, Total=3
    page1_item1 = MagicMock()
    page1_item1.MemberUin = 111111111
    page1_item1.Name = "Prod-Account"

    page1_item2 = MagicMock()
    page1_item2.MemberUin = 222222222
    page1_item2.Name = "Dev-Account"

    page1_response = MagicMock()
    page1_response.Items = [page1_item1, page1_item2]
    page1_response.Total = 3

    # Page 2: 1 item, Total=3
    page2_item = MagicMock()
    page2_item.MemberUin = 333333333
    page2_item.Name = "Staging-Account"

    page2_response = MagicMock()
    page2_response.Items = [page2_item]
    page2_response.Total = 3

    mock_client = MagicMock()
    mock_client.DescribeOrganizationMembers.side_effect = [page1_response, page2_response]

    provider = TencentProvider()
    with (
        patch.object(provider, "_get_org_client", return_value=mock_client),
        patch.object(provider, "_get_credentials", return_value=MagicMock()),
    ):
        accounts = provider.list_accounts()

    assert len(accounts) == 3
    assert accounts[0] == {"account_id": "111111111", "account_name": "Prod-Account"}
    assert accounts[1] == {"account_id": "222222222", "account_name": "Dev-Account"}
    assert accounts[2] == {"account_id": "333333333", "account_name": "Staging-Account"}
    # MemberUin must be cast to str
    assert isinstance(accounts[0]["account_id"], str)


def test_list_accounts_raises_on_exception():
    """list_accounts() must raise ProviderOperationFailed if the API call raises."""
    import pytest

    from src.services.providers.errors import ProviderOperationFailed
    from src.services.providers.tencent import TencentProvider

    mock_client = MagicMock()
    mock_client.DescribeOrganizationMembers.side_effect = TencentCloudSDKException("AuthFailure", "bad credentials")

    provider = TencentProvider()
    with (
        patch.object(provider, "_get_org_client", return_value=mock_client),
        patch.object(provider, "_get_credentials", return_value=MagicMock()),
    ):
        with pytest.raises(ProviderOperationFailed):
            provider.list_accounts()
