import pytest
from unittest.mock import patch, MagicMock

from src.services.providers.errors import ProviderOperationFailed


def _make_provider():
    from src.services.providers.tencent import TencentProvider

    return TencentProvider()


class TestVerifyUser:
    @patch("src.services.providers.tencent.get_user_id")
    def test_verify_user_found(self, mock_get_user_id):
        mock_get_user_id.return_value = "u-tencent-123"
        provider = _make_provider()
        assert provider.verify_user("user@company.com") is True

    @patch("src.services.providers.tencent.get_user_id")
    def test_verify_user_not_found(self, mock_get_user_id):
        mock_get_user_id.return_value = None
        provider = _make_provider()
        with patch("src.services.providers.tencent._notify_user_not_found"):
            assert provider.verify_user("nonexistent@company.com") is False


class TestGetUserId:
    @patch("src.services.providers.tencent.get_user_id")
    def test_cache_hit_returns_user_id(self, mock_get_user_id):
        mock_get_user_id.return_value = "u-tencent-abc"
        provider = _make_provider()
        result = provider._get_user_id("user@company.com")
        assert result == "u-tencent-abc"
        mock_get_user_id.assert_called_once()

    @patch("src.services.providers.tencent._notify_user_not_found")
    @patch("src.services.providers.tencent.get_user_id")
    def test_cache_miss_notifies_admin(self, mock_get_user_id, mock_notify):
        mock_get_user_id.return_value = None
        provider = _make_provider()
        result = provider._get_user_id("unknown@company.com")
        assert result is None
        mock_notify.assert_called_once_with("unknown@company.com", "Tencent")


class TestListUsers:
    @patch("src.services.providers.tencent._get_ssm_secret")
    def test_list_users_returns_all_pages(self, mock_ssm):
        mock_ssm.return_value = "test-val"
        provider = _make_provider()

        user1 = MagicMock()
        user1.UserId = "u-001"
        user1.UserName = "alice@company.com"
        user1.Email = "alice@company.com"

        user2 = MagicMock()
        user2.UserId = "u-002"
        user2.UserName = "bob@company.com"
        user2.Email = "bob@company.com"

        resp1 = MagicMock()
        resp1.Users = [user1]
        resp1.NextToken = "tok-1"

        resp2 = MagicMock()
        resp2.Users = [user2]
        resp2.NextToken = None

        mock_client = MagicMock()
        mock_client.ListUsers.side_effect = [resp1, resp2]

        with patch.object(provider, "_get_org_client", return_value=mock_client):
            users = provider.list_users()

        assert len(users) == 2
        assert users[0] == {"email": "alice@company.com", "user_id": "u-001"}
        assert users[1] == {"email": "bob@company.com", "user_id": "u-002"}

    @patch("src.services.providers.tencent._get_ssm_secret")
    def test_list_users_raises_on_exception(self, mock_ssm):
        mock_ssm.return_value = "test-val"
        provider = _make_provider()
        mock_client = MagicMock()
        from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

        mock_client.ListUsers.side_effect = TencentCloudSDKException("code", "msg")

        with patch.object(provider, "_get_org_client", return_value=mock_client):
            with pytest.raises(ProviderOperationFailed):
                provider.list_users()


class TestAssignRole:
    @patch("src.services.providers.tencent.get_config_value")
    @patch("src.services.providers.tencent.get_user_id")
    @patch("src.services.providers.tencent._get_ssm_secret")
    def test_assign_role_success(self, mock_ssm, mock_get_user_id, mock_config_val):
        mock_ssm.return_value = "test-val"
        mock_get_user_id.return_value = "u-tencent-123"
        mock_config_val.return_value = {"AdminPermissions": "rc-xxx"}

        provider = _make_provider()
        mock_client = MagicMock()
        mock_client.CreateRoleAssignment.return_value = MagicMock(Tasks=[MagicMock(TaskId="t-1")])
        mock_client.GetTaskStatus.return_value = MagicMock(TaskStatus=MagicMock(Status="Success"))

        with patch.object(provider, "_get_org_client", return_value=mock_client):
            with patch("src.services.providers.tencent.get_config", return_value={"TENCENT_ZONE_ID": "z-001"}):
                with patch("src.services.providers.tencent.POLL_INTERVAL_SECONDS", 0):
                    result = provider.assign_role("user@company.com", "123456789", "AdminPermissions")

        assert result["success"] is True

    @patch("src.services.providers.tencent._notify_user_not_found")
    @patch("src.services.providers.tencent.get_config_value")
    @patch("src.services.providers.tencent.get_user_id")
    @patch("src.services.providers.tencent._get_ssm_secret")
    def test_assign_role_cache_miss(self, mock_ssm, mock_get_user_id, mock_config_val, mock_notify):
        mock_ssm.return_value = "test-val"
        mock_get_user_id.return_value = None
        mock_config_val.return_value = {"AdminPermissions": "rc-xxx"}

        provider = _make_provider()
        with patch("src.services.providers.tencent.get_config", return_value={"TENCENT_ZONE_ID": "z-001"}):
            result = provider.assign_role("ghost@company.com", "123456789", "AdminPermissions")

        assert result["success"] is False
        assert "not found" in result["error"]


class TestRevokeRole:
    @patch("src.services.providers.tencent._notify_user_not_found")
    @patch("src.services.providers.tencent.get_config_value")
    @patch("src.services.providers.tencent.get_user_id")
    @patch("src.services.providers.tencent._get_ssm_secret")
    def test_revoke_role_cache_miss(self, mock_ssm, mock_get_user_id, mock_config_val, mock_notify):
        mock_ssm.return_value = "test-val"
        mock_get_user_id.return_value = None
        mock_config_val.return_value = {"AdminPermissions": "rc-xxx"}

        provider = _make_provider()
        with patch("src.services.providers.tencent.get_config", return_value={"TENCENT_ZONE_ID": "z-001"}):
            result = provider.revoke_role("ghost@company.com", "123456789", "AdminPermissions")

        assert result["success"] is False
        assert "not found" in result["error"]
