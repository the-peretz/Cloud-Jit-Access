import logging
from unittest.mock import patch, MagicMock
import pytest
from src.services.providers.errors import ProviderOperationFailed


def _make_provider():
    from src.services.providers.alicloud import AlicloudProvider

    return AlicloudProvider()


class TestVerifyUser:
    @patch("src.services.providers.alicloud.get_user_id")
    def test_verify_user_found(self, mock_get_user_id):
        mock_get_user_id.return_value = "u-ali-123"
        provider = _make_provider()
        assert provider.verify_user("user@company.com") is True

    @patch("src.services.providers.alicloud.get_user_id")
    def test_verify_user_not_found(self, mock_get_user_id):
        mock_get_user_id.return_value = None
        provider = _make_provider()
        with patch("src.services.providers.alicloud._notify_user_not_found"):
            assert provider.verify_user("nonexistent@company.com") is False


class TestLookupUserIdCache:
    @patch("src.services.providers.alicloud.get_user_id")
    def test_cache_hit_returns_user_id(self, mock_get_user_id):
        mock_get_user_id.return_value = "u-ali-abc"
        provider = _make_provider()
        result = provider._lookup_user_id("user@company.com")
        assert result == "u-ali-abc"
        mock_get_user_id.assert_called_once()

    @patch("src.services.providers.alicloud._notify_user_not_found")
    @patch("src.services.providers.alicloud.get_user_id")
    def test_cache_miss_notifies_admin(self, mock_get_user_id, mock_notify):
        mock_get_user_id.return_value = None
        provider = _make_provider()
        result = provider._lookup_user_id("unknown@company.com")
        assert result is None
        mock_notify.assert_called_once_with("unknown@company.com", "Alicloud")


class TestListUsers:
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_list_users_returns_all_pages(self, mock_ssm):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        provider = _make_provider()

        user1 = MagicMock()
        user1.user_id = "u-001"
        user1.email = "alice@company.com"
        user1.user_name = "alice@company.com"

        user2 = MagicMock()
        user2.user_id = "u-002"
        user2.email = "bob@company.com"
        user2.user_name = "bob@company.com"

        resp1 = MagicMock()
        resp1.body.users = [user1]
        resp1.body.is_truncated = True
        resp1.body.next_token = "tok-1"

        resp2 = MagicMock()
        resp2.body.users = [user2]
        resp2.body.is_truncated = False

        mock_client = MagicMock()
        mock_client.list_users.side_effect = [resp1, resp2]

        with patch.object(provider, "_get_client", return_value=mock_client):
            with patch.object(provider, "_get_directory_id", return_value="d-001"):
                users = provider.list_users()

        assert len(users) == 2
        assert users[0] == {"email": "alice@company.com", "user_id": "u-001"}
        assert users[1] == {"email": "bob@company.com", "user_id": "u-002"}

    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_list_users_raises_on_exception(self, mock_ssm):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        provider = _make_provider()
        mock_client = MagicMock()
        mock_client.list_users.side_effect = Exception("network error")

        with patch.object(provider, "_get_client", return_value=mock_client):
            with patch.object(provider, "_get_directory_id", return_value="d-001"):
                with pytest.raises(ProviderOperationFailed):
                    provider.list_users()


class TestAssignRole:
    @patch("src.services.providers.alicloud.time.sleep")
    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_assign_role_success(self, mock_ssm, mock_get_user_id, mock_config_val, mock_sleep):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        mock_client = MagicMock()

        mock_assign_resp = MagicMock()
        mock_assign_resp.body.task.task_id = "task-001"
        mock_client.create_access_assignment.return_value = mock_assign_resp

        mock_task_resp = MagicMock()
        mock_task_resp.body.task_status.status = "Success"
        mock_client.get_task_status.return_value = mock_task_resp

        with patch.object(provider, "_get_client", return_value=mock_client):
            with patch.object(provider, "_get_directory_id", return_value="d-001"):
                result = provider.assign_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["success"] is True
        assert result["error"] is None

    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_assign_role_user_not_found(self, mock_ssm, mock_get_user_id, mock_config_val):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        mock_get_user_id.return_value = None
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()

        with patch("src.services.providers.alicloud._notify_user_not_found"):
            result = provider.assign_role("nonexistent@company.com", "9000000010067262", "AdminAccess")

        assert result["success"] is False
        assert "not found" in result["error"]

    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_assign_role_already_exists_idempotent(self, mock_ssm, mock_get_user_id, mock_config_val):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        mock_client = MagicMock()
        mock_client.create_access_assignment.side_effect = Exception("AccessAssignmentAlreadyExists")

        with patch.object(provider, "_get_client", return_value=mock_client):
            with patch.object(provider, "_get_directory_id", return_value="d-001"):
                result = provider.assign_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["success"] is True

    @patch("src.services.providers.alicloud.time.sleep")
    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    def test_assign_role_timeout_is_pending_with_operation_id(self, mock_get_user_id, mock_config_val, mock_sleep):
        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        client = MagicMock()
        create_response = MagicMock()
        create_response.body.task.task_id = "task-001"
        client.create_access_assignment.return_value = create_response
        task_response = MagicMock()
        task_response.body.task_status.status = "Running"
        client.get_task_status.return_value = task_response

        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.assign_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["status"] == "pending"
        assert result["success"] is False
        assert result["operation_id"] == "task-001"

    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    def test_assign_role_create_exception_is_ambiguous_pending(self, mock_get_user_id, mock_config_val):
        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        client = MagicMock()
        client.create_access_assignment.side_effect = RuntimeError("connection reset")

        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.assign_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["status"] == "pending"
        assert result["success"] is False
        assert result.get("operation_id") is None

    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    def test_assign_role_service_authorization_error_is_definitive_failure(self, mock_get_user_id, mock_config_val):
        class ServiceError(Exception):
            code = "AccessDenied"

        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        client = MagicMock()
        client.create_access_assignment.side_effect = ServiceError("forbidden")

        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.assign_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["status"] == "failure"
        assert result["success"] is False

    @patch("src.services.providers.alicloud.time.sleep")
    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    def test_post_create_authorization_error_is_pending_with_operation_id(
        self, mock_get_user_id, mock_config_val, mock_sleep
    ):
        class ServiceError(Exception):
            code = "AccessDenied"

        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        client = MagicMock()
        create_response = MagicMock()
        create_response.body.task.task_id = "task-001"
        client.create_access_assignment.return_value = create_response
        client.get_task_status.side_effect = ServiceError("not authorized")

        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.assign_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["status"] == "pending"
        assert result["success"] is False
        assert result["error"] is None
        assert result["operation_id"] == "task-001"
        assert result["provider_principal_id"] == "u-abc123"
        assert result["provider_permission_id"] == "ac-xxx"

    @patch("src.services.providers.alicloud.time.sleep")
    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    def test_assignment_success_logs_do_not_include_identity_or_operation_ids(
        self, mock_get_user_id, mock_config_val, mock_sleep, caplog
    ):
        caplog.set_level(logging.INFO)
        mock_get_user_id.return_value = "user-id-secret"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        client = MagicMock()
        create_response = MagicMock()
        create_response.body.task.task_id = "task-id-secret"
        client.create_access_assignment.return_value = create_response
        task_response = MagicMock()
        task_response.body.task_status.status = "Success"
        client.get_task_status.return_value = task_response
        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            provider.assign_role("email-secret@example.com", "account-id-secret", "AdminAccess")

        for secret in (
            "user-id-secret",
            "task-id-secret",
            "email-secret@example.com",
            "account-id-secret",
        ):
            assert secret not in caplog.text


class TestCheckRoleAssignment:
    @patch("src.services.providers.alicloud.time.sleep")
    def test_existing_operation_can_finish_successfully(self, mock_sleep):
        provider = _make_provider()
        client = MagicMock()
        task_response = MagicMock()
        task_response.body.task_status.status = "Success"
        client.get_task_status.return_value = task_response
        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.check_role_assignment("task-001")
        assert result["status"] == "success"
        assert result["operation_id"] == "task-001"

    @patch("src.services.providers.alicloud.time.sleep")
    def test_existing_operation_can_finish_with_definitive_failure(self, mock_sleep):
        provider = _make_provider()
        client = MagicMock()
        task_response = MagicMock()
        task_response.body.task_status.status = "Failed"
        task_response.body.task_status.failure_reason = "permission denied"
        client.get_task_status.return_value = task_response
        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.check_role_assignment("task-001")
        assert result["status"] == "failure"
        assert result["success"] is False

    @patch("src.services.providers.alicloud.time.sleep")
    def test_existing_operation_can_remain_pending(self, mock_sleep):
        provider = _make_provider()
        client = MagicMock()
        task_response = MagicMock()
        task_response.body.task_status.status = "Running"
        client.get_task_status.return_value = task_response
        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.check_role_assignment("task-001")
        assert result["status"] == "pending"
        assert result["operation_id"] == "task-001"

    @patch("src.services.providers.alicloud.time.sleep")
    def test_existing_operation_authorization_error_is_observation_ambiguity(self, mock_sleep):
        class ServiceError(Exception):
            code = "Forbidden"

        provider = _make_provider()
        client = MagicMock()
        client.get_task_status.side_effect = ServiceError("not authorized")
        with (
            patch.object(provider, "_get_client", return_value=client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
        ):
            result = provider.check_role_assignment("task-001")
        assert result["status"] == "pending"
        assert result["success"] is False
        assert result["operation_id"] == "task-001"


class TestRevokeRole:
    @patch("src.services.providers.alicloud.time.sleep")
    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_revoke_role_success(self, mock_ssm, mock_get_user_id, mock_config_val, mock_sleep):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        mock_client = MagicMock()

        mock_delete_resp = MagicMock()
        mock_delete_resp.body.task.task_id = "task-002"
        mock_client.delete_access_assignment.return_value = mock_delete_resp

        mock_task_resp = MagicMock()
        mock_task_resp.body.task_status.status = "Success"
        mock_client.get_task_status.return_value = mock_task_resp

        with patch.object(provider, "_get_client", return_value=mock_client):
            with patch.object(provider, "_get_directory_id", return_value="d-001"):
                result = provider.revoke_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["success"] is True
        assert result["error"] is None

    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_revoke_role_not_found_idempotent(self, mock_ssm, mock_get_user_id, mock_config_val):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        mock_get_user_id.return_value = "u-abc123"
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()
        mock_client = MagicMock()
        mock_client.delete_access_assignment.side_effect = Exception("EntityNotExists")

        with patch.object(provider, "_get_client", return_value=mock_client):
            with patch.object(provider, "_get_directory_id", return_value="d-001"):
                result = provider.revoke_role("user@company.com", "9000000010067262", "AdminAccess")

        assert result["success"] is True

    @patch("src.services.providers.alicloud.get_config_value")
    @patch("src.services.providers.alicloud.get_user_id")
    @patch("src.services.providers.alicloud._get_ssm_secret")
    def test_revoke_role_cache_miss(self, mock_ssm, mock_get_user_id, mock_config_val):
        mock_ssm.side_effect = lambda ssm_key, direct_key: "test-val"
        mock_get_user_id.return_value = None
        mock_config_val.return_value = {"AdminAccess": "ac-xxx"}
        provider = _make_provider()

        with patch("src.services.providers.alicloud._notify_user_not_found"):
            result = provider.revoke_role("ghost@company.com", "9000000010067262", "AdminAccess")

        assert result["success"] is False
        assert "not found" in result["error"]

    @patch("src.services.providers.alicloud.time.sleep")
    def test_revoke_role_uses_exact_provider_snapshot_when_available(self, mock_sleep):
        provider = _make_provider()
        mock_client = MagicMock()
        mock_delete_resp = MagicMock()
        mock_delete_resp.body.task.task_id = "task-002"
        mock_client.delete_access_assignment.return_value = mock_delete_resp
        mock_task_resp = MagicMock()
        mock_task_resp.body.task_status.status = "Success"
        mock_client.get_task_status.return_value = mock_task_resp

        with (
            patch.object(provider, "_get_client", return_value=mock_client),
            patch.object(provider, "_get_directory_id", return_value="d-001"),
            patch.object(provider, "_lookup_user_id", side_effect=AssertionError("must not re-resolve user")),
            patch.object(provider, "_get_access_config_id", side_effect=AssertionError("must not re-resolve role")),
        ):
            result = provider.revoke_role(
                "user@company.com",
                "9000000010067262",
                "AdminAccess",
                provider_principal_id="uid-original",
                provider_permission_id="ac-original",
            )

        assert result["success"] is True
        request = mock_client.delete_access_assignment.call_args.args[0]
        assert request.principal_id == "uid-original"
        assert request.access_configuration_id == "ac-original"


class TestListAccounts:
    def test_list_accounts_returns_all_pages(self):
        """list_accounts() paginates PageNumber/PageSize and returns all accounts."""
        from src.services.providers.alicloud import AlicloudProvider

        acct1 = MagicMock()
        acct1.account_id = "111111111111"
        acct1.display_name = "Prod-Account"

        acct2 = MagicMock()
        acct2.account_id = "222222222222"
        acct2.display_name = "Dev-Account"

        page1_body = MagicMock()
        page1_body.accounts = MagicMock()
        page1_body.accounts.account = [acct1, acct2]
        page1_body.total_count = 3
        page1_resp = MagicMock()
        page1_resp.body = page1_body

        acct3 = MagicMock()
        acct3.account_id = "333333333333"
        acct3.display_name = "Staging-Account"

        page2_body = MagicMock()
        page2_body.accounts = MagicMock()
        page2_body.accounts.account = [acct3]
        page2_body.total_count = 3
        page2_resp = MagicMock()
        page2_resp.body = page2_body

        mock_client = MagicMock()
        mock_client.list_accounts.side_effect = [page1_resp, page2_resp]
        # master already listed on a page, so it is not appended again
        mock_client.get_resource_directory.return_value.body.resource_directory.master_account_id = "111111111111"

        provider = AlicloudProvider()
        with patch.object(provider, "_get_rm_client", return_value=mock_client):
            accounts = provider.list_accounts()

        assert len(accounts) == 3
        assert accounts[0] == {"account_id": "111111111111", "account_name": "Prod-Account"}
        assert accounts[2] == {"account_id": "333333333333", "account_name": "Staging-Account"}

    def test_list_accounts_raises_on_exception(self):
        """list_accounts() raises ProviderOperationFailed if API raises."""
        from src.services.providers.alicloud import AlicloudProvider

        mock_client = MagicMock()
        mock_client.list_accounts.side_effect = Exception("network error")

        provider = AlicloudProvider()
        with patch.object(provider, "_get_rm_client", return_value=mock_client):
            with pytest.raises(ProviderOperationFailed):
                provider.list_accounts()
