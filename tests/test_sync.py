from unittest.mock import patch, MagicMock

import pytest


@pytest.fixture(autouse=True)
def _no_pool_and_no_excluded_prefix_config():
    """Sync now reads the sandbox pool key, the excluded-prefix list and the account rows; keep these tests off DynamoDB."""
    with (
        patch("src.services.sync.get_config_value", return_value=None),
        patch("src.services.sync.get_accounts_by_provider", return_value=[]),
    ):
        yield


class TestSyncAccountsForAllProviders:
    @patch("src.services.sync.apply_aws_available_roles")
    @patch("src.services.sync.sync_aws_permission_sets")
    @patch("src.services.sync.sync_users")
    @patch("src.services.sync.sync_accounts")
    @patch("src.services.sync.get_provider")
    def test_syncs_accounts_and_users_for_both_providers(
        self,
        mock_get_provider,
        mock_sync_accounts,
        mock_sync_users,
        mock_sync_ps,
        mock_apply_roles,
    ):
        """Both account sync and user sync run for both providers."""
        from src.services.sync import sync_accounts_for_all_providers

        MockTencent, MockAlicloud, MockAws = MagicMock(), MagicMock(), MagicMock()
        mock_get_provider.side_effect = lambda name: {
            "tencent": MockTencent.return_value,
            "alicloud": MockAlicloud.return_value,
            "aws": MockAws.return_value,
        }[name]

        mock_tencent = MagicMock()
        mock_tencent.list_accounts.return_value = [{"account_id": "111", "account_name": "T1"}]
        mock_tencent.list_users.return_value = [{"email": "a@x.com", "user_id": "u-1"}]
        MockTencent.return_value = mock_tencent

        mock_alicloud = MagicMock()
        mock_alicloud.list_accounts.return_value = [{"account_id": "222", "account_name": "A1"}]
        mock_alicloud.list_users.return_value = [{"email": "b@x.com", "user_id": "u-2"}]
        MockAlicloud.return_value = mock_alicloud

        MockAws.return_value.list_accounts.return_value = []
        MockAws.return_value.list_users.return_value = []
        mock_sync_ps.return_value = {}

        mock_sync_accounts.return_value = {"added": 1, "updated": 0, "deleted": 0}
        mock_sync_users.return_value = {"upserted": 1, "deleted": 0}

        sync_accounts_for_all_providers()

        # Account sync called for tencent, alicloud, and aws
        assert mock_sync_accounts.call_count == 3
        mock_sync_accounts.assert_any_call("tencent", mock_tencent.list_accounts.return_value)
        mock_sync_accounts.assert_any_call("alicloud", mock_alicloud.list_accounts.return_value)

        # User sync called for tencent, alicloud, and aws
        assert mock_sync_users.call_count == 3

        # Empty permission-set fetch (mock_sync_ps.return_value = {}) means no reconciliation
        mock_apply_roles.assert_not_called()

    @patch("src.services.sync.apply_aws_available_roles")
    @patch("src.services.sync.sync_aws_permission_sets")
    @patch("src.services.sync.sync_users")
    @patch("src.services.sync.sync_accounts")
    @patch("src.services.sync.get_provider")
    def test_user_sync_uses_correct_table_names(
        self,
        mock_get_provider,
        mock_sync_accounts,
        mock_sync_users,
        mock_sync_ps,
        mock_apply_roles,
    ):
        """User sync is called with the correct DynamoDB table name per provider."""
        from src.services.sync import sync_accounts_for_all_providers

        MockTencent, MockAlicloud, MockAws = MagicMock(), MagicMock(), MagicMock()
        mock_get_provider.side_effect = lambda name: {
            "tencent": MockTencent.return_value,
            "alicloud": MockAlicloud.return_value,
            "aws": MockAws.return_value,
        }[name]
        from src.config import get_table_name

        mock_tencent = MagicMock()
        mock_tencent.list_accounts.return_value = []
        mock_tencent.list_users.return_value = [{"email": "a@x.com", "user_id": "u-1"}]
        MockTencent.return_value = mock_tencent

        mock_alicloud = MagicMock()
        mock_alicloud.list_accounts.return_value = []
        mock_alicloud.list_users.return_value = [{"email": "b@x.com", "user_id": "u-2"}]
        MockAlicloud.return_value = mock_alicloud

        MockAws.return_value.list_accounts.return_value = []
        MockAws.return_value.list_users.return_value = []
        mock_sync_ps.return_value = {}

        mock_sync_accounts.return_value = {"added": 0, "updated": 0, "deleted": 0}
        mock_sync_users.return_value = {"upserted": 0, "deleted": 0}

        sync_accounts_for_all_providers()

        calls = mock_sync_users.call_args_list
        table_names_used = [c[0][0] for c in calls]
        assert get_table_name("tencent_users") in table_names_used
        assert get_table_name("alicloud_users") in table_names_used

    @patch("src.services.sync.apply_aws_available_roles")
    @patch("src.services.sync.sync_aws_permission_sets")
    @patch("src.services.sync.sync_users")
    @patch("src.services.sync.sync_accounts")
    @patch("src.services.sync.get_provider")
    def test_account_sync_failure_does_not_skip_user_sync(
        self,
        mock_get_provider,
        mock_sync_accounts,
        mock_sync_users,
        mock_sync_ps,
        mock_apply_roles,
    ):
        """If account sync raises, user sync still runs for that provider."""
        from src.services.sync import sync_accounts_for_all_providers

        MockTencent, MockAlicloud, MockAws = MagicMock(), MagicMock(), MagicMock()
        mock_get_provider.side_effect = lambda name: {
            "tencent": MockTencent.return_value,
            "alicloud": MockAlicloud.return_value,
            "aws": MockAws.return_value,
        }[name]

        mock_tencent = MagicMock()
        mock_tencent.list_accounts.side_effect = Exception("account sync failed")
        mock_tencent.list_users.return_value = [{"email": "a@x.com", "user_id": "u-1"}]
        MockTencent.return_value = mock_tencent

        mock_alicloud = MagicMock()
        mock_alicloud.list_accounts.return_value = []
        mock_alicloud.list_users.return_value = []
        MockAlicloud.return_value = mock_alicloud

        MockAws.return_value.list_accounts.return_value = []
        MockAws.return_value.list_users.return_value = []
        mock_sync_ps.return_value = {}

        mock_sync_accounts.return_value = {"added": 0, "updated": 0, "deleted": 0}
        mock_sync_users.return_value = {"upserted": 0, "deleted": 0}

        # Should not raise
        sync_accounts_for_all_providers()

        # User sync still called for tencent, alicloud, and aws despite Tencent account sync failing
        assert mock_sync_users.call_count == 3

    @patch("src.services.sync.apply_aws_available_roles")
    @patch("src.services.sync.sync_aws_permission_sets")
    @patch("src.services.sync.sync_users")
    @patch("src.services.sync.sync_accounts")
    @patch("src.services.sync.get_provider")
    def test_user_sync_failure_does_not_block_other_provider(
        self,
        mock_get_provider,
        mock_sync_accounts,
        mock_sync_users,
        mock_sync_ps,
        mock_apply_roles,
    ):
        """If user sync raises for one provider, the other providers still run."""
        from src.services.sync import sync_accounts_for_all_providers

        MockTencent, MockAlicloud, MockAws = MagicMock(), MagicMock(), MagicMock()
        mock_get_provider.side_effect = lambda name: {
            "tencent": MockTencent.return_value,
            "alicloud": MockAlicloud.return_value,
            "aws": MockAws.return_value,
        }[name]

        mock_tencent = MagicMock()
        mock_tencent.list_accounts.return_value = []
        mock_tencent.list_users.side_effect = Exception("user sync failed")
        MockTencent.return_value = mock_tencent

        mock_alicloud = MagicMock()
        mock_alicloud.list_accounts.return_value = []
        mock_alicloud.list_users.return_value = []
        MockAlicloud.return_value = mock_alicloud

        MockAws.return_value.list_accounts.return_value = []
        MockAws.return_value.list_users.return_value = []
        mock_sync_ps.return_value = {}

        mock_sync_accounts.return_value = {"added": 0, "updated": 0, "deleted": 0}
        mock_sync_users.return_value = {"upserted": 0, "deleted": 0}

        # Should not raise
        sync_accounts_for_all_providers()

        # Alicloud and AWS user sync still ran even though Tencent user sync failed
        assert mock_sync_users.call_count == 2  # alicloud + aws succeeded
        from src.config import get_table_name

        mock_sync_users.assert_any_call(get_table_name("alicloud_users"), [])


class TestSyncAwsPermissionSets:
    @patch("src.services.sync.set_config_value")
    def test_writes_config_and_returns_map(self, mock_set):
        from src.services.sync import sync_aws_permission_sets

        provider = MagicMock()
        provider.list_permission_sets.return_value = {"ReadOnly": "arn:ps/ro"}
        from src.core.provider_registry import get

        result = sync_aws_permission_sets(provider, get("aws"))
        assert result == {"ReadOnly": "arn:ps/ro"}
        mock_set.assert_called_once_with("aws_permission_set_ids", {"ReadOnly": "arn:ps/ro"})

    @patch("src.services.sync.set_config_value")
    def test_empty_fetch_skips_write(self, mock_set):
        from src.services.sync import sync_aws_permission_sets

        provider = MagicMock()
        provider.list_permission_sets.return_value = {}
        from src.core.provider_registry import get

        assert sync_aws_permission_sets(provider, get("aws")) == {}
        mock_set.assert_not_called()


class TestApplyAwsAvailableRoles:
    def _account(self, **overrides):
        base = {"account_id": "123456789012", "account_name": "Prod", "cloud_provider": "aws", "pool_checked": True}
        base.update(overrides)
        return base

    @patch("src.services.sync.update_account_available_roles")
    @patch("src.services.sync.get_accounts_by_provider")
    def test_managed_account_gets_all_sets_with_12h(self, mock_get, mock_update):
        from src.services.sync import apply_aws_available_roles

        mock_get.return_value = [self._account()]
        from src.core.provider_registry import get

        result = apply_aws_available_roles({"ReadOnly", "AdminPermissions"}, get("aws"))
        assert result == {"updated": 1}
        mock_update.assert_called_once_with(
            "123456789012",
            [
                {"name": "AdminPermissions", "time_limited": True, "duration_hours": 12},
                {"name": "ReadOnly", "time_limited": True, "duration_hours": 12},
            ],
        )

    @patch("src.services.sync.update_account_available_roles")
    @patch("src.services.sync.get_accounts_by_provider")
    def test_unmanaged_account_only_removes_stale(self, mock_get, mock_update):
        from src.services.sync import apply_aws_available_roles

        mock_get.return_value = [
            self._account(
                roles_managed_by_sync=False,
                available_roles=[
                    {"name": "ReadOnly", "time_limited": True, "duration_hours": 12},
                    {"name": "Deleted", "time_limited": True, "duration_hours": 12},
                ],
            )
        ]
        from src.core.provider_registry import get

        result = apply_aws_available_roles({"ReadOnly", "AdminPermissions"}, get("aws"))
        assert result == {"updated": 1}
        mock_update.assert_called_once_with(
            "123456789012",
            [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
        )

    @patch("src.services.sync.update_account_available_roles")
    @patch("src.services.sync.get_accounts_by_provider")
    def test_unchanged_account_not_written(self, mock_get, mock_update):
        from src.services.sync import apply_aws_available_roles

        mock_get.return_value = [
            self._account(
                available_roles=[{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
            )
        ]
        from src.core.provider_registry import get

        apply_aws_available_roles({"ReadOnly"}, get("aws"))
        mock_update.assert_not_called()


class TestAwsInProviderList:
    @patch("src.services.sync.apply_aws_available_roles")
    @patch("src.services.sync.sync_aws_permission_sets")
    @patch("src.services.sync.sync_users")
    @patch("src.services.sync.sync_accounts")
    def test_aws_provider_is_synced(self, mock_accounts, mock_users, mock_ps, mock_apply):
        mock_accounts.return_value = {"added": 0, "updated": 0, "deleted": 0}
        mock_users.return_value = {"upserted": 0, "deleted": 0}
        mock_ps.return_value = {"ReadOnly": "arn:ps/ro"}
        with patch("src.services.sync.get_provider") as mock_get_provider:
            mock_get_provider.return_value.list_accounts.return_value = []
            mock_get_provider.return_value.list_users.return_value = []
            from src.services.sync import sync_accounts_for_all_providers

            sync_accounts_for_all_providers()
        mock_ps.assert_called_once()
        from src.core.provider_registry import get

        mock_apply.assert_called_once_with(
            {"ReadOnly"}, get("aws"), pool_account_ids=frozenset(), leased_account_ids=frozenset()
        )


class TestSyncAuditEmission:
    def _providers(self, *, accounts=None, users=None, raises=None):
        provider = MagicMock()
        provider.list_accounts.return_value = accounts if accounts is not None else []
        provider.list_users.return_value = users if users is not None else []
        if raises is not None:
            provider.list_accounts.side_effect = raises
        return provider

    @patch("src.core.audit.emit")
    @patch("src.services.sync.sync_users", return_value={"upserted": 1, "deleted": 0})
    @patch("src.services.sync.sync_accounts", return_value={"added": 1, "updated": 0, "deleted": 0})
    def test_emits_sync_completed_per_provider(self, _acc, _usr, mock_emit):
        from src.services.sync import sync_accounts_for_all_providers

        providers = {name: self._providers() for name in ("tencent", "alicloud", "aws")}
        with (
            patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
            patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        ):
            sync_accounts_for_all_providers()

        completed = [c for c in mock_emit.call_args_list if c.args[0] == "sync.completed"]
        assert {c.kwargs["provider"] for c in completed} == {"tencent", "alicloud", "aws"}
        assert all(c.args[1] == "system" and c.args[2] == "system" for c in completed)
        assert all("request_id" not in c.kwargs for c in completed)

    @patch("src.core.audit.emit")
    @patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0})
    @patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0})
    def test_emits_sync_failed_for_failing_provider_only(self, _acc, _usr, mock_emit):
        from src.services.sync import sync_accounts_for_all_providers

        providers = {
            "tencent": self._providers(raises=RuntimeError("api down")),
            "alicloud": self._providers(),
            "aws": self._providers(),
        }
        with (
            patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
            patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        ):
            sync_accounts_for_all_providers()

        failed = [c for c in mock_emit.call_args_list if c.args[0] == "sync.failed"]
        completed = [c for c in mock_emit.call_args_list if c.args[0] == "sync.completed"]
        assert [c.kwargs["provider"] for c in failed] == ["tencent"]
        assert {c.kwargs["provider"] for c in completed} == {"alicloud", "aws"}
        assert failed[0].kwargs["details"]["stage"] == "accounts"

    @patch("src.core.audit.emit")
    def test_emits_sync_failed_when_provider_cannot_be_constructed(self, mock_emit):
        from src.services.sync import sync_accounts_for_all_providers

        with patch("src.services.sync.get_provider", side_effect=RuntimeError("no creds")):
            sync_accounts_for_all_providers()

        failed = [c for c in mock_emit.call_args_list if c.args[0] == "sync.failed"]
        assert len(failed) == 3
        assert all(c.kwargs["details"]["stage"] == "provider_init" for c in failed)

    @patch("src.core.audit.emit", side_effect=RuntimeError("audit down"))
    @patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0})
    @patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0})
    def test_audit_failure_does_not_break_sync(self, _acc, _usr, _emit):
        from src.services.sync import sync_accounts_for_all_providers

        providers = {name: self._providers() for name in ("tencent", "alicloud", "aws")}
        with (
            patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
            patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        ):
            sync_accounts_for_all_providers()  # must not raise


class TestSyncSlackUsers:
    """sync_slack_users is a sibling of sync_accounts_for_all_providers, not a
    member of its provider loop -- Slack is not a CloudProvider. It must
    never raise: a Slack outage must not abort the provider syncs called
    alongside it, and vice versa (see src.app_revoke's sync_accounts branch).
    """

    @patch("src.services.sync.check_admin_destinations")
    @patch("src.services.sync.walk_slack_members", return_value=[{"id": "U1"}])
    @patch("src.services.sync.refresh_slack_user_cache")
    @patch("src.services.sync.get_slack_client")
    def test_sync_slack_users_delegates_to_the_resolver(self, mock_client, mock_refresh, _walk, _check):
        from src.services.sync import sync_slack_users

        mock_refresh.return_value = {"upserted": 3, "deleted": 1}
        assert sync_slack_users() == {"upserted": 3, "deleted": 1}
        mock_refresh.assert_called_once_with(mock_client.return_value, members=[{"id": "U1"}])

    @patch("src.services.sync.check_admin_destinations")
    @patch("src.services.sync.walk_slack_members", return_value=[])
    @patch("src.services.sync.refresh_slack_user_cache")
    @patch("src.services.sync.get_slack_client")
    def test_sync_slack_users_swallows_refresh_failure(self, mock_client, mock_refresh, _walk, _check):
        from src.services.sync import sync_slack_users

        mock_refresh.side_effect = RuntimeError("slack down")
        assert sync_slack_users() == {"upserted": 0, "deleted": 0}

    @patch("src.services.sync.get_slack_client", side_effect=RuntimeError("no token"))
    def test_sync_slack_users_swallows_client_construction_failure(self, mock_client):
        from src.services.sync import sync_slack_users

        assert sync_slack_users() == {"upserted": 0, "deleted": 0}
