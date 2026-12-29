from unittest.mock import MagicMock, patch

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.config import get_table_name
from src.services.providers.tencent import TencentProvider


@pytest.fixture(autouse=True)
def _flags(monkeypatch):
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setenv("FLAG_PROVIDER_OCI", "false")
    monkeypatch.setenv("FLAG_PROVIDER_GCP", "false")
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "false")


def _other():
    provider = MagicMock()
    provider.list_accounts.return_value = []
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = {}
    return provider


def test_tencent_listing_failure_writes_nothing_and_audits_failed_stages():
    from src.services.sync import sync_accounts_for_all_providers

    client = MagicMock()
    client.ListUsers.side_effect = TencentCloudSDKException("InternalError", "x")
    client.DescribeOrganizationMembers.side_effect = TencentCloudSDKException("InternalError", "x")
    real = TencentProvider()

    def get_provider(name):
        return real if name == "tencent" else _other()

    with (
        patch("src.services.sync.get_provider", side_effect=get_provider),
        patch("src.services.providers.tencent._get_ssm_secret", return_value="zone"),
        patch.object(TencentProvider, "_get_org_client", return_value=client),
        patch(
            "src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}
        ) as sync_accounts,
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}) as sync_users,
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.services.sync.apply_aws_available_roles", return_value={}),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()

    assert not [c for c in sync_accounts.call_args_list if c.args[0] == "tencent"]
    assert get_table_name("tencent_users") not in [c.args[0] for c in sync_users.call_args_list]
    failed = [c for c in emit.call_args_list if c.args[0] == "sync.failed" and c.kwargs["provider"] == "tencent"]
    assert len(failed) == 1
    details = failed[0].kwargs["details"]
    assert details["failed_stages"][:2] == ["accounts", "users"]
    assert details["error_code"] == "InternalError"
    assert not [c for c in emit.call_args_list if c.args[0] == "sync.completed" and c.kwargs["provider"] == "tencent"]


def test_alicloud_listing_failure_writes_nothing_and_audits_failed_stages():
    from src.services.providers.alicloud import AlicloudProvider
    from src.services.sync import sync_accounts_for_all_providers

    sso = MagicMock()
    sso.list_users.side_effect = RuntimeError("boom")
    rm = MagicMock()
    rm.list_accounts.side_effect = RuntimeError("boom")
    real = AlicloudProvider()

    def get_provider(name):
        return real if name == "alicloud" else _other()

    with (
        patch("src.services.sync.get_provider", side_effect=get_provider),
        patch.object(AlicloudProvider, "_get_client", return_value=sso),
        patch.object(AlicloudProvider, "_get_rm_client", return_value=rm),
        patch.object(AlicloudProvider, "_get_directory_id", return_value="d-1"),
        patch(
            "src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}
        ) as sync_accounts,
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}) as sync_users,
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.services.sync.apply_aws_available_roles", return_value={}),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()

    assert not [c for c in sync_accounts.call_args_list if c.args[0] == "alicloud"]
    assert get_table_name("alicloud_users") not in [c.args[0] for c in sync_users.call_args_list]
    failed = [c for c in emit.call_args_list if c.args[0] == "sync.failed" and c.kwargs["provider"] == "alicloud"]
    assert len(failed) == 1
    assert failed[0].kwargs["details"]["failed_stages"][:2] == ["accounts", "users"]
    assert not [c for c in emit.call_args_list if c.args[0] == "sync.completed" and c.kwargs["provider"] == "alicloud"]
