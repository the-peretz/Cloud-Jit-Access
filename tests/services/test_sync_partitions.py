import logging
from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_registry import get
from src.services.providers.errors import ProviderOperationFailed


@pytest.fixture(autouse=True)
def _no_pool_and_no_excluded_prefix_config():
    """Sync now reads the sandbox pool key, the excluded-prefix list and the account rows; keep these tests off DynamoDB."""
    with (
        patch("src.services.sync.get_config_value", return_value=None),
        patch("src.services.sync.get_accounts_by_provider", return_value=[]),
    ):
        yield


def _provider(accounts=None, users=None):
    provider = MagicMock()
    provider.list_accounts.return_value = accounts or []
    provider.list_users.return_value = users or []
    provider.list_permission_sets.return_value = {}
    return provider


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("oci_flag_state", ["never_enabled"], indirect=True)
def test_broken_gov_credentials_fail_only_gov(aws_gov_flag_state, oci_flag_state):
    from src.services.sync import sync_accounts_for_all_providers

    providers = {name: _provider() for name in ("tencent", "alicloud", "aws", "aws-gov")}
    providers["aws-gov"].list_accounts.side_effect = ProviderOperationFailed(
        "aws-gov", "list_accounts", "ClientError", "AccessDeniedException"
    )
    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch(
            "src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}
        ) as sync_accounts,
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()
    failed = [call for call in emit.call_args_list if call.args[0] == "sync.failed"]
    assert len(failed) == 1
    assert failed[0].kwargs["provider"] == "aws-gov"
    assert failed[0].kwargs["details"] == {
        "stage": "accounts",
        "error_class": "ProviderOperationFailed",
        "error_code": "AccessDeniedException",
        "failed_stages": ["accounts"],
    }
    completed = {call.kwargs["provider"] for call in emit.call_args_list if call.args[0] == "sync.completed"}
    assert completed == {"tencent", "alicloud", "aws"}
    assert {call.args[0] for call in sync_accounts.call_args_list} == {"tencent", "alicloud", "aws"}


def test_flag_off_skips_gov_with_no_provider_construction(caplog, monkeypatch):
    from src.services.sync import sync_accounts_for_all_providers

    providers = {name: _provider() for name in ("tencent", "alicloud", "aws")}
    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__) as factory,
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        caplog.at_level(logging.INFO),
    ):
        monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "false")
        monkeypatch.setenv("FLAG_PROVIDER_OCI", "false")
        sync_accounts_for_all_providers()
    assert "aws-gov" not in [call.args[0] for call in factory.call_args_list]
    assert "sync.skipped provider=aws-gov reason=provider_disabled" in caplog.text
    with (
        patch("src.services.sync.get_provider", side_effect=lambda provider_id: _provider()) as enabled_factory,
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
    ):
        monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
        sync_accounts_for_all_providers()
    assert "aws-gov" in [call.args[0] for call in enabled_factory.call_args_list]
    assert "oci" not in [call.args[0] for call in enabled_factory.call_args_list]


def test_gov_permission_sets_write_gov_key_and_gov_accounts():
    from src.services.sync import apply_aws_available_roles, sync_aws_permission_sets

    provider = _provider()
    provider.list_permission_sets.return_value = {"ReadOnly": "arn:gov"}
    with patch("src.services.sync.set_config_value") as set_value:
        sync_aws_permission_sets(provider, get("aws-gov"))
    set_value.assert_called_once_with("aws_gov_permission_set_ids", {"ReadOnly": "arn:gov"})
    with patch("src.services.sync.get_accounts_by_provider", return_value=[]) as accounts:
        apply_aws_available_roles({"ReadOnly"}, get("aws-gov"))
    accounts.assert_called_once_with("aws-gov")
    with patch("src.services.sync.set_config_value") as set_value:
        sync_aws_permission_sets(provider, get("aws"))
    set_value.assert_called_once_with("aws_permission_set_ids", {"ReadOnly": "arn:gov"})


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("oci_flag_state", ["never_enabled"], indirect=True)
def test_sync_loop_runs_gov_permission_set_stage_when_enabled(aws_gov_flag_state, oci_flag_state):
    from src.services.sync import sync_accounts_for_all_providers

    providers = {name: _provider() for name in ("tencent", "alicloud", "aws", "aws-gov")}
    providers["aws-gov"].list_permission_sets.return_value = {"ReadOnly": "arn:gov"}
    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.set_config_value") as set_value,
        patch("src.services.sync.get_accounts_by_provider", return_value=[]),
        patch("src.services.sync.update_account_available_roles"),
    ):
        sync_accounts_for_all_providers()
    assert any(
        call.args == ("aws_gov_permission_set_ids", {"ReadOnly": "arn:gov"}) for call in set_value.call_args_list
    )


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("oci_flag_state", ["never_enabled"], indirect=True)
def test_gov_users_go_to_gov_table(aws_gov_flag_state, oci_flag_state):
    from src.services.sync import sync_accounts_for_all_providers

    providers = {name: _provider() for name in ("tencent", "alicloud", "aws", "aws-gov")}
    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users") as users,
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
    ):
        sync_accounts_for_all_providers()
    from src.config import get_table_name

    assert any(call.args[0] == get_table_name("aws_gov_users") for call in users.call_args_list)


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("oci_flag_state", ["never_enabled"], indirect=True)
def test_collision_reports_sync_failed_with_code(aws_gov_flag_state, oci_flag_state):
    from src.services.sync import sync_accounts_for_all_providers
    from src.services.dynamo import AccountIdCollision

    collision = AccountIdCollision("aws-gov", (("123456789012", "put"),))
    providers = {name: _provider() for name in ("tencent", "alicloud", "aws", "aws-gov")}

    def account_sync_side_effect(provider_id, _accounts):
        if provider_id == "aws-gov":
            raise collision
        return {"added": 0, "updated": 0, "deleted": 0}

    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", side_effect=account_sync_side_effect),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()
    details = next(
        call.kwargs["details"]
        for call in emit.call_args_list
        if call.args[0] == "sync.failed" and call.kwargs["provider"] == "aws-gov"
    )
    assert details == {
        "stage": "accounts",
        "error_class": "AccountIdCollision",
        "error_code": "account_id_collision",
        "failed_stages": ["accounts"],
    }
    completed = {call.kwargs["provider"] for call in emit.call_args_list if call.args[0] == "sync.completed"}
    assert completed == {"tencent", "alicloud", "aws"}


def test_commercial_broken_credentials_now_report_sync_failed():
    from src.services.sync import sync_accounts_for_all_providers

    providers = {name: _provider() for name in ("tencent", "alicloud", "aws")}
    providers["aws"].list_accounts.side_effect = ProviderOperationFailed(
        "aws", "list_accounts", "ClientError", "Denied"
    )
    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()
    assert any(call.args[0] == "sync.failed" and call.kwargs["provider"] == "aws" for call in emit.call_args_list)


def test_sync_logs_never_contain_sentinel(caplog):
    from src.services.sync import sync_accounts_for_all_providers

    sentinel = "UNSAFE_SENTINEL_MESSAGE"
    providers = {name: _provider() for name in ("tencent", "alicloud", "aws")}
    providers["aws"].list_accounts.side_effect = RuntimeError(sentinel)
    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
    ):
        with caplog.at_level(logging.INFO):
            sync_accounts_for_all_providers()
    assert sentinel not in caplog.text
