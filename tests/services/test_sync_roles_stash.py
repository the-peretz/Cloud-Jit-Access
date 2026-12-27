"""Closing an aws account row must not destroy admin-curated roles: the list is stashed and restored on open.

Runs the real reconcile against a moto accounts table, so the conditional writes are exercised too.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from src.services.providers.errors import ProviderOperationFailed

AWS = SimpleNamespace(id="aws")
NAMES = {"DevAdminAccess", "ReadOnlyAccess"}
CURATED = [{"name": "ReadOnlyAccess", "time_limited": True, "duration_hours": 4}]
FULL = [
    {"name": "DevAdminAccess", "time_limited": True, "duration_hours": 12},
    {"name": "ReadOnlyAccess", "time_limited": True, "duration_hours": 12},
]


@pytest.fixture
def accounts_table():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-accounts",
            KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "account_id", "AttributeType": "S"},
                {"AttributeName": "cloud_provider", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "cloud_provider-index",
                    "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services.dynamo import reset_dynamodb

        reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts")
        reset_dynamodb()


def _put(table, account_id, **extra):
    table.put_item(Item={"account_id": account_id, "cloud_provider": "aws", **extra})


def _row(table, account_id):
    return table.get_item(Key={"account_id": account_id})["Item"]


def _apply(*, pool=frozenset()):
    from src.services.sync import apply_aws_available_roles

    return apply_aws_available_roles(set(NAMES), AWS, pool_account_ids=frozenset(pool))


def _plain(roles):
    return [{**role, "duration_hours": int(role["duration_hours"])} for role in roles]


def _run_sync(*, tag_lookup):
    """The real sync and the real dynamo helpers, against the moto table; only the provider is faked."""
    from src.core.provider_registry import get
    from src.services.sync import sync_accounts_for_all_providers

    provider = MagicMock()
    provider.list_accounts.return_value = []
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = {"DevAdminAccess": "arn:a", "ReadOnlyAccess": "arn:b"}
    provider.list_pool_account_ids.return_value = frozenset()
    provider.account_has_pool_tag.side_effect = tag_lookup
    config = {}
    with (
        patch("src.services.sync.all_providers", return_value=[get("aws")]),
        patch("src.services.sync.is_enabled_entry", return_value=True),
        patch("src.services.sync.get_provider", return_value=provider),
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.get_config_value", side_effect=config.get),
        patch("src.services.sync.set_config_value"),
        patch("src.core.audit.emit"),
    ):
        sync_accounts_for_all_providers()


def test_curated_unmanaged_row_closed_by_a_throttled_lookup_gets_its_roles_back(accounts_table):
    _put(accounts_table, "111", roles_managed_by_sync=False, available_roles=CURATED, pool_checked=False)

    _run_sync(tag_lookup=ProviderOperationFailed("aws", "tag", "ClientError", "Throttling"))
    closed = _row(accounts_table, "111")
    assert closed["sandbox_pool"] is True and closed["pool_checked"] is False  # the fail-closed state
    assert closed["available_roles"] == []
    assert _plain(closed["available_roles_stash"]) == CURATED

    _run_sync(tag_lookup=lambda account_id: False)
    reopened = _row(accounts_table, "111")
    assert reopened["sandbox_pool"] is False and reopened["pool_checked"] is True
    assert _plain(reopened["available_roles"]) == CURATED
    assert "available_roles_stash" not in reopened


def test_closing_twice_keeps_the_first_stash(accounts_table):
    _put(accounts_table, "111", roles_managed_by_sync=False, available_roles=CURATED, pool_checked=False)
    _apply()
    _apply()
    row = _row(accounts_table, "111")
    assert row["available_roles"] == []
    assert _plain(row["available_roles_stash"]) == CURATED


def test_a_stash_is_never_overwritten_by_a_later_non_empty_close(accounts_table):
    stashed = [{"name": "DevAdminAccess", "time_limited": True, "duration_hours": 9}]
    _put(
        accounts_table,
        "111",
        roles_managed_by_sync=False,
        available_roles=CURATED,
        available_roles_stash=stashed,
        pool_checked=False,
    )
    _apply()
    row = _row(accounts_table, "111")
    assert row["available_roles"] == []
    assert _plain(row["available_roles_stash"]) == stashed


def test_managed_row_reopens_with_the_full_catalog_and_no_stash_remains(accounts_table):
    _put(accounts_table, "111", available_roles=CURATED, pool_checked=False)
    _apply()
    assert _row(accounts_table, "111")["available_roles"] == []
    accounts_table.update_item(
        Key={"account_id": "111"},
        UpdateExpression="SET pool_checked = :t, sandbox_pool = :f",
        ExpressionAttributeValues={":t": True, ":f": False},
    )
    _apply()
    reopened = _row(accounts_table, "111")
    assert _plain(reopened["available_roles"]) == FULL
    assert "available_roles_stash" not in reopened


def test_a_row_over_the_cap_is_stashed(accounts_table):
    # Not pool-marked and not checked: closed by the catalog stage exactly like the rows beyond the batch cap.
    _put(accounts_table, "222", roles_managed_by_sync=False, available_roles=CURATED)
    _apply()
    row = _row(accounts_table, "222")
    assert row["available_roles"] == []
    assert _plain(row["available_roles_stash"]) == CURATED


def test_a_pool_row_is_stashed_and_restored_after_it_leaves_the_pool(accounts_table):
    _put(accounts_table, "333", roles_managed_by_sync=False, available_roles=CURATED, pool_checked=True)
    _apply(pool={"333"})
    assert _row(accounts_table, "333")["available_roles"] == []
    _apply()
    reopened = _row(accounts_table, "333")
    assert _plain(reopened["available_roles"]) == CURATED
    assert "available_roles_stash" not in reopened


def test_restore_drops_roles_whose_permission_set_no_longer_exists(accounts_table):
    gone = {"name": "Gone", "time_limited": True, "duration_hours": 12}
    _put(
        accounts_table,
        "111",
        roles_managed_by_sync=False,
        available_roles=[],
        available_roles_stash=[*CURATED, gone],
        pool_checked=True,
        sandbox_pool=False,
    )
    _apply()
    reopened = _row(accounts_table, "111")
    assert _plain(reopened["available_roles"]) == CURATED
    assert "available_roles_stash" not in reopened


def test_closing_a_row_with_no_roles_writes_no_stash(accounts_table):
    _put(accounts_table, "444", roles_managed_by_sync=False, available_roles=[])
    _put(accounts_table, "555")
    _apply()
    assert "available_roles_stash" not in _row(accounts_table, "444")
    assert "available_roles_stash" not in _row(accounts_table, "555")
    assert _row(accounts_table, "555")["available_roles"] == []


def test_close_helper_stashes_the_live_roles_not_a_stale_read(accounts_table):
    from src.services.dynamo import close_account_available_roles

    _put(accounts_table, "111", available_roles=CURATED)
    close_account_available_roles("111")
    close_account_available_roles("111")
    row = _row(accounts_table, "111")
    assert row["available_roles"] == []
    assert _plain(row["available_roles_stash"]) == CURATED


def test_close_helper_on_a_deleted_row_is_a_no_op(accounts_table):
    from src.services.dynamo import close_account_available_roles

    close_account_available_roles("999")
    assert "Item" not in accounts_table.get_item(Key={"account_id": "999"})


def test_opening_a_leased_pool_row_keeps_its_stash_and_never_creates_a_row(accounts_table):
    from src.services.dynamo import set_pool_account_available_roles

    _put(accounts_table, "222", sandbox_pool=True, available_roles=[], available_roles_stash=CURATED)
    set_pool_account_available_roles("222", FULL)
    row = _row(accounts_table, "222")
    assert _plain(row["available_roles"]) == FULL
    assert _plain(row["available_roles_stash"]) == CURATED

    with pytest.raises(Exception, match="ConditionalCheckFailed"):
        set_pool_account_available_roles("ghost", FULL)
    assert "Item" not in accounts_table.get_item(Key={"account_id": "ghost"})


def test_opening_a_row_that_is_not_a_pool_account_is_refused_and_changes_nothing(accounts_table):
    """Gap review A m9: a miswired caller must not overwrite an ordinary account's catalog with the pool roles."""
    from src.services.dynamo import set_pool_account_available_roles

    _put(accounts_table, "333", sandbox_pool=False, available_roles=CURATED)
    _put(accounts_table, "444", available_roles=CURATED)  # no sandbox_pool attribute at all

    for account_id in ("333", "444"):
        with pytest.raises(Exception, match="ConditionalCheckFailed"):
            set_pool_account_available_roles(account_id, FULL)
        assert _plain(_row(accounts_table, account_id)["available_roles"]) == CURATED
