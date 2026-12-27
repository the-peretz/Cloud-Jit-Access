"""A lane whose catalog entry says ``users_sync=False`` never lists or writes users."""

import dataclasses
from unittest.mock import MagicMock, patch

import pytest

from src.core import provider_catalog
from src.services import sync


class Provider:
    def __init__(self):
        self.calls = []

    def list_accounts(self, deadline_ms):
        self.calls.append("list_accounts")
        return [{"account_id": "a1"}]

    def list_users(self, deadline_ms):
        self.calls.append("list_users")
        return [{"email": "u@example.com"}]


@pytest.fixture
def stubs():
    users = MagicMock(return_value={"upserted": 0, "deleted": 0})
    accounts = MagicMock(return_value={"added": 0, "updated": 0, "deleted": 0})
    table = MagicMock(return_value="T")
    applier = MagicMock()
    with (
        patch.object(sync, "sync_users", users),
        patch.object(sync, "sync_accounts", accounts),
        patch.object(sync, "get_table_name", table),
        patch.object(sync, "get_config_value", return_value={}),
        patch.dict(sync.LANE_ROLE_CATALOG_APPLIERS, {"oci": applier}),
    ):
        yield users, accounts, table, applier


def _entry(users_sync):
    return dataclasses.replace(provider_catalog.get("oci"), users_sync=users_sync)


def test_a_lane_without_users_sync_never_calls_list_users(stubs):
    users, accounts, table, applier = stubs
    provider, failures = Provider(), []

    _, account_result, user_result, roles_ok = sync._sync_lane_provider(_entry(False), provider, failures)

    assert provider.calls == ["list_accounts"] and failures == []
    assert user_result is None and roles_ok is True and account_result is not None
    users.assert_not_called()
    table.assert_not_called()
    accounts.assert_called_once()
    applier.assert_called_once()


def test_oracle_still_syncs_users(stubs):
    users, *_ = stubs
    provider, failures = Provider(), []

    _, _, user_result, roles_ok = sync._sync_lane_provider(provider_catalog.get("oci"), provider, failures)

    assert provider.calls == ["list_accounts", "list_users"]
    assert user_result == {"upserted": 0, "deleted": 0} and roles_ok is True and failures == []
    users.assert_called_once()
