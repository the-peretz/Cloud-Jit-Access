from types import SimpleNamespace
from unittest.mock import patch

from src.services.sync import _reconcile_available_roles

ENTRY = SimpleNamespace(id="tencent-main")
FULL = [
    {"name": "Admin", "time_limited": True, "duration_hours": 9},
    {"name": "ReadOnly", "time_limited": True, "duration_hours": 9},
]


def _run(accounts, names=frozenset({"Admin", "ReadOnly"})):
    with (
        patch("src.services.sync.get_accounts_by_provider", return_value=accounts) as get_accounts,
        patch("src.services.sync.update_account_available_roles") as update,
    ):
        count = _reconcile_available_roles(ENTRY, set(names), FULL)
    get_accounts.assert_called_once_with(ENTRY.id)
    return count, update


def test_managed_row_gets_full_catalog():
    accounts = [{"account_id": "a1", "available_roles": []}]
    count, update = _run(accounts)
    update.assert_called_once_with("a1", FULL)
    assert count == 1


def test_managed_flag_true_is_managed():
    accounts = [{"account_id": "a1", "roles_managed_by_sync": True, "available_roles": []}]
    count, update = _run(accounts)
    update.assert_called_once_with("a1", FULL)
    assert count == 1


def test_unmanaged_row_only_loses_names_outside_allowed_set_and_keeps_entries_verbatim():
    old_12h = {"name": "Admin", "time_limited": True, "duration_hours": 12}
    accounts = [
        {
            "account_id": "a2",
            "roles_managed_by_sync": False,
            "available_roles": [old_12h, {"name": "Gone", "time_limited": True, "duration_hours": 12}],
        }
    ]
    count, update = _run(accounts)
    update.assert_called_once_with("a2", [old_12h])
    assert count == 1


def test_unmanaged_row_drops_non_dict_entries():
    accounts = [{"account_id": "a3", "roles_managed_by_sync": False, "available_roles": ["Admin", None]}]
    count, update = _run(accounts)
    update.assert_called_once_with("a3", [])
    assert count == 1


def test_unmanaged_row_with_nothing_to_drop_is_not_rewritten():
    accounts = [
        {
            "account_id": "a4",
            "roles_managed_by_sync": False,
            "available_roles": [{"name": "Admin", "time_limited": True, "duration_hours": 12}],
        }
    ]
    count, update = _run(accounts)
    update.assert_not_called()
    assert count == 0


def test_unmanaged_row_with_no_available_roles_is_not_rewritten_when_already_empty():
    accounts = [{"account_id": "a5", "roles_managed_by_sync": False, "available_roles": []}]
    count, update = _run(accounts)
    update.assert_not_called()
    assert count == 0


def test_managed_row_already_at_full_catalog_is_not_rewritten_and_count_is_returned():
    accounts = [
        {"account_id": "m1", "available_roles": FULL},
        {"account_id": "m2", "available_roles": []},
        {"account_id": "u1", "roles_managed_by_sync": False, "available_roles": FULL[:1]},
    ]
    count, update = _run(accounts)
    assert count == 1
    update.assert_called_once_with("m2", FULL)
