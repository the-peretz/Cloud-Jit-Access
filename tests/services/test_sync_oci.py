import time
from unittest.mock import MagicMock, patch

import pytest

from src.core.oci import OCI_ROLE_DURATION_HOURS
from src.core.provider_registry import is_enabled_entry
from src.services.providers.lane_proxy import LaneUnavailable

GROUPS_BOTH = {
    "Admin": {"DEFAULT": "g-a-d", "TEST": "g-a-t"},
    "ReadOnly": {"DEFAULT": "g-r-d", "TEST": "g-r-t"},
    "Billing": {"DEFAULT": "g-b-d", "TEST": "g-b-t"},
}
GROUPS_TEST_ONLY = {role: {"TEST": ids["TEST"]} for role, ids in GROUPS_BOTH.items()}
LANE_ACCOUNTS = [
    {"account_id": "DEFAULT", "account_name": "DEFAULT", "cloud_provider": "oci"},
    {"account_id": "TEST", "account_name": "TEST", "cloud_provider": "oci"},
]
LANE_USERS = [{"email": "DEFAULT#a@acme.example", "user_id": "u1"}, {"email": "TEST#a@acme.example", "user_id": "u2"}]


def _proxy(accounts=None, users=None, accounts_error=None, users_error=None):
    proxy = MagicMock()
    proxy.list_accounts.side_effect = accounts_error
    proxy.list_accounts.return_value = LANE_ACCOUNTS if accounts is None else accounts
    proxy.list_users.side_effect = users_error
    proxy.list_users.return_value = LANE_USERS if users is None else users
    return proxy


def _other():
    provider = MagicMock()
    provider.list_accounts.return_value = [{"account_id": "1"}]
    provider.list_users.return_value = []
    provider.list_role_catalog.return_value = {}
    return provider


def _run(providers, *, groups=GROUPS_BOTH, rows=None, order=None):
    from src.services.sync import sync_accounts_for_all_providers

    rows = rows or []
    written = {}

    def record(label):
        def effect(*args, **kwargs):
            if order is not None:
                order.append(label)
            return {"added": 0, "updated": 0, "deleted": 0, "upserted": 0}

        return effect

    def record_roles(account_id, roles):
        written[account_id] = roles

    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", side_effect=record("accounts")) as sync_accounts,
        patch("src.services.sync.sync_users", side_effect=record("users")) as sync_users,
        patch("src.services.sync.is_enabled_entry", side_effect=lambda e: e.id in providers and is_enabled_entry(e)),
        patch("src.services.sync.is_enabled", return_value=False),
        patch(
            "src.services.sync.get_config_value",
            side_effect=lambda key, **kw: groups if key == "oci_group_ids" else None,
        ),
        patch("src.services.sync.get_table_name", side_effect=lambda logical: f"T-{logical}") as table_name,
        patch("src.services.sync.get_accounts_by_provider", return_value=rows),
        patch("src.services.sync.update_account_available_roles", side_effect=record_roles),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()
    return {"accounts": sync_accounts, "users": sync_users, "roles": written, "emit": emit, "table_name": table_name}


def _failed(mocks):
    return [c for c in mocks["emit"].call_args_list if c.args[0] == "sync.failed"]


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_sync_writes_oci_accounts_users_and_per_tenancy_roles(oci_flag_state):
    rows = [{"account_id": "DEFAULT"}, {"account_id": "TEST"}]
    mocks = _run({"oci": _proxy()}, rows=rows)

    mocks["accounts"].assert_called_once_with("oci", LANE_ACCOUNTS)
    mocks["users"].assert_called_once_with("T-oci_users", LANE_USERS)
    default = {r["name"]: r["duration_hours"] for r in mocks["roles"]["DEFAULT"]}
    test = {r["name"]: r["duration_hours"] for r in mocks["roles"]["TEST"]}
    assert default["Admin"] == 12 and test["Admin"] == 12
    assert [r["name"] for r in mocks["roles"]["DEFAULT"]] == ["Admin", "Billing", "ReadOnly"]
    assert all(r["time_limited"] is True for r in mocks["roles"]["TEST"])
    assert _failed(mocks) == []


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_users_table_comes_from_the_generic_logical_name_not_a_literal(oci_flag_state):
    mocks = _run({"oci": _proxy()}, rows=[])
    assert [c.args[0] for c in mocks["table_name"].call_args_list] == ["oci_users"]


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_sync_with_only_test_seeded_hides_default(oci_flag_state):
    proxy = _proxy(accounts=[LANE_ACCOUNTS[1]])
    rows = [{"account_id": "DEFAULT"}, {"account_id": "TEST"}]
    mocks = _run({"oci": proxy}, groups=GROUPS_TEST_ONLY, rows=rows)

    assert mocks["roles"]["DEFAULT"] == []
    assert len(mocks["roles"]["TEST"]) == 3
    assert _failed(mocks) == []


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_expected_tenancy_missing_credentials_fails_and_deletes_nothing(oci_flag_state):
    proxy = _proxy(accounts_error=LaneUnavailable("lane refused"))
    other = _other()
    mocks = _run({"oci": proxy, "tencent": other})

    calls = [c.args[0] for c in mocks["accounts"].call_args_list]
    assert "oci" not in calls and "tencent" in calls
    assert all(c.args[0] != "T-oci_users" for c in mocks["users"].call_args_list)
    failed = _failed(mocks)
    assert len(failed) == 1 and failed[0].kwargs["provider"] == "oci"
    assert failed[0].kwargs["details"]["stage"] == "accounts"
    assert mocks["roles"] == {}


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_users_fetch_failure_writes_no_accounts_either(oci_flag_state):
    proxy = _proxy(users_error=LaneUnavailable("timeout"))
    mocks = _run({"oci": proxy}, rows=[{"account_id": "DEFAULT"}])

    mocks["accounts"].assert_not_called()
    mocks["users"].assert_not_called()
    assert mocks["roles"] == {}
    assert _failed(mocks)[0].kwargs["details"]["stage"] == "users"


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_oci_sync_shares_one_25s_deadline(oci_flag_state):
    proxy = _proxy()
    before = time.time()
    _run({"oci": proxy})
    after = time.time()

    (accounts_deadline,) = proxy.list_accounts.call_args.args
    (users_deadline,) = proxy.list_users.call_args.args
    assert accounts_deadline == users_deadline
    assert before + 25 - 0.002 <= accounts_deadline / 1000 <= after + 25


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_unmanaged_row_duration_clamped(oci_flag_state):
    rows = [
        {
            "account_id": "DEFAULT",
            "roles_managed_by_sync": False,
            "available_roles": [
                {"name": "Admin", "time_limited": True, "duration_hours": 20},
                {"name": "Gone", "time_limited": True, "duration_hours": 2},
                {"name": "ReadOnly", "time_limited": True, "duration_hours": 3},
            ],
        }
    ]
    mocks = _run({"oci": _proxy()}, rows=rows)

    assert mocks["roles"]["DEFAULT"] == [
        {"name": "Admin", "time_limited": True, "duration_hours": 12},
        {"name": "ReadOnly", "time_limited": True, "duration_hours": 3},
    ]


@pytest.mark.parametrize("oci_flag_state", ["never_enabled", "killed"], indirect=True)
def test_sync_skips_oci_when_flag_off(oci_flag_state):
    proxy = _proxy()
    mocks = _run({"oci": proxy})

    proxy.list_accounts.assert_not_called()
    mocks["accounts"].assert_not_called()
    assert _failed(mocks) == []


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_oci_runs_last(oci_flag_state):
    order = []
    proxy = _proxy()
    other = _other()
    proxy.list_accounts.side_effect = lambda *a: order.append("oci_list") or LANE_ACCOUNTS
    other.list_accounts.side_effect = lambda *a: order.append("other_list") or [{"account_id": "1"}]
    _run({"oci": proxy, "tencent": other})

    assert order == ["other_list", "oci_list"]


def test_sync_writes_the_flat_ceiling_for_every_role():
    from types import SimpleNamespace

    from src.services import sync

    groups = {r: {"DEFAULT": "g", "TEST": "g"} for r in ("Admin", "ReadOnly", "Billing")}
    groups["Billing"] = {"DEFAULT": "g"}
    with patch.object(sync, "_reconcile_available_roles", return_value=0) as rec:
        sync.apply_oci_available_roles(SimpleNamespace(id="oci"), groups)

    catalog = rec.call_args.kwargs["catalog_by_account"]
    assert {r["name"]: r["duration_hours"] for r in catalog["DEFAULT"]} == {
        "Admin": OCI_ROLE_DURATION_HOURS,
        "Billing": OCI_ROLE_DURATION_HOURS,
        "ReadOnly": OCI_ROLE_DURATION_HOURS,
    }
    assert {r["name"]: r["duration_hours"] for r in catalog["TEST"]} == {"Admin": 12, "ReadOnly": 12}


# --- the role catalog is applied per lane (final-review M4) --------------------------------------------------------


def _lane_sync(entry_id):
    """Run ``_sync_lane_provider`` for a fake lane entry with every write stubbed; returns (failures, roles_ok)."""
    from types import SimpleNamespace

    from src.services import sync

    entry = SimpleNamespace(id=entry_id, lane=entry_id)
    failures = []
    with (
        patch.object(sync, "sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch.object(sync, "sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch.object(sync, "users_table_logical_name", return_value="users"),
        patch.object(sync, "permission_config_key", return_value="cfg"),
        patch.object(sync, "get_table_name", side_effect=lambda logical: f"T-{logical}"),
        patch.object(sync, "get_config_value", return_value={}),
    ):
        provider = _proxy()
        *_, roles_ok = sync._sync_lane_provider(entry, provider, failures)
    return failures, roles_ok


def test_unregistered_lane_gets_no_roles_applied_and_fails_loudly(caplog):
    from src.services import sync

    with patch.object(sync, "apply_oci_available_roles") as oci_roles:
        failures, roles_ok = _lane_sync("zz")

    oci_roles.assert_not_called()
    assert roles_ok is False
    assert [stage for stage, _ in failures] == ["role_catalog"]
    assert "no role catalog applier" in caplog.text


def test_registered_lane_applies_its_own_catalog(caplog):
    from src.services import sync

    applier = MagicMock()
    with patch.dict(sync.LANE_ROLE_CATALOG_APPLIERS, {"zz": applier}):
        failures, roles_ok = _lane_sync("zz")

    applier.assert_called_once()
    assert failures == [] and roles_ok is True


def test_oci_is_registered_in_the_lane_role_catalog_registry():
    from src.services import sync

    assert sync.LANE_ROLE_CATALOG_APPLIERS["oci"] is sync.apply_oci_available_roles
