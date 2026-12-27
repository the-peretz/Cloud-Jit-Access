from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_registry import get
from src.services.providers.errors import ProviderOperationFailed

FULL = [
    {"name": "DevAdminAccess", "time_limited": True, "duration_hours": 12},
    {"name": "ReadOnlyAccess", "time_limited": True, "duration_hours": 12},
]
PERMISSION_SETS = {"DevAdminAccess": "arn:a", "ReadOnlyAccess": "arn:b"}


def _row(account_id, **extra):
    return {"account_id": account_id, "cloud_provider": "aws", "pool_checked": True, **extra}


def _provider(pool=frozenset(), tags=None, permission_sets=None):
    provider = MagicMock()
    provider.list_accounts.return_value = []
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = PERMISSION_SETS if permission_sets is None else permission_sets
    provider.list_pool_account_ids.return_value = frozenset(pool)
    provider.account_has_pool_tag.side_effect = lambda account_id: (tags or {})[account_id]
    return provider


def _run(provider, *, rows, config=None, provider_id="aws", classification_error=None, leased=(), leased_error=None):
    """Run the sync for one provider; returns the patched collaborators by name."""
    from src.services.sync import sync_accounts_for_all_providers

    config = {"sandbox_pool_root_ou_id": "ou-root"} if config is None else config
    mocks = {}
    # The table behaves like a table: the reconcile re-read sees the classification writes.
    store = {row["account_id"]: dict(row) for row in rows}

    def write_classification(account_id, *, is_pool, checked):
        if classification_error is not None:
            raise classification_error
        store[account_id].update(sandbox_pool=is_pool, pool_checked=checked)

    with ExitStack() as stack:

        def patched(name, **kwargs):
            mocks[name] = stack.enter_context(patch(f"src.services.sync.{name}", **kwargs))

        patched("all_providers", return_value=[get(provider_id)])
        patched("is_enabled_entry", return_value=True)
        patched("get_provider", return_value=provider)
        patched("sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0})
        patched("sync_users", return_value={"upserted": 0, "deleted": 0})
        patched("get_config_value", side_effect=config.get)
        patched("set_config_value")
        patched("get_accounts_by_provider", side_effect=lambda _id: list(store.values()))
        patched("set_account_pool_classification", side_effect=write_classification)
        patched("update_account_available_roles")
        patched("set_pool_account_available_roles")
        patched("_leased_account_ids", side_effect=leased_error, return_value=frozenset(leased))
        patched("close_account_available_roles")
        patched("_alert_sandbox_check_incomplete")
        mocks["audit"] = stack.enter_context(patch("src.core.audit.emit"))
        sync_accounts_for_all_providers()
    return mocks


def _audit_actions(mocks):
    return [call.args[0] for call in mocks["audit"].call_args_list]


def _updates(mocks):
    """Role writes by account; a close (stash-and-empty) shows as `[]`."""
    writes = {call.args[0]: call.args[1] for call in mocks["update_account_available_roles"].call_args_list}
    writes.update({call.args[0]: call.args[1] for call in mocks["set_pool_account_available_roles"].call_args_list})
    writes.update({call.args[0]: [] for call in mocks["close_account_available_roles"].call_args_list})
    return writes


def _classified(mocks):
    return [
        (call.args[0], call.kwargs["is_pool"], call.kwargs["checked"])
        for call in mocks["set_account_pool_classification"].call_args_list
    ]


def _lookups(provider):
    return sorted(call.args[0] for call in provider.account_has_pool_tag.call_args_list)


def _throttled():
    return ProviderOperationFailed("aws", "tag", "ClientError", "Throttling")


def test_pool_accounts_get_marked_and_an_empty_role_catalog():
    provider = _provider(pool={"222"})
    mocks = _run(provider, rows=[_row("111"), _row("222")])
    assert _classified(mocks) == [("222", True, True)]
    assert _updates(mocks) == {"111": FULL, "222": []}
    provider.account_has_pool_tag.assert_not_called()


def test_account_leaving_the_pool_is_unmarked_only_when_tag_gone():
    provider = _provider(pool=set(), tags={"222": False})
    mocks = _run(provider, rows=[_row("222", sandbox_pool=True, available_roles=[])])
    assert _classified(mocks) == [("222", False, True)]
    assert _updates(mocks) == {"222": FULL}


def test_marked_account_outside_ou_with_tag_stays_marked():
    provider = _provider(pool=set(), tags={"222": True})
    mocks = _run(provider, rows=[_row("222", sandbox_pool=True, available_roles=[])])
    assert _classified(mocks) == []
    assert _updates(mocks) == {}


def test_marked_account_in_ou_needs_no_tag_lookup():
    provider = _provider(pool={"222"})
    mocks = _run(provider, rows=[_row("222", sandbox_pool=True, available_roles=[])])
    provider.account_has_pool_tag.assert_not_called()
    assert _classified(mocks) == []


def test_unchecked_tagged_account_at_root_is_marked_and_closed():
    provider = _provider(pool=set(), tags={"333": True})
    mocks = _run(provider, rows=[_row("111"), _row("333", pool_checked=False)])
    assert _classified(mocks) == [("333", True, True)]
    assert _updates(mocks) == {"111": FULL, "333": []}
    assert _lookups(provider) == ["333"]


def test_tag_lookup_failure_leaves_the_row_unchecked_and_closed():
    provider = _provider(pool=set())
    provider.account_has_pool_tag.side_effect = _throttled()
    mocks = _run(provider, rows=[_row("333", pool_checked=False, available_roles=FULL)])
    assert _classified(mocks) == [("333", True, False)]
    assert _updates(mocks) == {"333": []}
    assert _audit_actions(mocks) == ["sync.failed"]
    assert mocks["audit"].call_args.kwargs["details"]["failed_stages"] == ["sandbox_pool"]


def test_many_tag_failures_are_reported_as_one_failed_stage():
    provider = _provider(pool=set())
    provider.account_has_pool_tag.side_effect = _throttled()
    mocks = _run(provider, rows=[_row("333", pool_checked=False), _row("444", pool_checked=False)])
    assert mocks["audit"].call_args.kwargs["details"]["failed_stages"] == ["sandbox_pool"]


def test_tag_lookup_failure_keeps_a_marked_row_marked():
    provider = _provider(pool=set())
    provider.account_has_pool_tag.side_effect = _throttled()
    mocks = _run(provider, rows=[_row("222", sandbox_pool=True, available_roles=[])])
    assert _classified(mocks) == []
    assert _audit_actions(mocks) == ["sync.failed"]


def test_pool_lookup_failure_skips_role_catalog_and_reports_failure():
    provider = _provider()
    provider.list_pool_account_ids.side_effect = ProviderOperationFailed("aws", "list", "ClientError", "Throttling")
    with patch("src.services.sync.apply_aws_available_roles") as apply_roles:
        mocks = _run(provider, rows=[_row("111"), _row("333", pool_checked=False)])
    apply_roles.assert_not_called()
    assert _updates(mocks) == {}
    provider.list_permission_sets.assert_not_called()
    assert _audit_actions(mocks) == ["sync.failed"]
    details = mocks["audit"].call_args.kwargs["details"]
    assert details["stage"] == "sandbox_pool"
    assert details["failed_stages"] == ["sandbox_pool"]


def test_mark_write_failure_skips_role_catalog():
    provider = _provider(pool={"222"})
    with patch("src.services.sync.apply_aws_available_roles") as apply_roles:
        mocks = _run(provider, rows=[_row("222")], classification_error=RuntimeError("write"))
    apply_roles.assert_not_called()
    assert mocks["audit"].call_args.kwargs["details"]["failed_stages"] == ["sandbox_pool"]


def test_crash_after_the_row_is_written_still_classifies_it_on_the_next_sync():
    row = _row("333", pool_checked=False)
    first = _provider()
    first.list_pool_account_ids.side_effect = ProviderOperationFailed("aws", "list", "ClientError", "Throttling")
    run_1 = _run(first, rows=[row])
    assert _updates(run_1) == {}
    assert _classified(run_1) == []

    second = _provider(pool=set(), tags={"333": True})
    run_2 = _run(second, rows=[row])
    assert _classified(run_2) == [("333", True, True)]
    assert _updates(run_2) == {"333": []}


def test_unset_key_still_tag_checks_an_unchecked_tagged_account():
    provider = _provider(tags={"333": True})
    mocks = _run(provider, rows=[_row("333", pool_checked=False)], config={})
    provider.list_pool_account_ids.assert_not_called()
    assert _classified(mocks) == [("333", True, True)]
    assert _updates(mocks) == {"333": []}


def test_unset_key_opens_an_untagged_unchecked_account_in_the_same_sync():
    provider = _provider(tags={"111": False})
    mocks = _run(provider, rows=[_row("111", pool_checked=False, available_roles=FULL)], config={})
    provider.list_pool_account_ids.assert_not_called()
    assert _classified(mocks) == [("111", False, True)]
    assert _updates(mocks) == {}


def test_unset_key_tag_lookup_failure_closes_an_unchecked_account():
    provider = _provider()
    provider.account_has_pool_tag.side_effect = _throttled()
    mocks = _run(provider, rows=[_row("111", pool_checked=False, available_roles=FULL)], config={})
    assert _updates(mocks) == {"111": []}
    assert _audit_actions(mocks) == ["sync.failed"]


def test_preexisting_rows_are_checked_and_stay_open_within_the_batch():
    provider = _provider(pool=set(), tags={"111": False, "112": False})
    rows = [_row(i, pool_checked=False, available_roles=FULL) for i in ("111", "112")]
    mocks = _run(provider, rows=rows)
    assert _classified(mocks) == [("111", False, True), ("112", False, True)]
    assert _updates(mocks) == {}


def test_unchecked_rows_beyond_the_batch_cap_stay_closed_until_the_next_sync():
    ids = [f"{n:03d}" for n in range(150)]
    provider = _provider(pool=set(), tags={i: False for i in ids})
    rows = [_row(i, pool_checked=False, available_roles=FULL) for i in ids]
    mocks = _run(provider, rows=rows)
    assert _lookups(provider) == ids[:100]
    assert len(_classified(mocks)) == 100
    assert _updates(mocks) == {i: [] for i in ids[100:]}
    assert _audit_actions(mocks) == ["sync.completed"]


def test_marked_rows_outside_the_ou_are_looked_up_even_when_the_batch_is_full():
    ids = [f"{n:03d}" for n in range(100)]
    provider = _provider(pool=set(), tags={**{i: False for i in ids}, "999": False})
    rows = [_row(i, pool_checked=False) for i in ids] + [_row("999", sandbox_pool=True, available_roles=[])]
    mocks = _run(provider, rows=rows)
    assert "999" in _lookups(provider)
    assert ("999", False, True) in _classified(mocks)


def test_unset_key_retry_unmarks_a_row_flagged_only_by_an_earlier_failed_lookup():
    provider = _provider(tags={"222": False})
    rows = [_row("222", sandbox_pool=True, pool_checked=False, available_roles=[])]
    mocks = _run(provider, rows=rows, config={})
    provider.list_pool_account_ids.assert_not_called()
    assert _classified(mocks) == [("222", False, True)]
    assert _updates(mocks) == {"222": FULL}


def test_unset_key_retry_that_fails_again_keeps_the_row_closed_and_unchecked():
    provider = _provider()
    provider.account_has_pool_tag.side_effect = _throttled()
    rows = [_row("222", sandbox_pool=True, pool_checked=False, available_roles=[])]
    mocks = _run(provider, rows=rows, config={})
    assert _lookups(provider) == ["222"]
    assert _classified(mocks) == []
    assert _updates(mocks) == {}
    assert _audit_actions(mocks) == ["sync.failed"]


def test_unset_key_retry_that_finds_the_tag_confirms_the_pool_mark():
    provider = _provider(tags={"222": True})
    rows = [_row("222", sandbox_pool=True, pool_checked=False, available_roles=[])]
    mocks = _run(provider, rows=rows, config={})
    assert _classified(mocks) == [("222", True, True)]
    assert _updates(mocks) == {}


def test_flagged_unchecked_rows_are_retried_before_never_checked_ones_under_the_cap():
    ids = [f"{n:03d}" for n in range(100)]
    provider = _provider(tags={**{i: False for i in ids}, "zzz": False})
    rows = [_row(i, pool_checked=False) for i in ids]
    rows.append(_row("zzz", sandbox_pool=True, pool_checked=False, available_roles=[]))
    mocks = _run(provider, rows=rows, config={})
    looked_up = _lookups(provider)
    assert len(looked_up) == 100
    assert "zzz" in looked_up
    assert "099" not in looked_up
    assert ("zzz", False, True) in _classified(mocks)


def test_unset_key_leaves_a_checked_marked_row_alone():
    provider = _provider()
    rows = [_row("222", sandbox_pool=True, pool_checked=True, available_roles=[])]
    mocks = _run(provider, rows=rows, config={})
    provider.account_has_pool_tag.assert_not_called()
    assert _classified(mocks) == []


def test_unset_root_ou_makes_no_org_call_and_keeps_marks_and_alerts():
    provider = _provider()
    rows = [_row("111"), _row("222", sandbox_pool=True, available_roles=[])]
    mocks = _run(provider, rows=rows, config={})
    provider.list_pool_account_ids.assert_not_called()
    provider.account_has_pool_tag.assert_not_called()
    assert _classified(mocks) == []
    mocks["_alert_sandbox_check_incomplete"].assert_called_once()
    assert "unset" in mocks["_alert_sandbox_check_incomplete"].call_args.args[0]
    assert _updates(mocks) == {"111": FULL}


def test_unset_root_ou_without_marks_is_silent_and_behaves_as_before():
    provider = _provider()
    mocks = _run(provider, rows=[_row("111")], config={})
    provider.list_pool_account_ids.assert_not_called()
    mocks["_alert_sandbox_check_incomplete"].assert_not_called()
    mocks["update_account_available_roles"].assert_called_once_with("111", FULL)
    assert _audit_actions(mocks) == ["sync.completed"]


def test_default_exclusions_drop_every_isb_permission_set():
    provider = _provider(
        permission_sets={
            "DevAdminAccess": "arn:a",
            "IsbAdmins": "arn:b",
            "IsbManagers": "arn:c",
            "ISB-SandboxDoorway": "arn:d",
            "InnovationSandbox-ndx_IsbAdmins": "arn:e",
        }
    )
    mocks = _run(provider, rows=[_row("111")], config={})
    mocks["set_config_value"].assert_called_once_with("aws_permission_set_ids", {"DevAdminAccess": "arn:a"})
    mocks["update_account_available_roles"].assert_called_once_with("111", [FULL[0]])


def test_configured_substrings_replace_the_default():
    from src.services.sync import sync_aws_permission_sets

    provider = _provider(permission_sets={"IsbAdmins": "arn:1", "Corp-X": "arn:2", "Keep": "arn:3"})
    config = {"aws_excluded_permission_set_substrings": ["Corp"]}
    with (
        patch("src.services.sync.get_config_value", side_effect=config.get),
        patch("src.services.sync.set_config_value"),
    ):
        result = sync_aws_permission_sets(provider, get("aws"))
    assert result == {"IsbAdmins": "arn:1", "Keep": "arn:3"}


def test_configured_prefixes_replace_the_default():
    from src.services.sync import sync_aws_permission_sets

    provider = _provider(permission_sets={"ISB-X": "arn:1", "Corp-X": "arn:2", "Keep": "arn:3"})
    with (
        patch(
            "src.services.sync.get_config_value", side_effect={"aws_excluded_permission_set_prefixes": ["Corp-"]}.get
        ),
        patch("src.services.sync.set_config_value") as set_value,
    ):
        result = sync_aws_permission_sets(provider, get("aws"))
    assert result == {"ISB-X": "arn:1", "Keep": "arn:3"}
    set_value.assert_called_once_with("aws_permission_set_ids", result)


def test_all_permission_sets_excluded_skips_the_config_write():
    from src.services.sync import sync_aws_permission_sets

    provider = _provider(permission_sets={"ISB-X": "arn:1"})
    with (
        patch("src.services.sync.get_config_value", return_value=None),
        patch("src.services.sync.set_config_value") as set_value,
    ):
        assert sync_aws_permission_sets(provider, get("aws")) == {}
    set_value.assert_not_called()


def test_aws_gov_is_never_pool_marked():
    provider = _provider(pool={"222"})
    mocks = _run(provider, rows=[_row("222")], provider_id="aws-gov")
    provider.list_pool_account_ids.assert_not_called()
    mocks["set_account_pool_classification"].assert_not_called()
    mocks["_alert_sandbox_check_incomplete"].assert_not_called()


def test_sweep_alert_helper_is_non_fatal_and_uses_the_incomplete_message():
    from src.services import sync

    with (
        patch("src.services.sync.get_slack_client", return_value="client"),
        patch("src.services.sync.notify_operators") as notify,
    ):
        sync._alert_sandbox_check_incomplete("detail text")
    notify.assert_called_once_with("client", reason="sandbox_check_incomplete", detail="detail text")
    with patch("src.services.sync.get_slack_client", side_effect=RuntimeError("secret-token")):
        sync._alert_sandbox_check_incomplete("detail text")


@pytest.mark.parametrize("pool", [frozenset(), frozenset({"222"})])
def test_reconcile_pool_account_is_empty_even_when_unmanaged(pool):
    from types import SimpleNamespace

    from src.services.sync import _reconcile_available_roles

    row = {"account_id": "222", "roles_managed_by_sync": False, "available_roles": FULL}
    with (
        patch("src.services.sync.get_accounts_by_provider", return_value=[row]),
        patch("src.services.sync.update_account_available_roles") as update,
        patch("src.services.sync.close_account_available_roles") as close,
    ):
        _reconcile_available_roles(SimpleNamespace(id="aws"), {"DevAdminAccess"}, FULL, pool_account_ids=pool)
    if pool:
        close.assert_called_once_with("222")
        update.assert_not_called()
    else:
        close.assert_not_called()
        update.assert_called_once_with("222", [FULL[0]])


def test_a_row_that_appeared_after_the_pool_stage_snapshot_is_closed():
    from types import SimpleNamespace

    from src.services.sync import apply_aws_available_roles

    late_row = {"account_id": "444", "cloud_provider": "aws"}
    marked_row = {"account_id": "555", "cloud_provider": "aws", "pool_checked": True, "sandbox_pool": True}
    open_row = {"account_id": "666", "cloud_provider": "aws", "pool_checked": True}
    with (
        patch("src.services.sync.get_accounts_by_provider", return_value=[late_row, marked_row, open_row]),
        patch("src.services.sync.update_account_available_roles") as update,
        patch("src.services.sync.close_account_available_roles") as close,
    ):
        apply_aws_available_roles({"DevAdminAccess"}, SimpleNamespace(id="aws"), pool_account_ids=frozenset())
    assert {call.args[0] for call in close.call_args_list} == {"444", "555"}
    assert {call.args[0]: call.args[1] for call in update.call_args_list} == {"666": [FULL[0]]}


def test_aws_gov_rows_need_no_pool_check():
    from types import SimpleNamespace

    from src.services.sync import apply_aws_available_roles

    with (
        patch("src.services.sync.get_accounts_by_provider", return_value=[{"account_id": "777"}]),
        patch("src.services.sync.update_account_available_roles") as update,
    ):
        apply_aws_available_roles({"DevAdminAccess"}, SimpleNamespace(id="aws-gov"))
    update.assert_called_once_with("777", [FULL[0]])


# --- Plan 2 Task 2: leased pool accounts carry the pool roles ----------------------------------

POOL_ROLES = [
    {"name": "DevAdminAccess", "time_limited": True, "duration_hours": 12},
    {"name": "ReadOnlyAccess", "time_limited": True, "duration_hours": 12},
]


def test_leased_pool_account_gets_pool_roles():
    provider = _provider(pool={"222"})
    mocks = _run(provider, rows=[_row("111"), _row("222")], leased={"222"})
    assert _updates(mocks) == {"111": FULL, "222": POOL_ROLES}
    mocks["close_account_available_roles"].assert_not_called()
    # Opening a leased account never drops the stash the close kept.
    mocks["update_account_available_roles"].assert_called_once_with("111", FULL)


def test_pool_roles_keep_only_synced_permission_sets():
    provider = _provider(pool={"222"}, permission_sets={"ReadOnlyAccess": "arn:b", "Other": "arn:c"})
    mocks = _run(provider, rows=[_row("222")], leased={"222"})
    assert _updates(mocks) == {"222": [POOL_ROLES[1]]}


def test_a_pool_account_without_a_lease_stays_closed():
    provider = _provider(pool={"222"})
    mocks = _run(provider, rows=[_row("222", available_roles=POOL_ROLES)], leased={"999"})
    assert _updates(mocks) == {"222": []}


def test_a_lease_never_opens_a_row_that_is_not_confirmed_pool():
    """The leased set is eventually consistent and never authorization: only a checked, marked row opens."""
    provider = _provider(pool=set())
    provider.account_has_pool_tag.side_effect = _throttled()
    mocks = _run(provider, rows=[_row("333", pool_checked=False, available_roles=POOL_ROLES)], leased={"333"})
    assert _updates(mocks) == {"333": []}


def test_a_leased_id_for_an_ordinary_account_changes_nothing():
    provider = _provider(pool=set())
    mocks = _run(provider, rows=[_row("111")], leased={"111"})
    assert _updates(mocks) == {"111": FULL}


def test_a_lease_read_failure_closes_pool_accounts_and_is_reported_without_aborting_the_sync():
    provider = _provider(pool={"222"})
    mocks = _run(
        provider,
        rows=[_row("111"), _row("222", available_roles=POOL_ROLES)],
        leased_error=RuntimeError("throttled"),
    )
    assert _updates(mocks) == {"111": FULL, "222": []}
    assert _audit_actions(mocks) == ["sync.failed"]
    assert mocks["audit"].call_args.kwargs["details"]["failed_stages"] == ["sandbox_leases"]


def test_leases_are_only_read_for_the_aws_provider():
    provider = _provider()
    mocks = _run(provider, rows=[_row("111")], provider_id="aws-gov")
    mocks["_leased_account_ids"].assert_not_called()


def test_pool_roles_catalog_default_and_configured_names():
    from src.services.sync import pool_roles_catalog

    with patch("src.services.sync.get_config_value", return_value=None):
        assert pool_roles_catalog({"DevAdminAccess", "ReadOnlyAccess", "X"}) == POOL_ROLES
    with patch("src.services.sync.get_config_value", return_value=["ReadOnlyAccess", "Other"]):
        assert pool_roles_catalog({"DevAdminAccess", "ReadOnlyAccess"}) == [POOL_ROLES[1]]
    with patch("src.services.sync.get_config_value", return_value=[]):  # an empty list is not a configuration
        assert pool_roles_catalog({"DevAdminAccess"}) == [POOL_ROLES[0]]


def test_pool_roles_catalog_reads_the_synced_set_when_not_given_one():
    from src.services.sync import pool_roles_catalog

    def config(key):
        return {"aws_permission_set_ids": {"ReadOnlyAccess": "arn:b"}}.get(key)

    with patch("src.services.sync.get_config_value", side_effect=config):
        assert pool_roles_catalog() == [POOL_ROLES[1]]


def test_leased_account_ids_pages_the_active_index_and_ignores_rows_without_an_account():
    from src.services.sync import _leased_account_ids

    pages = iter(
        [
            ([{"account_id": "1"}, {"lease_id": "no-account"}], {"pk": "k"}),
            ([{"account_id": "2"}], None),
        ]
    )
    with patch("src.services.sandbox_lease_store.leases_by_status", side_effect=lambda *a, **k: next(pages)) as read:
        assert _leased_account_ids() == frozenset({"1", "2"})
    assert read.call_args_list[0].args == ("active",)
    assert read.call_args_list[1].kwargs["start_key"] == {"pk": "k"}


def test_leases_are_not_read_when_there_are_no_pool_accounts():
    """With nothing marked or unchecked there is nothing a lease could open: skip the read."""
    provider = _provider(pool=set())
    mocks = _run(provider, rows=[_row("111")])
    mocks["_leased_account_ids"].assert_not_called()
    assert _updates(mocks) == {"111": FULL}
