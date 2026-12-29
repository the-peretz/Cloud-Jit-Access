from unittest.mock import MagicMock, patch

from src.core.provider_registry import get
from src.services.providers.errors import ProviderOperationFailed
from src.services.sync import format_role_catalog_alert

TENCENT_CATALOG = {
    "AdminPermissions": "rc-vhgh1dcm7ggx",
    "Billing": "rc-evfsrphmld6b",
    "ReadOnly": "rc-eojbmpl58u2g",
}
ALICLOUD_CATALOG = {"AdminAccess": "ac-1", "BillingAdmin": "ac-2", "ReadAccess": "ac-3"}


def nine(*names):
    return [{"name": n, "time_limited": True, "duration_hours": 9} for n in sorted(names)]


def _provider(catalog=None, error=None):
    provider = MagicMock()
    provider.list_accounts.return_value = []
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = {}
    if error is not None:
        provider.list_role_catalog.side_effect = error
    else:
        provider.list_role_catalog.return_value = catalog if catalog is not None else {}
    return provider


def _run(
    providers,
    *,
    flag_on=True,
    projection_on=False,
    accounts=None,
    config=None,
    disabled=(),
    accounts_error=None,
    post_result=True,
    role_update_error=None,
    order=None,
):
    """Run the real per-provider sync loop with the store, audit and publisher seams mocked.

    `order`, when given, collects "config_write", "account_write" and "publish" in call order.
    """
    from src.services.sync import PROJECTION_FLAG, ROLE_CATALOG_FLAG, sync_accounts_for_all_providers

    accounts = accounts or {}
    config = config or {}
    post_behaviour = (
        {"side_effect": post_result} if isinstance(post_result, Exception) else {"return_value": post_result}
    )
    if order is None:
        set_effect, roles_effect, publish_effect = None, role_update_error, None
    else:
        set_effect = _recorder(order, "config_write")
        roles_effect = _recorder(order, "account_write", role_update_error)
        publish_effect = _recorder(order, "publish")
    enabled_flags = set()
    if flag_on:
        enabled_flags.add(ROLE_CATALOG_FLAG)
    if projection_on:
        enabled_flags.add(PROJECTION_FLAG)

    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch(
            "src.services.sync.sync_accounts",
            side_effect=accounts_error,
            return_value={"added": 0, "updated": 0, "deleted": 0},
        ),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch(
            "src.services.sync.is_enabled_entry",
            side_effect=lambda entry: entry.id in providers and entry.id not in disabled,
        ),
        patch("src.services.sync.is_enabled", side_effect=lambda name: name in enabled_flags),
        patch("src.services.sync.get_config_value", side_effect=lambda key, **kwargs: config.get(key)) as get_config,
        patch("src.services.sync.set_config_value", side_effect=set_effect) as set_config,
        patch(
            "src.services.sync.get_accounts_by_provider",
            side_effect=lambda provider_id, *args, **kwargs: [dict(row) for row in accounts.get(provider_id, [])],
        ),
        patch("src.services.sync.update_account_available_roles", side_effect=roles_effect) as update_roles,
        patch("src.services.sync.publish_picker_projection", side_effect=publish_effect) as publish,
        patch("src.services.sync.note_publication_skipped") as skipped,
        patch("src.core.audit.emit") as emit,
        patch("src.services.sync.get_slack_client") as slack_client,
        patch("src.services.sync.post_ops_text", **post_behaviour) as post,
    ):
        sync_accounts_for_all_providers()
    return {
        "get_config": get_config,
        "set_config": set_config,
        "update_roles": update_roles,
        "publish": publish,
        "skipped": skipped,
        "emit": emit,
        "post": post,
        "slack_client": slack_client,
    }


def _recorder(order, label, error=None):
    def effect(*args, **kwargs):
        order.append(label)
        if error is not None:
            raise error

    return effect


def _config_writes(mocks, key):
    return [call.args[1] for call in mocks["set_config"].call_args_list if call.args[0] == key]


def _role_updates(mocks):
    return {call.args[0]: call.args[1] for call in mocks["update_roles"].call_args_list}


def _failed_events(mocks):
    return [call for call in mocks["emit"].call_args_list if call.args[0] == "sync.failed"]


def test_flag_off_does_not_fetch_or_write_tencent_alicloud_catalogs():
    tencent = _provider(TENCENT_CATALOG)
    alicloud = _provider(ALICLOUD_CATALOG)
    mocks = _run(
        {"tencent": tencent, "alicloud": alicloud},
        flag_on=False,
        accounts={"tencent": [{"account_id": "1"}], "alicloud": [{"account_id": "2"}]},
    )
    tencent.list_role_catalog.assert_not_called()
    alicloud.list_role_catalog.assert_not_called()
    mocks["set_config"].assert_not_called()
    mocks["update_roles"].assert_not_called()
    assert _failed_events(mocks) == []


def test_flag_on_writes_full_catalog_at_9h_to_every_managed_account():
    tencent = _provider(TENCENT_CATALOG)
    accounts = {
        "tencent": [
            {"account_id": "900000001011"},
            {
                "account_id": "900000001008",
                "available_roles": [{"name": "AdminPermissions", "time_limited": True, "duration_hours": 12}],
            },
        ]
    }
    mocks = _run({"tencent": tencent}, accounts=accounts)
    assert _role_updates(mocks) == {
        "900000001011": nine("AdminPermissions", "Billing", "ReadOnly"),
        "900000001008": nine("AdminPermissions", "Billing", "ReadOnly"),
    }
    assert _config_writes(mocks, "role_config_ids") == [TENCENT_CATALOG]


def test_alicloud_gets_9h():
    alicloud = _provider(ALICLOUD_CATALOG)
    mocks = _run({"alicloud": alicloud}, accounts={"alicloud": [{"account_id": "5"}]})
    assert _role_updates(mocks) == {"5": nine("AdminAccess", "BillingAdmin", "ReadAccess")}
    assert _config_writes(mocks, "alicloud_access_config_ids") == [ALICLOUD_CATALOG]


def test_unchanged_rows_are_not_rewritten():
    tencent = _provider(TENCENT_CATALOG)
    accounts = {
        "tencent": [
            {"account_id": "already", "available_roles": nine("AdminPermissions", "Billing", "ReadOnly")},
            {"account_id": "stale"},
        ]
    }
    mocks = _run({"tencent": tencent}, accounts=accounts)
    assert set(_role_updates(mocks)) == {"stale"}


def test_unmanaged_account_only_loses_removed_roles():
    tencent = _provider({"Billing": "rc-evfsrphmld6b"})
    accounts = {
        "tencent": [
            {
                "account_id": "pruned",
                "roles_managed_by_sync": False,
                "available_roles": [
                    {"name": "Billing", "time_limited": True, "duration_hours": 12},
                    {"name": "Legacy", "time_limited": True, "duration_hours": 12},
                ],
            }
        ]
    }
    mocks = _run({"tencent": tencent}, accounts=accounts)
    assert _role_updates(mocks) == {
        "pruned": [{"name": "Billing", "time_limited": True, "duration_hours": 12}],
    }


def test_config_map_written_only_when_changed():
    tencent = _provider(TENCENT_CATALOG)
    mocks = _run({"tencent": tencent}, config={"role_config_ids": dict(TENCENT_CATALOG)})
    assert _config_writes(mocks, "role_config_ids") == []

    mocks = _run({"tencent": _provider(TENCENT_CATALOG)}, config={"role_config_ids": {"Billing": "rc-old"}})
    assert _config_writes(mocks, "role_config_ids") == [TENCENT_CATALOG]


def test_changed_id_same_name_rewrites_config_only():
    tencent = _provider({"ReadOnly": "rc-new"})
    accounts = {"tencent": [{"account_id": "ok", "available_roles": nine("ReadOnly")}]}
    mocks = _run({"tencent": tencent}, config={"role_config_ids": {"ReadOnly": "rc-old"}}, accounts=accounts)
    assert _config_writes(mocks, "role_config_ids") == [{"ReadOnly": "rc-new"}]
    assert _role_updates(mocks) == {}
    assert _failed_events(mocks) == []


def test_fetch_failure_is_a_stage_failure_and_blocks_projection():
    tencent = _provider(
        error=ProviderOperationFailed("tencent", "list_role_catalog", "TencentCloudSDKException", "AuthFailure")
    )
    mocks = _run({"tencent": tencent}, projection_on=True, accounts={"tencent": [{"account_id": "1"}]})
    failed = _failed_events(mocks)
    assert len(failed) == 1
    assert failed[0].kwargs["provider"] == "tencent"
    assert failed[0].kwargs["details"] == {
        "stage": "role_catalog",
        "error_class": "ProviderOperationFailed",
        "error_code": "AuthFailure",
        "failed_stages": ["role_catalog"],
    }
    mocks["set_config"].assert_not_called()
    mocks["update_roles"].assert_not_called()
    mocks["skipped"].assert_called_once_with("tencent", "stage_failed")
    mocks["publish"].assert_not_called()


def test_empty_catalog_is_a_failure_and_writes_nothing():
    tencent = _provider({})
    mocks = _run({"tencent": tencent}, accounts={"tencent": [{"account_id": "1"}]})
    failed = _failed_events(mocks)
    assert len(failed) == 1
    assert failed[0].kwargs["details"] == {
        "stage": "role_catalog",
        "error_class": "ProviderOperationFailed",
        "error_code": "empty",
        "failed_stages": ["role_catalog"],
    }
    mocks["set_config"].assert_not_called()
    mocks["update_roles"].assert_not_called()


def test_aws_stage_untouched():
    aws = _provider()
    aws.list_permission_sets.return_value = {"ReadOnly": "arn:aws:sso:::permissionSet/ps-1"}
    mocks = _run({"aws": aws}, accounts={"aws": [{"account_id": "111", "pool_checked": True}]})
    aws.list_role_catalog.assert_not_called()
    assert _role_updates(mocks) == {
        "111": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
    }


def test_disabled_provider_is_not_fetched():
    alicloud = _provider(ALICLOUD_CATALOG)
    tencent = _provider(TENCENT_CATALOG)
    mocks = _run({"tencent": tencent, "alicloud": alicloud}, disabled=("alicloud",), accounts={"tencent": []})
    alicloud.list_role_catalog.assert_not_called()
    tencent.list_role_catalog.assert_called_once()
    completed = [c for c in mocks["emit"].call_args_list if c.args[0] == "sync.completed"]
    assert [c.kwargs["provider"] for c in completed] == ["tencent"]


def test_catalog_stage_runs_when_account_stage_failed():
    tencent = _provider(TENCENT_CATALOG)
    tencent.list_accounts.side_effect = RuntimeError("boom")
    mocks = _run({"tencent": tencent}, accounts={"tencent": []})
    tencent.list_role_catalog.assert_called_once()
    failed = _failed_events(mocks)
    assert len(failed) == 1
    assert failed[0].kwargs["details"]["failed_stages"] == ["accounts"]


def test_provider_entries_have_the_expected_family_and_key():
    from src.services.sync import ROLE_CATALOG_DURATION_HOURS
    from src.core.provider_registry import permission_config_key

    assert ROLE_CATALOG_DURATION_HOURS == {"tencent": 9, "alicloud": 9}
    assert permission_config_key(get("tencent")) == "role_config_ids"
    assert permission_config_key(get("alicloud")) == "alicloud_access_config_ids"


def _direct(previous, fetched):
    """Call sync_provider_role_catalog directly against a store holding `previous`."""
    from src.services.sync import sync_provider_role_catalog

    provider = _provider(fetched)
    with (
        patch("src.services.sync.get_config_value", return_value=previous),
        patch("src.services.sync.set_config_value") as set_config,
        patch("src.services.sync.get_accounts_by_provider", return_value=[]),
        patch("src.services.sync.update_account_available_roles") as update_roles,
    ):
        result = sync_provider_role_catalog(provider, get("tencent"))
    return result, set_config, update_roles


def test_changed_id_same_name_reports_no_removed_or_added():
    result, set_config, _ = _direct({"ReadOnly": "rc-old"}, {"ReadOnly": "rc-new"})
    assert result["removed"] == {}
    assert result["added"] == []
    set_config.assert_called_once_with("role_config_ids", {"ReadOnly": "rc-new"})


def test_removed_is_name_to_old_id_and_added_lists_new_names():
    result, _, _ = _direct(
        {"Legacy": "rc-x", "Billing": "rc-evfsrphmld6b"},
        {"Billing": "rc-evfsrphmld6b", "ReadOnly": "rc-eojbmpl58u2g"},
    )
    assert result["removed"] == {"Legacy": "rc-x"}
    assert result["added"] == ["ReadOnly"]


def test_added_is_sorted_when_several_names_are_new():
    result, _, _ = _direct({}, {"ZetaRole": "rc-z", "AdminPermissions": "rc-a", "Billing": "rc-b"})
    assert result["added"] == ["AdminPermissions", "Billing", "ZetaRole"]
    assert result["removed"] == {}


def test_non_dict_previous_counts_as_empty_so_everything_is_added():
    result, _, _ = _direct(["not", "a", "map"], {"ReadOnly": "rc-eojbmpl58u2g"})
    assert result["added"] == ["ReadOnly"]
    assert result["removed"] == {}


def test_format_role_catalog_alert_exact_copy():
    assert format_role_catalog_alert("tencent", {"ReadOnly": "rc-eojbmpl58u2g"}, ["ReadOnlyAccess"]) == (
        "Tencent role catalog changed: removed ReadOnly (rc-eojbmpl58u2g); added ReadOnlyAccess. "
        "Rules or workflows naming a removed permission no longer match; update them in the console."
    )


def test_format_omits_added_segment_when_nothing_added():
    assert format_role_catalog_alert("alicloud", {"BillingAdmin": "ac-007htpld6yiqo8qppe68"}, []) == (
        "Alicloud role catalog changed: removed BillingAdmin (ac-007htpld6yiqo8qppe68). "
        "Rules or workflows naming a removed permission no longer match; update them in the console."
    )


def test_removed_role_posts_one_ops_message():
    tencent = _provider({"A": "rc-1", "C": "rc-3"})
    mocks = _run(
        {"tencent": tencent},
        config={"role_config_ids": {"A": "rc-1", "B": "rc-2"}},
    )
    mocks["post"].assert_called_once_with(
        mocks["slack_client"].return_value,
        format_role_catalog_alert("tencent", {"B": "rc-2"}, ["C"]),
    )


def test_additions_only_post_the_added_alert():
    tencent = _provider({"A": "rc-1", "B": "rc-2"})
    mocks = _run({"tencent": tencent}, config={"role_config_ids": {"A": "rc-1"}})
    mocks["post"].assert_called_once_with(
        mocks["slack_client"].return_value, format_role_catalog_alert("tencent", {}, ["B"])
    )


def test_absent_previous_config_does_not_alert():
    tencent = _provider(TENCENT_CATALOG)
    mocks = _run({"tencent": tencent}, config={})
    mocks["post"].assert_not_called()
    assert _config_writes(mocks, "role_config_ids") == [TENCENT_CATALOG]


def test_empty_previous_catalog_does_not_flood_added_alerts():
    tencent = _provider(TENCENT_CATALOG)
    mocks = _run({"tencent": tencent}, config={"role_config_ids": {}})
    mocks["post"].assert_not_called()


def test_post_failure_does_not_fail_sync(caplog):
    tencent = _provider({"A": "rc-1"})
    mocks = _run({"tencent": tencent}, config={"role_config_ids": {"A": "rc-1", "B": "rc-2"}}, post_result=False)
    mocks["post"].assert_called_once()
    assert _failed_events(mocks) == []
    completed = [c for c in mocks["emit"].call_args_list if c.args[0] == "sync.completed"]
    assert len(completed) == 1
    assert "Role catalog alert not delivered provider=tencent" in caplog.text


def test_post_exception_does_not_fail_sync(caplog):
    tencent = _provider({"A": "rc-1"})
    mocks = _run(
        {"tencent": tencent},
        config={"role_config_ids": {"A": "rc-1", "B": "rc-2"}},
        post_result=RuntimeError("slack down"),
    )
    assert _failed_events(mocks) == []
    assert len([c for c in mocks["emit"].call_args_list if c.args[0] == "sync.completed"]) == 1
    assert "Role catalog alert not delivered provider=tencent" in caplog.text
    assert "Role catalog alert exception provider=tencent exception_class=RuntimeError" in caplog.text


def test_failed_account_update_keeps_removal_for_next_run():
    previous = {"A": "rc-1", "B": "rc-2"}
    accounts = {"tencent": [{"account_id": "1"}]}

    run1 = _run(
        {"tencent": _provider({"A": "rc-1"})},
        config={"role_config_ids": previous},
        accounts=accounts,
        role_update_error=RuntimeError("throttled"),
    )
    assert _config_writes(run1, "role_config_ids") == []
    run1["post"].assert_not_called()
    failed = _failed_events(run1)
    assert len(failed) == 1
    assert failed[0].kwargs["details"]["stage"] == "role_catalog"

    run2 = _run({"tencent": _provider({"A": "rc-1"})}, config={"role_config_ids": previous}, accounts=accounts)
    run2["post"].assert_called_once_with(
        run2["slack_client"].return_value,
        format_role_catalog_alert("tencent", {"B": "rc-2"}, []),
    )
    assert _config_writes(run2, "role_config_ids") == [{"A": "rc-1"}]
    assert _failed_events(run2) == []


def test_no_alert_when_catalog_stage_fails():
    tencent = _provider(error=RuntimeError("boom"))
    mocks = _run({"tencent": tencent}, config={"role_config_ids": {"B": "rc-2"}})
    mocks["post"].assert_not_called()
    assert len(_failed_events(mocks)) == 1


def test_added_role_stores_union_before_accounts_and_keeps_removed_name_when_loop_fails():
    previous = {"A": "rc-1", "B": "rc-2"}
    fetched = {"A": "rc-1", "ReadOnly": "rc-3"}
    order = []
    mocks = _run(
        {"tencent": _provider(fetched)},
        config={"role_config_ids": previous},
        accounts={"tencent": [{"account_id": "1"}]},
        role_update_error=RuntimeError("throttled"),
        order=order,
    )
    assert _config_writes(mocks, "role_config_ids") == [{"A": "rc-1", "B": "rc-2", "ReadOnly": "rc-3"}]
    assert fetched not in _config_writes(mocks, "role_config_ids")
    assert order == ["config_write", "account_write"]
    assert len(_failed_events(mocks)) == 1


def test_removed_name_still_alerts_on_the_run_after_a_failed_loop():
    previous = {"A": "rc-1", "B": "rc-2"}
    run1 = _run(
        {"tencent": _provider({"A": "rc-1", "ReadOnly": "rc-3"})},
        config={"role_config_ids": previous},
        accounts={"tencent": [{"account_id": "1"}]},
        role_update_error=RuntimeError("throttled"),
    )
    stored_after_failure = _config_writes(run1, "role_config_ids")[0]

    run2 = _run(
        {"tencent": _provider({"A": "rc-1", "ReadOnly": "rc-3"})},
        config={"role_config_ids": stored_after_failure},
        accounts={"tencent": [{"account_id": "1"}]},
    )
    run2["post"].assert_called_once_with(
        run2["slack_client"].return_value,
        format_role_catalog_alert("tencent", {"B": "rc-2"}, []),
    )
    assert _config_writes(run2, "role_config_ids") == [{"A": "rc-1", "ReadOnly": "rc-3"}]


def test_no_change_writes_no_config():
    result, set_config, update_roles = _direct(TENCENT_CATALOG, dict(TENCENT_CATALOG))
    set_config.assert_not_called()
    update_roles.assert_not_called()
    assert result["added"] == [] and result["removed"] == {}


def test_catalog_account_writes_happen_before_picker_projection_publishes():
    tencent = _provider(TENCENT_CATALOG)
    tencent.list_accounts.return_value = [{"account_id": "1"}]
    order = []
    _run(
        {"tencent": tencent},
        projection_on=True,
        accounts={"tencent": [{"account_id": "1"}]},
        order=order,
    )
    assert "account_write" in order and "publish" in order
    assert order.index("account_write") < order.index("publish")


def test_added_alert_is_sent_once_even_when_an_account_update_raises():
    previous = {"A": "rc-1"}
    fetched = {"A": "rc-1", "B": "rc-2"}
    run1 = _run(
        {"tencent": _provider(fetched)},
        config={"role_config_ids": previous},
        accounts={"tencent": [{"account_id": "1"}]},
        role_update_error=RuntimeError("throttled"),
    )
    run1["post"].assert_called_once_with(
        run1["slack_client"].return_value, format_role_catalog_alert("tencent", {}, ["B"])
    )
    assert len(_failed_events(run1)) == 1
    # The next run sees B as stored, so it does not repeat the alert.
    run2 = _run({"tencent": _provider(fetched)}, config={"role_config_ids": previous | fetched})
    run2["post"].assert_not_called()


def test_first_sighting_with_removed_and_added_is_one_combined_alert():
    mocks = _run(
        {"tencent": _provider({"A": "rc-1", "N": "rc-3"})}, config={"role_config_ids": {"A": "rc-1", "B": "rc-2"}}
    )
    mocks["post"].assert_called_once_with(
        mocks["slack_client"].return_value, format_role_catalog_alert("tencent", {"B": "rc-2"}, ["N"])
    )


def test_two_hundred_new_roles_give_capped_text():
    from src.services.sync import ROLE_CATALOG_ALERT_MAX_NAMES

    names = [f"Role{n:03d}-" + "x" * 100 for n in range(200)]
    text = format_role_catalog_alert("tencent", {}, names)
    assert len(text) < 3000
    assert f"and {200 - ROLE_CATALOG_ALERT_MAX_NAMES} more" in text
    assert names[0] in text and names[-1] not in text
    assert "and " not in format_role_catalog_alert("tencent", {}, ["A", "B"]).split("added")[1].split(".")[0]
