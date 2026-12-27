import logging
from types import SimpleNamespace
from unittest.mock import patch


from src.services import sync

ENTRY = SimpleNamespace(id="gcp")
IDS = {"Writer": "roles/writer", "Admin": "roles/admin", "Owner": "roles/owner", "Bare": "roles/x"}
LIMITS = {
    "Writer": {"max_hours": 9, "elevated": False},
    "Admin": {"max_hours": 4, "elevated": True},
    "Owner": {"max_hours": 4, "elevated": True},
}


def _apply(accounts, role_ids=IDS, limits=LIMITS):
    with (
        patch(
            "src.services.sync.get_config_value", side_effect=lambda k, **_: limits if k == "gcp_role_limits" else None
        ),
        patch("src.services.sync.get_accounts_by_provider", return_value=accounts),
        patch("src.services.sync.update_account_available_roles") as update,
    ):
        result = sync.apply_gcp_available_roles(ENTRY, role_ids)
    return result, update


def test_every_project_gets_the_same_clamped_catalog(caplog):
    caplog.set_level(logging.ERROR)
    accounts = [{"account_id": "proj-a", "available_roles": []}, {"account_id": "proj-b", "available_roles": []}]
    result, update = _apply(accounts)
    expected = [
        {"name": "Admin", "time_limited": True, "duration_hours": 4},
        {"name": "Writer", "time_limited": True, "duration_hours": 9},
    ]
    assert result == {"updated": 2}
    assert {c.args[0]: c.args[1] for c in update.call_args_list} == {"proj-a": expected, "proj-b": expected}


def test_a_legacy_role_in_config_is_left_out_with_an_error_log(caplog):
    caplog.set_level(logging.ERROR)
    _apply([{"account_id": "proj-a", "available_roles": []}])
    errors = " ".join(r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR)
    assert "Owner" in errors and "Bare" in errors


def test_unchanged_rows_are_not_rewritten():
    catalog = [
        {"name": "Admin", "time_limited": True, "duration_hours": 4},
        {"name": "Writer", "time_limited": True, "duration_hours": 9},
    ]
    result, update = _apply([{"account_id": "proj-a", "available_roles": catalog}])
    assert result == {"updated": 0}
    update.assert_not_called()


def test_the_applier_is_registered_for_the_gcp_lane():
    assert sync.LANE_ROLE_CATALOG_APPLIERS["gcp"] is sync.apply_gcp_available_roles


def test_empty_config_writes_an_empty_catalog():
    _, update = _apply([{"account_id": "proj-a", "available_roles": [{"name": "Admin"}]}], role_ids={}, limits={})
    update.assert_called_once_with("proj-a", [])


def test_a_malformed_limits_entry_is_left_out_and_the_sync_still_completes():
    limits = {**LIMITS, "Writer": {"max_hours": 0}, "Admin": "typo"}
    stale = [{"name": "Writer", "time_limited": True, "duration_hours": 9}]
    accounts = [{"account_id": "proj-a", "available_roles": stale}]
    result, update = _apply(accounts, limits=limits)
    assert result == {"updated": 1}
    assert update.call_args.args[1] == []


def test_dynamodb_decimal_limits_still_produce_the_catalog():
    """The 2026-11-22 live sync wrote an empty catalog to all 420 projects: gcp_role_limits came back as Decimal."""
    from decimal import Decimal

    limits = {name: {**entry, "max_hours": Decimal(entry["max_hours"])} for name, entry in LIMITS.items()}
    result, update = _apply([{"account_id": "proj-a", "available_roles": []}], limits=limits)
    assert result == {"updated": 1}
    assert update.call_args.args[1] == [
        {"name": "Admin", "time_limited": True, "duration_hours": 4},
        {"name": "Writer", "time_limited": True, "duration_hours": 9},
    ]
