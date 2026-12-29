from decimal import Decimal
from unittest.mock import Mock, call, patch

import pytest

from src.core.provider_catalog import get
from src.services import sync
from tests.support.azure_roles import ROLES

READER, CONTRIBUTOR = ROLES["Reader"], ROLES["Contributor"]


def test_every_subscription_of_a_tenant_gets_the_same_clamped_catalog():
    ids = {"Reader": READER, "Contributor": CONTRIBUTOR, "Owner": READER}
    limits = {"Reader": {"max_hours": 12}, "Contributor": {"max_hours": 4}, "Owner": {"max_hours": 1}}
    config = {"azure_dev_role_ids": ids, "azure_dev_role_limits": limits}
    rows = [
        {"account_id": "sub-a", "cloud_provider": "azure-dev"},
        {"account_id": "sub-b", "cloud_provider": "azure-dev"},
        {"account_id": "sub-c", "cloud_provider": "azure-primary"},
    ]
    with (
        patch("src.core.azure_config.get_config_value", side_effect=config.get),
        patch(
            "src.services.sync.get_accounts_by_provider",
            side_effect=lambda p: [r for r in rows if r["cloud_provider"] == p],
        ),
        patch("src.services.sync.update_account_available_roles") as update,
    ):
        result = sync.apply_azure_available_roles(get("azure-dev"), ids)
    expected = [
        {"name": "Contributor", "time_limited": True, "duration_hours": 4},
        {"name": "Reader", "time_limited": True, "duration_hours": 12},
    ]
    assert result == {"updated": 2}
    assert {c.args[0]: c.args[1] for c in update.call_args_list} == {"sub-a": expected, "sub-b": expected}


def test_every_tenant_has_an_applier():
    for provider in ("azure-primary", "azure-dev", "azure-research"):
        assert sync.LANE_ROLE_CATALOG_APPLIERS[provider] is sync.apply_azure_available_roles


def _sync_tenant(ids, limits):
    values = {"azure_dev_role_ids": ids, "azure_dev_role_limits": limits}
    read = Mock(side_effect=values.get)
    rows = [{"account_id": "sub-a", "available_roles": [{"name": "Stale"}]}]
    provider = Mock()
    provider.list_accounts.return_value = rows
    failures = []
    with (
        patch.object(sync, "get_config_value", read),
        patch("src.core.azure_config.get_config_value", read),
        patch.object(sync, "sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch.object(sync, "get_accounts_by_provider", return_value=rows),
        patch.object(sync, "update_account_available_roles") as update,
    ):
        *_, roles_ok = sync._sync_lane_provider(get("azure-dev"), provider, failures)
    assert roles_ok and not failures
    update.assert_called_once()
    assert read.call_args_list == [call("azure_dev_role_ids"), call("azure_dev_role_limits")]
    return update.call_args.args


@pytest.mark.parametrize("ids", [["Reader"], "Reader", 123])
def test_malformed_role_ids_clear_stale_roles(ids):
    assert _sync_tenant(ids, {"Reader": {"max_hours": 12}}) == ("sub-a", [])


@pytest.mark.parametrize("fraction", [Decimal("1.5"), 1.5])
def test_fractional_limit_drops_only_the_invalid_role(fraction):
    ids = {"Reader": READER, "Contributor": CONTRIBUTOR}
    limits = {"Reader": {"max_hours": Decimal("12.0")}, "Contributor": {"max_hours": fraction}}
    account, roles = _sync_tenant(ids, limits)
    assert account == "sub-a"
    assert roles == [{"name": "Reader", "time_limited": True, "duration_hours": 12}]
    assert type(roles[0]["duration_hours"]) is int


def test_sync_publishes_exactly_the_roles_with_positive_limits():
    limits = {name: {"max_hours": 2} for name in ROLES}
    _, catalog = _sync_tenant(ROLES, limits)
    assert catalog == [{"name": name, "time_limited": True, "duration_hours": 2} for name in sorted(ROLES)]
    assert _sync_tenant(ROLES, {}) == ("sub-a", [])


def test_workflow_roles_are_published_with_legacy_configuration():
    limits = {"Reader": {"max_hours": 12}, "Contributor": {"max_hours": 4}}
    _, catalog = _sync_tenant(ROLES, limits)
    assert {item["name"] for item in catalog} == set(ROLES)
    assert all(item["time_limited"] for item in catalog)
    assert set(limits) == {"Reader", "Contributor"}
