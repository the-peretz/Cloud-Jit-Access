from unittest.mock import MagicMock, patch

import pytest

from src.core import gcp, lanes, provider_registry as registry
from src.core.errors import ProviderDisabled
from src.core.lanes import is_lane_provider, lane_operation_id, lane_timing, parse_lane_operation_id
from src.core.provider_catalog import GCP_FLAG, all_providers, get, permission_config_key, verify_config_key
from src.core.provider_gate import OP_GRANT_CREATE, require_provider_enabled
from src.security.policy_authority import PROTECTED_CONFIG_KEYS
from src.services.providers import gcp_identity, lane_proxy

RID = "0a1b2c3d-0000-4000-8000-000000000001"


def test_gcp_entry_shape():
    entry = get("gcp")
    assert (entry.group, entry.group_label) == (None, None)
    assert all_providers()[5] is entry
    assert (
        entry.id,
        entry.key,
        entry.display_name,
        entry.family,
        entry.partition,
        entry.default_region,
        entry.credentials,
        entry.flag,
        entry.catalog_execution,
        entry.lane,
        entry.shared_membership,
        entry.users_sync,
    ) == (
        "gcp",
        "gcp",
        "Google Cloud",
        "gcp",
        None,
        None,
        "workload_identity",
        "provider.gcp",
        True,
        "gcp",
        False,
        False,
    )
    assert GCP_FLAG == "provider.gcp"


def test_gcp_config_keys():
    entry = get("gcp")
    assert permission_config_key(entry) == "gcp_role_ids"
    assert verify_config_key(entry) == "gcp_verify_assignments"
    assert "gcp_role_ids" in PROTECTED_CONFIG_KEYS


def test_gcp_is_a_lane_provider_and_reports_removal_outcomes():
    assert is_lane_provider("gcp") is True and gcp_identity.REPORTS_REMOVAL_OUTCOME is True
    timing = lane_timing("gcp")
    assert timing.confirmed_grant_min_age_seconds == 600
    assert (timing.add_window_seconds, timing.stamp_margin_seconds) == (120, 300)
    assert (timing.followup_delay_seconds, timing.second_pass_delay_seconds) == (30, 180)


def test_the_lane_registry_builds_and_parses_gcp_operation_ids():
    op = lane_operation_id(
        "gcp",
        account_id="proj-a",
        permission_id="roles/writer",
        principal_id="user:a@x",
        expires_epoch=1,
        request_id=RID,
    )
    assert op == f"gcp:proj-a:roles/writer:{RID}"
    assert parse_lane_operation_id(op) == (
        "gcp",
        {"account_id": "proj-a", "permission_id": "roles/writer", "request_id": RID},
    )
    assert lanes.lane_short_name("gcp") == gcp.LANE_SHORT_NAME == "Google"


def test_the_proxy_routes_gcp_to_its_identity_and_function():
    assert lane_proxy._IDENTITY["gcp"] is gcp_identity
    assert lane_proxy._FUNCTION_ENV["gcp"] == "GCP_LANE_FUNCTION_NAME"


@pytest.mark.parametrize("gcp_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_gcp_enabled_follows_flag(gcp_flag_state):
    assert registry.is_enabled_entry(get("gcp")) is (gcp_flag_state == "on")


@pytest.mark.parametrize("gcp_flag_state", ["never_enabled", "killed"], indirect=True)
def test_grant_refused_when_flag_off(gcp_flag_state):
    with pytest.raises(ProviderDisabled):
        require_provider_enabled("gcp", OP_GRANT_CREATE)


@pytest.mark.parametrize("gcp_flag_state", ["on"], indirect=True)
def test_a_successful_project_listing_completes_the_sync_without_users(gcp_flag_state):
    """Spec 5.4: a users-less lane's sync has no list_users call and no users-table lookup.

    The role-catalog applier is STUBBED: ``sync.LANE_ROLE_CATALOG_APPLIERS`` has no ``gcp`` entry yet, so without the
    stub a real listing would emit ``sync.failed`` at the ``role_catalog`` stage. The users stage is what is pinned.
    """
    from src.services.sync import sync_accounts_for_all_providers

    proxy = MagicMock()
    proxy.list_accounts.return_value = [{"account_id": "proj-a", "account_name": "A", "cloud_provider": "gcp"}]
    proxy.list_users.side_effect = AssertionError("list_users must not be called")
    applier = MagicMock()
    with (
        patch("src.services.sync.get_provider", return_value=proxy),
        patch("src.services.sync.is_enabled_entry", side_effect=lambda e: e.id == "gcp"),
        patch("src.services.sync.is_enabled", return_value=False),
        patch("src.services.sync.sync_accounts", return_value={"added": 1, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users") as sync_users,
        patch("src.services.sync.get_config_value", return_value={}),
        patch("src.services.sync.get_table_name") as table_name,
        patch.dict("src.services.sync.LANE_ROLE_CATALOG_APPLIERS", {"gcp": applier}),
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()

    names = [c.args[0] for c in emit.call_args_list]
    assert names == ["sync.completed"]
    proxy.list_users.assert_not_called()
    sync_users.assert_not_called()
    table_name.assert_not_called()
