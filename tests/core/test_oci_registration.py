from unittest.mock import MagicMock, patch

import pytest

import src.app_grant_worker as worker
from src.config import get_table_name
from src.core import provider_registry as registry
from src.core.errors import ProviderDisabled
from src.core.provider_catalog import OCI_FLAG, all_providers, get, permission_config_key, verify_config_key
from src.core.provider_gate import OP_GRANT_CREATE, require_provider_enabled
from src.security.policy_authority import PROTECTED_CONFIG_KEYS

_FIRST_FAMILIES = {"tencent", "alicloud", "aws"}


def test_every_family_outside_the_first_three_declares_a_lane():
    entries = all_providers()
    for entry in entries:
        if entry.family not in _FIRST_FAMILIES:
            assert entry.lane, entry.id
    assert [e.lane for e in entries[:4]] == [None] * 4


def test_oci_entry_shape_and_position():
    entry = all_providers()[4]
    assert (entry.group, entry.group_label) == (None, None)
    assert entry is get("oci")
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
    ) == ("oci", "oci", "Oracle Cloud", "oci", None, None, "static_key", OCI_FLAG, True, "oci", True, True)
    assert OCI_FLAG == "provider.oci"


def test_permission_config_key_is_oci_group_ids():
    assert permission_config_key(get("oci")) == "oci_group_ids"
    assert verify_config_key(get("oci")) == "oci_verify_assignments"


@pytest.mark.parametrize("oci_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_oci_enabled_follows_flag(oci_flag_state):
    assert registry.is_enabled_entry(get("oci")) is (oci_flag_state == "on")


@pytest.mark.parametrize("oci_flag_state", ["never_enabled", "killed"], indirect=True)
def test_grant_refused_when_flag_off(oci_flag_state):
    with pytest.raises(ProviderDisabled):
        require_provider_enabled("oci", OP_GRANT_CREATE)


def test_unregistered_id_refused_on_grant_paths():
    with pytest.raises(ValueError):
        worker.get_provider("oracle")
    request = MagicMock(
        status="processing",
        processing_attempt_id="a1",
        grant_expiry_due_at=None,
        cloud_provider="oracle",
        user_email="u@example.com",
        account_id="TEST",
        permission="Admin",
        request_id="r1",
        sandbox_lease_id=None,
        provider_principal_id=None,
        provider_permission_id=None,
    )
    with (
        patch.object(worker, "_load_request", return_value=request),
        patch.object(worker, "is_grant_tombstoned", return_value=False),
        patch.object(worker, "require_sandbox_access_allowed", return_value=None),
    ):
        assert worker._handle_create("r1", "a1") == {"ok": False, "error_code": "provider_error"}


def test_verification_disabled_for_oci_even_when_aws_verify_on():
    from src.services import grant_reconciliation

    config = {"aws_verify_assignments": True}
    with patch.object(grant_reconciliation, "get_config_value", side_effect=config.get):
        assert grant_reconciliation.verification_enabled("aws") is True
        assert grant_reconciliation.verification_enabled("oci") is False


def test_oci_users_table_resolves(monkeypatch):
    monkeypatch.delenv("OCI_USERS_TABLE", raising=False)
    assert get_table_name("oci_users") == "CloudAccess-OciUsers"
    monkeypatch.setenv("OCI_USERS_TABLE", "x")
    assert get_table_name("oci_users") == "x"


def test_configured_permission_names_for_oci():
    from src.core.config import configured_permission_names
    from src.handlers.modals import _get_configured_permissions

    groups = {"Admin": {"TEST": "g1"}, "ReadOnly": {"TEST": "g2"}, "Billing": {"TEST": "g3"}}
    with (
        patch("src.handlers.modals.get_config_value", return_value=groups),
        patch("src.core.config.get_config_value", return_value=groups),
    ):
        assert _get_configured_permissions("oci") == {"Admin", "ReadOnly", "Billing"}
        assert configured_permission_names("oci") == {"Admin", "ReadOnly", "Billing"}


def test_oci_group_ids_is_protected_config_key():
    assert "oci_group_ids" in PROTECTED_CONFIG_KEYS


def test_oci_not_vendable():
    from src.core import vending
    from tests.core.test_vending import OWNER_EMAIL, REQUEST_ID, _valid_row

    assert "oci" not in vending._DISPATCH
    with (
        patch.object(vending.dynamo_service, "get_access_request", return_value=_valid_row(cloud_provider="oci")),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
        pytest.raises(vending.VendRefused) as exc,
    ):
        vending.vend(REQUEST_ID, OWNER_EMAIL)
    assert exc.value.code == "provider_not_vendable"
