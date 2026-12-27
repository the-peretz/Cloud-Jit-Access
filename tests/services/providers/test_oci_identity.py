from unittest.mock import patch

import pytest

from src.services.providers import oci_identity

GROUPS = {"Admin": {"DEFAULT": "g-admin-d", "TEST": "g-admin-t"}, "ReadOnly": {"DEFAULT": "g-ro-d"}}
CACHE = {"DEFAULT#alice@example.com": "u-alice-d", "TEST#bob@example.com": "u-bob-t"}


@pytest.fixture
def identity():
    with (
        patch.object(
            oci_identity, "get_config_value", side_effect=lambda k, **_: GROUPS if k == "oci_group_ids" else None
        ),
        patch.object(oci_identity, "get_table_name", return_value="OciUsersTable"),
        patch.object(oci_identity, "get_user_id", side_effect=lambda table, key: CACHE.get(key)) as get_user,
        patch.object(oci_identity, "_notify_user_not_found") as notify,
    ):
        yield get_user, notify


def test_resolve_snapshot_returns_ids_without_invoking(identity):
    with patch("boto3.client") as client:
        out = oci_identity.resolve_snapshot("alice@example.com", "DEFAULT", "Admin")
    assert out == {
        "status": "success",
        "success": True,
        "error": None,
        "provider_principal_id": "u-alice-d",
        "provider_permission_id": "g-admin-d",
    }
    client.assert_not_called()


def test_resolve_snapshot_user_only_in_other_tenancy_fails(identity):
    _, notify = identity
    out = oci_identity.resolve_snapshot("bob@example.com", "DEFAULT", "Admin")
    assert out["success"] is False and out["status"] == "failure"
    notify.assert_called_once_with("bob@example.com", "Oracle Cloud")


def test_resolve_snapshot_matches_email_case_insensitively(identity):
    out = oci_identity.resolve_snapshot("  Alice@Example.COM ", "DEFAULT", "ReadOnly")
    assert out["provider_principal_id"] == "u-alice-d"


@pytest.mark.parametrize("account_id,role", [("DEFAULT", "Nope"), ("TEST", "ReadOnly")])
def test_resolve_snapshot_unknown_role_or_tenancy_fails(identity, account_id, role):
    out = oci_identity.resolve_snapshot("alice@example.com", account_id, role)
    # alice is cached only in DEFAULT: TEST fails on the user, DEFAULT/Nope on the role
    assert out["success"] is False and out["status"] == "failure"


def test_resolve_snapshot_known_user_missing_tenancy_group_fails(identity):
    out = oci_identity.resolve_snapshot("bob@example.com", "TEST", "ReadOnly")
    assert out["success"] is False and "ReadOnly" in out["error"]


def test_resolve_snapshot_notify_false_skips_dm(identity):
    _, notify = identity
    oci_identity.resolve_snapshot("nobody@example.com", "DEFAULT", "Admin", notify=False)
    notify.assert_not_called()


def test_verify_user_any_configured_tenancy(identity):
    assert oci_identity.verify_user("bob@example.com") is True
    assert oci_identity.verify_user("ALICE@example.com") is True
    assert oci_identity.verify_user("nobody@example.com") is False


def test_oracle_takes_no_access_list_baseline():
    from types import SimpleNamespace

    assert oci_identity.needs_baseline(SimpleNamespace(permission="Admin")) is False
