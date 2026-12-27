import pytest

from src.services.revocation import (
    RoleCatalogValidationError,
    validate_account_role_catalog,
    validate_requested_duration,
    validate_role_policy,
)


def _row(account_id, hours, name="Admin", provider="oci"):
    return {
        "account_id": account_id,
        "cloud_provider": provider,
        "available_roles": [{"name": name, "time_limited": True, "duration_hours": hours}],
    }


def test_validate_role_policy_clamps_hand_edited_oci_row():
    policy = validate_role_policy(_row("DEFAULT", 20), "oci", "Admin")
    assert policy["duration_hours"] == 12
    assert validate_role_policy(_row("TEST", 20), "oci", "Admin")["duration_hours"] == 12


def test_requested_duration_above_ceiling_refused():
    policy = validate_role_policy(_row("DEFAULT", 20), "oci", "Admin")
    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_requested_duration(policy, 13)
    assert raised.value.code == "duration_above_maximum"
    assert validate_requested_duration(policy, 12) == 12


def test_unknown_oci_role_is_dropped_from_the_catalog():
    assert validate_account_role_catalog(_row("DEFAULT", 3, name="Mystery"), "oci") == []


def test_permanent_oci_role_is_refused():
    row = _row("DEFAULT", 3)
    row["available_roles"][0]["time_limited"] = False
    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(row, "oci", refuse_permanent_roles=False)
    assert raised.value.code == "invalid_time_limited"


def test_non_oci_catalogs_unchanged():
    row = _row("DEFAULT", 12, provider="aws")
    assert validate_account_role_catalog(row, "aws") == row["available_roles"]
    assert (
        validate_account_role_catalog(_row("123", 20, name="Anything", provider="tencent"), "tencent")[0][
            "duration_hours"
        ]
        == 20
    )
