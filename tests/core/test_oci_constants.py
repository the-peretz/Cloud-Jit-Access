import pytest

from src.core import oci


def test_flat_duration_ceiling():
    assert oci.OCI_ROLE_DURATION_HOURS == 12


def test_pinned_constants():
    assert oci.OCI_TENANCIES == {"DEFAULT": "DEFAULT", "TEST": "TEST"}
    assert set(oci.OCI_ROLES) == {"Admin", "ReadOnly", "Billing"}
    assert oci.ADD_WINDOW_SECONDS == 120
    assert oci.STAMP_MARGIN_SECONDS == 300
    assert oci.FOLLOWUP_DELAY_SECONDS == 30
    assert oci.SECOND_PASS_DELAY_SECONDS == oci.ADD_WINDOW_SECONDS + 60
    assert oci.CONFIRMED_GRANT_MIN_AGE_SECONDS == 300
    assert set(oci.OCI_LIVE_STATUSES) == {"processing", "grant_pending", "granted", "finalizing", "approved"}


def test_operation_id_round_trip():
    op = oci.operation_id("TEST", "g", "u", 1700000000)
    assert op == "oci:TEST:g:u:1700000000"
    assert oci.parse_operation_id(op) == ("TEST", "g", "u", 1700000000)


@pytest.mark.parametrize("bad", ["oci:TEST:g:u", "x:TEST:g:u:1", "oci:TEST:g:u:abc", "oci:TEST:g:u:1:2", ""])
def test_parse_operation_id_rejects_malformed(bad):
    assert oci.parse_operation_id(bad) is None


def test_keys():
    assert oci.users_cache_key("TEST", " A@B.com ") == "TEST#a@b.com"
    assert oci.marker_key("  A@B.com ") == "a@b.com"


def test_expected_tenancies():
    assert oci.expected_tenancies({"Admin": {"TEST": "x"}}) == ("TEST",)
    assert oci.expected_tenancies({"Admin": {"TEST": "x", "DEFAULT": "y"}, "ReadOnly": {"TEST": "z"}}) == (
        "DEFAULT",
        "TEST",
    )
    with pytest.raises(ValueError):
        oci.expected_tenancies({"Admin": {"PROD": "x"}})


def test_clamp_oci_role():
    role = {"name": "Admin", "time_limited": True, "duration_hours": 20}
    assert oci.clamp_oci_role("DEFAULT", role)["duration_hours"] == 12
    assert role["duration_hours"] == 20
    assert oci.clamp_oci_role("TEST", role)["duration_hours"] == 12
    assert oci.clamp_oci_role("DEFAULT", {"name": "Admin", "duration_hours": 4})["duration_hours"] == 4


def test_clamp_oci_role_unknown_is_none():
    assert oci.clamp_oci_role("DEFAULT", {"name": "Nope", "duration_hours": 2}) is None
    assert oci.clamp_oci_role("PROD", {"name": "Admin", "duration_hours": 2}) is None
