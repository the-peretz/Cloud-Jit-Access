import pytest

from src.core.gcp import (
    LANE_SHORT_NAME,
    binding_title,
    build_lane_operation_id,
    clamp_gcp_role,
    expiry_expression,
    is_elevated,
    is_request_id,
    member_for,
    parse_lane_operation_parts,
)

RID = "0a1b2c3d-0000-4000-8000-000000000001"


def test_binding_title_and_expression():
    assert binding_title(RID) == f"cab-jit {RID}"
    assert expiry_expression(1795000000) == 'request.time < timestamp("2026-11-18T11:06:40Z")'


@pytest.mark.parametrize("bad", ["", "R1", RID.upper(), RID + " ", None, 7])
def test_request_id_format_is_strict(bad):
    assert is_request_id(bad) is False


def test_request_id_accepts_the_canonical_form():
    assert is_request_id(RID) is True


def test_member_is_lowercased_and_stripped():
    assert member_for("  Alice@Acme.Example ") == "user:alice@acme.example"


def test_operation_id_round_trip():
    op = build_lane_operation_id(
        account_id="proj-a", permission_id="roles/writer", request_id=RID, principal_id="x", expires_epoch=1
    )
    assert op == f"gcp:proj-a:roles/writer:{RID}"
    assert parse_lane_operation_parts(op) == {
        "account_id": "proj-a",
        "permission_id": "roles/writer",
        "request_id": RID,
    }


@pytest.mark.parametrize(
    "bad", [None, "", "gcp:p:r", f"oci:p:r:{RID}", f"gcp::r:{RID}", "gcp:p:r:not-a-uuid", f"gcp:p:r:{RID}:x"]
)
def test_malformed_operation_ids_do_not_parse(bad):
    assert parse_lane_operation_parts(bad) is None


def test_clamp_refuses_legacy_and_unlisted_roles():
    ids = {"Writer": "roles/writer", "Owner": "roles/owner", "NoLimits": "roles/x", "NoId": None}
    limits = {
        "Writer": {"max_hours": 9, "elevated": False},
        "Owner": {"max_hours": 4, "elevated": True},
        "NoId": {"max_hours": 1, "elevated": False},
    }
    assert clamp_gcp_role({"name": "Writer", "duration_hours": 99}, ids, limits)["duration_hours"] == 9
    assert clamp_gcp_role({"name": "Writer", "duration_hours": 2}, ids, limits)["duration_hours"] == 2
    assert clamp_gcp_role({"name": "Owner", "duration_hours": 1}, ids, limits) is None
    assert clamp_gcp_role({"name": "NoLimits", "duration_hours": 1}, ids, limits) is None
    assert clamp_gcp_role({"name": "NoId", "duration_hours": 1}, ids, limits) is None
    assert clamp_gcp_role({"name": "Unknown", "duration_hours": 1}, ids, limits) is None


def test_clamp_does_not_mutate_its_input():
    role = {"name": "Writer", "duration_hours": 99}
    clamp_gcp_role(role, {"Writer": "roles/writer"}, {"Writer": {"max_hours": 9}})
    assert role["duration_hours"] == 99


def test_missing_limits_counts_as_elevated():
    assert is_elevated("Unknown", {}) is True
    assert is_elevated("W", {"W": {"max_hours": 1, "elevated": False}}) is False
    assert is_elevated("W", {"W": {"max_hours": 1, "elevated": True}}) is True


def test_short_name():
    assert LANE_SHORT_NAME == "Google"


@pytest.mark.parametrize(
    "limits",
    [
        {"Writer": "oops"},
        {"Writer": None},
        {"Writer": {}},
        {"Writer": {"max_hours": "9"}},
        {"Writer": {"max_hours": None}},
        {"Writer": {"max_hours": True}},
        {"Writer": {"max_hours": 0}},
        {"Writer": {"max_hours": -4}},
        {"Writer": {"max_hours": float("nan")}},
    ],
)
def test_a_malformed_limits_entry_means_not_offered_not_a_crash(limits):
    ids = {"Writer": "roles/writer"}
    assert clamp_gcp_role({"name": "Writer", "duration_hours": 5}, ids, limits) is None


def test_clamp_accepts_dynamodb_decimal_limits():
    """boto3 reads every DynamoDB number as Decimal; the live sync of 2026-11-22 offered no role because of it."""
    from decimal import Decimal

    ids = {"Writer": "roles/writer"}
    limits = {"Writer": {"max_hours": Decimal("9"), "elevated": False}}
    clamped = clamp_gcp_role({"name": "Writer", "duration_hours": 10**9}, ids, limits)
    assert clamped["duration_hours"] == 9 and type(clamped["duration_hours"]) is int
    assert clamp_gcp_role({"name": "Writer", "duration_hours": 2}, ids, limits)["duration_hours"] == 2
    half = {"Writer": {"max_hours": Decimal("1.5")}}
    assert clamp_gcp_role({"name": "Writer", "duration_hours": 10**9}, ids, half)["duration_hours"] == 1.5


@pytest.mark.parametrize("bad", ["0", "-4", "NaN", "Infinity", "-Infinity"])
def test_a_malformed_decimal_limit_is_still_not_offered(bad):
    from decimal import Decimal

    limits = {"Writer": {"max_hours": Decimal(bad)}}
    assert clamp_gcp_role({"name": "Writer", "duration_hours": 5}, {"Writer": "roles/writer"}, limits) is None
