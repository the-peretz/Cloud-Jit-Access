from dataclasses import replace

import pytest

from src.core import lanes, provider_catalog
from src.core.lanes import lane_operation_id, parse_lane_operation_id
from src.core.provider_catalog import get

RID = "0a1b2c3d-0000-4000-8000-000000000001"


@pytest.fixture
def two_entry_lane(monkeypatch):
    entries = tuple(replace(get("gcp"), id=name, lane="fake") for name in ("fake-a", "fake-b"))
    monkeypatch.setattr(provider_catalog, "_PROVIDERS", provider_catalog.all_providers() + entries)
    for entry in entries:
        monkeypatch.setitem(provider_catalog._BY_ID, entry.id, entry)

    def build(*, provider_id, account_id, permission_id, request_id):
        return f"fake:{provider_id}:{account_id}:{permission_id}:{request_id}"

    def parse(op):
        _, provider, account, permission, request = op.split(":")
        return {"provider_id": provider, "account_id": account, "permission_id": permission, "request_id": request}

    registration = lanes._LaneRegistration(lanes.lane_timing("gcp"), build, parse, keyed_by_provider=True)
    monkeypatch.setitem(lanes._REGISTRY, "fake", registration)


def test_group_fields_default_to_none():
    assert (get("aws").group, get("aws").group_label) == (None, None)


def test_operation_id_parses_back_to_its_own_provider(two_entry_lane):
    op = lane_operation_id("fake-b", account_id="s1", permission_id="r1", request_id=RID)
    assert parse_lane_operation_id(op) == ("fake-b", {"account_id": "s1", "permission_id": "r1", "request_id": RID})


@pytest.mark.parametrize("provider", ["oci", "unknown", "aws"])
def test_a_keyed_operation_id_naming_another_lanes_provider_is_refused(two_entry_lane, provider):
    assert parse_lane_operation_id(f"fake:{provider}:s1:r1:{RID}") is None


def test_unkeyed_lanes_are_unchanged():
    op = lane_operation_id("gcp", account_id="p", permission_id="roles/x", request_id=RID)
    assert parse_lane_operation_id(op) == ("gcp", {"account_id": "p", "permission_id": "roles/x", "request_id": RID})
