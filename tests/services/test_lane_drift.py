"""The drift runner is lane-neutral: a second lane in the catalog gets its own state, alerts and schedule payload."""

from datetime import datetime, timezone

import pytest

from src.core import provider_catalog
from src.services import lane_drift


class FakeConfig:
    def __init__(self):
        self.items = {}

    def get(self, key, *, consistent=False, dynamodb_resource=None):
        return self.items.get(key)

    def put(self, key, value, *, force=False):
        current = self.items.get(key)
        if not force and current is not None and not current["generation"] < value["generation"]:
            return False
        self.items[key] = value
        return True


class FakeAdapter(lane_drift.LaneAdapter):
    def __init__(self, members):
        self.members = members
        self.calls = []

    def groups(self):
        return [("proj", "grp")]

    def list_members(self, scope, group, *, deadline_ms):
        self.calls.append((scope, group))
        return list(self.members)

    def live_rows(self, *, created_after, deadline_ms):
        return [], True

    def membership_of(self, row):
        return None

    def expect_member(self, row, now):
        return False


@pytest.fixture
def two_lanes(monkeypatch):
    fake_entry = provider_catalog.ProviderEntry(
        "gcp-test", "gcp_test", "Test Lane", "gcp_test", None, None, "static_key", None, True, lane="gcp-test"
    )
    monkeypatch.setattr(provider_catalog, "_PROVIDERS", provider_catalog._PROVIDERS + (fake_entry,))
    monkeypatch.setitem(provider_catalog._BY_ID, "gcp-test", fake_entry)
    config = FakeConfig()
    alerts = []
    monkeypatch.setattr(lane_drift, "get_config_value", config.get)
    monkeypatch.setattr(lane_drift, "put_config_value_if_newer", config.put)
    monkeypatch.setattr(
        lane_drift,
        "notify_operators",
        lambda client, *, reason, detail=None: (alerts.append((reason, detail)), True)[1],
    )
    adapters = {}
    monkeypatch.setattr(lane_drift, "_ADAPTERS", adapters)
    # gcp registers a runner at import (gcp_drift); these tests exercise the adapter path only.
    monkeypatch.setattr(lane_drift, "_RUNNERS", {})
    return config, alerts, adapters


def _run(provider_id):
    return lane_drift.run_drift_report(client=object(), now=datetime.now(timezone.utc), provider_id=provider_id)


def test_second_lane_has_its_own_state_and_does_not_interfere(two_lanes):
    config, alerts, adapters = two_lanes
    other = FakeAdapter(["stray"])
    quiet = FakeAdapter([])
    adapters["gcp-test"] = other
    adapters["oci"] = quiet

    _run("gcp-test")
    _run("oci")
    result = _run("gcp-test")

    assert set(config.items) == {"gcp-test_drift_report_state", "oci_drift_report_state"}
    assert result["provider"] == "gcp-test"
    assert result["found"] == ["proj|grp|stray|member_without_grant"]
    assert config.items["oci_drift_report_state"]["discrepancies"] == []
    assert [reason for reason, _ in alerts] == ["lane_drift_found"]
    assert "gcp-test" in alerts[0][1]
    assert config.items["gcp-test_drift_report_state"]["generation"] == 3
    assert config.items["oci_drift_report_state"]["generation"] == 1


def test_lanes_are_discovered_from_the_catalog(two_lanes):
    _, _, adapters = two_lanes
    adapters["gcp-test"] = FakeAdapter([])
    adapters["oci"] = FakeAdapter([])
    assert lane_drift.lane_provider_ids() == ("oci", "gcp", "azure-primary", "azure-dev", "azure-research", "gcp-test")


def test_lane_without_adapter_is_incomplete_and_does_not_block_others(two_lanes):
    config, _, adapters = two_lanes
    adapters["oci"] = FakeAdapter([])
    for provider in ("azure-primary", "azure-dev", "azure-research"):
        adapters[provider] = FakeAdapter([])
    results = lane_drift.run_all_lanes(client=object(), now=datetime.now(timezone.utc))
    assert [(r["provider"], r["complete"]) for r in results] == [
        ("oci", True),
        ("gcp", False),
        ("azure-primary", True),
        ("azure-dev", True),
        ("azure-research", True),
        ("gcp-test", False),
    ]


def test_non_lane_provider_is_rejected(two_lanes):
    with pytest.raises(ValueError):
        _run("aws")
