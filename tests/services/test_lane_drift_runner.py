"""A lane may register its own drift runner; the adapter path stays for lanes that do not."""

from datetime import datetime, timezone

import pytest

from src.core import provider_catalog
from src.services import lane_drift

NOW = datetime(2026, 11, 20, tzinfo=timezone.utc)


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


@pytest.fixture
def fake_lane(monkeypatch):
    entry = provider_catalog.ProviderEntry(
        "gcp-test", "gcp_test", "Test Lane", "gcp_test", None, None, "static_key", None, True, lane="gcp-test"
    )
    monkeypatch.setattr(provider_catalog, "_PROVIDERS", provider_catalog._PROVIDERS + (entry,))
    monkeypatch.setitem(provider_catalog._BY_ID, "gcp-test", entry)
    monkeypatch.setattr(lane_drift, "_RUNNERS", {})
    monkeypatch.setattr(lane_drift, "_ADAPTERS", {})
    config = FakeConfig()
    monkeypatch.setattr(lane_drift, "get_config_value", config.get)
    monkeypatch.setattr(lane_drift, "put_config_value_if_newer", config.put)
    return config


def _runner(provider):
    return lambda *, client, now: {"provider": provider, "complete": True}


def test_a_registered_runner_replaces_the_adapter_path(fake_lane):
    lane_drift.register_runner("gcp-test", _runner("gcp-test"))

    assert lane_drift.run_drift_report(client=None, now=NOW, provider_id="gcp-test") == {
        "provider": "gcp-test",
        "complete": True,
    }


def test_run_all_lanes_uses_each_lanes_own_runner_or_adapter(fake_lane):
    lane_drift.register_runner("gcp-test", _runner("gcp-test"))

    results = lane_drift.run_all_lanes(client=None, now=NOW)

    # The fixture empties the runner table, so the real lanes (oci, gcp, azure) have neither runner nor adapter here.
    assert [r["provider"] for r in results] == ["oci", "gcp", "azure-primary", "azure-dev", "azure-research", "gcp-test"]
    assert [r["complete"] for r in results] == [False, False, False, False, False, True]


def test_one_lanes_runner_failing_does_not_stop_the_next(fake_lane, caplog):
    def boom(*, client, now):
        raise RuntimeError("secret detail")

    lane_drift.register_runner("oci", boom)
    lane_drift.register_runner("gcp-test", _runner("gcp-test"))

    results = lane_drift.run_all_lanes(client=None, now=NOW)

    assert results[0]["provider"] == "oci" and results[0]["complete"] is False
    assert results[-1] == {"provider": "gcp-test", "complete": True}
    assert "RuntimeError" in caplog.text and "oci" in caplog.text and "secret detail" not in caplog.text


def test_a_runner_for_a_non_lane_provider_is_still_refused(fake_lane):
    lane_drift.register_runner("aws", _runner("aws"))

    with pytest.raises(ValueError):
        lane_drift.run_drift_report(client=None, now=NOW, provider_id="aws")


def test_state_helpers_round_trip_and_fence(fake_lane):
    assert lane_drift.load_state("gcp-test") == {}
    assert lane_drift.save_state("gcp-test", {"generation": 1, "x": 1}) is True
    assert lane_drift.load_state("gcp-test") == {"generation": 1, "x": 1}
    assert lane_drift.save_state("gcp-test", {"generation": 1, "x": 2}) is False
    assert lane_drift.load_state("gcp-test")["x"] == 1
    assert fake_lane.items[lane_drift.state_key("gcp-test")]["generation"] == 1
