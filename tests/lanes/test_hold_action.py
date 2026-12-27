import time

import pytest

from src import app_lane_gcp, app_lane_oci
from src.core import lane_contract
from src.lanes.gcp import actions as gcp_actions
from src.lanes.oci import actions as oci_actions

HANDLERS = {"oci": (app_lane_oci, oci_actions), "gcp": (app_lane_gcp, gcp_actions)}


class Ctx:
    def get_remaining_time_in_millis(self):
        return 60_000


class FakeSleep:
    def __init__(self):
        self.calls = []

    def __call__(self, seconds):
        self.calls.append(seconds)

    @property
    def total_ms(self):
        return sum(self.calls) * 1000


def _now_ms():
    return int(time.time() * 1000)


@pytest.fixture(params=["oci", "gcp"])
def lane(request, monkeypatch):
    handler, actions = HANDLERS[request.param]
    sleep = FakeSleep()
    monkeypatch.setattr(actions.time, "sleep", sleep)
    reads = []

    def forbidden(*a, **k):
        reads.append(1)
        raise AssertionError("hold must not read credentials or call a cloud")

    for name in ("load_credentials", "_client_for"):
        if hasattr(actions, name):
            monkeypatch.setattr(actions, name, forbidden)
    return handler, sleep, reads


def test_hold_is_in_the_contract_but_is_not_a_write_action():
    assert lane_contract.ACTION_HOLD == "hold"
    assert "hold" in lane_contract.LANE_ACTIONS
    assert "hold" not in lane_contract.WRITE_ACTIONS
    assert lane_contract.cap_for("hold") == lane_contract.MEMBERSHIP_CAP_SECONDS


def test_hold_waits_until_its_deadline_and_touches_nothing(lane):
    handler, sleep, reads = lane
    out = handler.lambda_handler({"v": 1, "action": "hold", "deadline_ms": _now_ms() + 3000}, Ctx())
    assert out["ok"] is True
    assert 2500 <= sleep.total_ms <= 3000
    assert 2500 <= out["result"]["held_ms"] <= 3000
    assert reads == []


def test_hold_is_capped_at_the_write_cap(lane):
    handler, sleep, _ = lane
    handler.lambda_handler({"v": 1, "action": "hold", "deadline_ms": _now_ms() + 60_000}, Ctx())
    assert sleep.total_ms <= 8000


def test_hold_with_a_deadline_already_passed_returns_at_once(lane):
    handler, sleep, _ = lane
    out = handler.lambda_handler({"v": 1, "action": "hold", "deadline_ms": _now_ms() - 5000}, Ctx())
    assert out == {"ok": True, "result": {"held_ms": 0}}
    assert sleep.total_ms == 0


@pytest.mark.parametrize("gcp_flag_state", ["never_enabled", "killed"], indirect=True)
def test_gcp_hold_runs_with_the_flag_off(gcp_flag_state, monkeypatch):
    sleep = FakeSleep()
    monkeypatch.setattr(gcp_actions.time, "sleep", sleep)
    out = app_lane_gcp.lambda_handler({"v": 1, "action": "hold", "deadline_ms": _now_ms() + 2000}, Ctx())
    assert out["ok"] is True and sleep.total_ms > 0


@pytest.mark.parametrize("oci_flag_state", ["never_enabled", "killed"], indirect=True)
def test_oci_hold_runs_with_the_flag_off(oci_flag_state, monkeypatch):
    sleep = FakeSleep()
    monkeypatch.setattr(oci_actions.time, "sleep", sleep)
    out = app_lane_oci.lambda_handler({"v": 1, "action": "hold", "deadline_ms": _now_ms() + 2000}, Ctx())
    assert out["ok"] is True and sleep.total_ms > 0


@pytest.mark.parametrize("handler", [app_lane_oci, app_lane_gcp])
def test_hold_needs_a_deadline(handler):
    assert handler.lambda_handler({"v": 1, "action": "hold"}, Ctx()) == {"ok": False, "error_code": "bad_payload"}
