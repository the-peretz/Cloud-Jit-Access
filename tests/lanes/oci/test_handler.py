import logging
import time
from unittest.mock import MagicMock

import pytest

from src import app_lane_oci as handler
from src.core import lane_contract
from src.lanes.oci import actions


class Ctx:
    def __init__(self, remaining_ms=30000):
        self.remaining_ms = remaining_ms

    def get_remaining_time_in_millis(self):
        return self.remaining_ms


def _ms():
    return int(time.time() * 1000)


def test_payload_version_is_pinned():
    assert lane_contract.LANE_PAYLOAD_VERSION == 1
    out = handler.lambda_handler({"v": 2, "action": "list_users", "deadline_ms": _ms() + 9000}, Ctx())
    assert out == {"ok": False, "error_code": "unknown_version"}


def test_unknown_action_typed_refusal():
    out = handler.lambda_handler({"v": 1, "action": "check_member", "deadline_ms": _ms() + 9000}, Ctx())
    assert out == {"ok": False, "error_code": "unknown_action"}


def test_missing_deadline_is_bad_payload():
    out = handler.lambda_handler({"v": 1, "action": "list_users", "tenancy": "TEST"}, Ctx())
    assert out == {"ok": False, "error_code": "bad_payload"}


def test_readiness_without_v_makes_no_oracle_call_and_reads_no_key(monkeypatch):
    boom = MagicMock(side_effect=AssertionError("must not be called"))
    monkeypatch.setattr(actions, "load_credentials", boom)
    monkeypatch.setattr(actions, "_client_for", boom)
    out = handler.lambda_handler({"action": "readiness"}, Ctx())
    assert out["handler_imported"] is True
    assert "git_sha" in out
    boom.assert_not_called()


def test_write_after_deadline_refused_before_credentials(monkeypatch):
    load = MagicMock()
    monkeypatch.setattr(actions, "load_credentials", load)
    event = {"v": 1, "action": "add_member", "tenancy": "TEST", "deadline_ms": _ms() - 1000}
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "deadline_passed"}
    load.assert_not_called()


@pytest.mark.parametrize(
    "outer_offset_ms, remaining_ms, expected_s",
    [(60000, 30000, 8), (5000, 30000, 5), (60000, 6000, 4), (60000, 3000, 1)],
)
def test_deadline_takes_min_of_payload_cap_and_context(monkeypatch, outer_offset_ms, remaining_ms, expected_s):
    seen = {}

    def fake(payload, *, deadline):
        seen["window"] = deadline - time.monotonic()
        return {"removed": True}

    monkeypatch.setitem(handler._HANDLERS, "remove_member", fake)
    event = {"v": 1, "action": "remove_member", "deadline_ms": _ms() + outer_offset_ms}
    assert handler.lambda_handler(event, Ctx(remaining_ms))["ok"] is True
    assert seen["window"] == pytest.approx(expected_s, abs=0.3)


def test_deadline_is_converted_once_to_monotonic(monkeypatch):
    now_s = 1_000_000.0
    monkeypatch.setattr(handler.time, "time", lambda: now_s)
    monkeypatch.setattr(handler.time, "monotonic", lambda: 50.0)
    seen = {}
    monkeypatch.setitem(
        handler._HANDLERS, "list_users", lambda p, *, deadline: seen.update(d=deadline) or {"users": []}
    )
    event = {"v": 1, "action": "list_users", "deadline_ms": int(now_s * 1000) + 12_000}
    handler.lambda_handler(event, Ctx(60000))
    assert seen["d"] == pytest.approx(
        50.0 + 12.0
    )  # payload deadline as-is (proxy already took its margin), below the 20 s list cap


def test_envelope_shapes(monkeypatch):
    monkeypatch.setitem(handler._HANDLERS, "list_users", lambda p, *, deadline: {"users": []})
    ok = handler.lambda_handler({"v": 1, "action": "list_users", "deadline_ms": _ms() + 9000}, Ctx())
    assert set(ok) == {"ok", "result"} and ok["ok"] is True

    def refuse(p, *, deadline):
        raise actions.LaneRefusal("credentials_missing")

    monkeypatch.setitem(handler._HANDLERS, "list_users", refuse)
    bad = handler.lambda_handler({"v": 1, "action": "list_users", "deadline_ms": _ms() + 9000}, Ctx())
    assert set(bad) == {"ok", "error_code"} and bad["ok"] is False

    monkeypatch.setitem(handler._HANDLERS, "list_users", MagicMock(side_effect=RuntimeError("x")))
    crash = handler.lambda_handler({"v": 1, "action": "list_users", "deadline_ms": _ms() + 9000}, Ctx())
    assert crash == {"ok": False, "error_code": "oracle_unavailable"}
    assert handler.lambda_handler("nope", Ctx()) == {"ok": False, "error_code": "bad_payload"}


def test_logs_omit_identity(monkeypatch, caplog):
    secret = {"email": "jane@example.com", "user_id": "userid123", "group_id": "groupid456"}

    def refuse(p, *, deadline):
        raise RuntimeError(f"failed for {secret}")

    monkeypatch.setitem(handler._HANDLERS, "add_member", refuse)
    event = {"v": 1, "action": "add_member", "tenancy": "TEST", "deadline_ms": _ms() + 9000, **secret}
    with caplog.at_level(logging.INFO):
        handler.lambda_handler(event, Ctx())
    text = caplog.text
    assert "add_member" in text and "TEST" in text
    for value in secret.values():
        assert value not in text
