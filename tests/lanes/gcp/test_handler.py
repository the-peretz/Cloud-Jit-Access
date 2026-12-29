import time

import pytest

from src import app_lane_gcp as handler
from src.core import lane_contract


class Ctx:
    def get_remaining_time_in_millis(self):
        return 30000


def _ms():
    return int(time.time() * 1000)


def test_readiness_answers_without_a_version():
    out = handler.lambda_handler({"action": "readiness"}, Ctx())
    assert out["handler_imported"] is True
    assert out["git_sha"] is not None


def test_manifest_is_pinned():
    assert handler.MANIFEST.required_env == (
        "KILL_SWITCHES_TABLE",
        "GCP_ORGANIZATION_ID",
        "GCP_WIF_AUDIENCE",
        "GCP_SERVICE_ACCOUNT_EMAIL",
        "GCP_ALLOWED_MEMBER_DOMAINS",
        "GCP_EXPIRY_CEILING_HOURS",
    )
    assert handler.MANIFEST.required_protected_docs == ()
    assert handler.MANIFEST.flags_read == ("provider.gcp", "lanes.gcp_prune_expired_bindings")


def test_list_users_is_not_a_google_action():
    event = {"v": 1, "action": "list_users", "deadline_ms": _ms() + 9000}
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "unknown_action"}


def test_the_four_google_actions_and_hold_are_dispatched():
    assert set(handler._HANDLERS) == {"list_accounts", "list_members", "add_member", "remove_member", "hold"}


def test_wrong_version_is_refused():
    out = handler.lambda_handler({"v": 2, "action": "add_member", "deadline_ms": _ms() + 9000}, Ctx())
    assert out == {"ok": False, "error_code": "unknown_version"}


@pytest.mark.parametrize("event", [None, [], "readiness", 7])
def test_a_non_dict_event_is_a_bad_payload(event):
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "bad_payload"}


def test_a_handler_exception_is_cloud_unavailable_and_logs_only_the_class(monkeypatch, caplog):
    def boom(event, *, deadline):
        raise RuntimeError("secret user@acme.example")

    monkeypatch.setitem(handler._HANDLERS, "add_member", boom)
    with caplog.at_level("INFO"):
        out = handler.lambda_handler({"v": 1, "action": "add_member", "deadline_ms": _ms() + 9000}, Ctx())
    assert out == {"ok": False, "error_code": "cloud_unavailable"}
    assert "RuntimeError" in caplog.text
    assert "user@acme.example" not in caplog.text


def test_a_registered_handler_gets_the_event_and_a_monotonic_deadline(monkeypatch):
    seen = {}

    def ok(event, *, deadline):
        seen["event"], seen["deadline"] = event, deadline
        return {"added": True}

    monkeypatch.setitem(handler._HANDLERS, "add_member", ok)
    event = {"v": 1, "action": "add_member", "deadline_ms": _ms() + 9000}
    assert handler.lambda_handler(event, Ctx()) == {"ok": True, "result": {"added": True}}
    assert seen["event"] is event
    assert 0 < seen["deadline"] - time.monotonic() <= lane_contract.cap_for("add_member")


@pytest.mark.parametrize("deadline", [None, "soon", True, 1.5])
def test_a_missing_or_malformed_deadline_is_a_bad_payload(monkeypatch, deadline):
    called = []
    monkeypatch.setitem(handler._HANDLERS, "add_member", lambda event, *, deadline: called.append(1))
    event = {"v": 1, "action": "add_member", "deadline_ms": deadline}
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "bad_payload"}
    assert called == []


def test_a_write_after_the_deadline_is_refused_before_the_handler_runs(monkeypatch):
    called = []
    monkeypatch.setitem(handler._HANDLERS, "add_member", lambda event, *, deadline: called.append(1))
    event = {"v": 1, "action": "add_member", "deadline_ms": _ms() - 1000}
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "deadline_passed"}
    assert called == []


_RID = "22222222-2222-4222-8222-222222222222"


def _add_event(**kw):
    event = {
        "v": 1,
        "action": "add_member",
        "deadline_ms": _ms() + 9000,
        "project_id": "proj-abcde",
        "role": "roles/writer",
        "member": "user:a@acme.example",
        "request_id": _RID,
        "expires_epoch": int(time.time()) + 3600,
    }
    return {**event, **kw}


@pytest.fixture
def lane_env(monkeypatch):
    for k, v in {
        "GCP_ORGANIZATION_ID": "1",
        "GCP_WIF_AUDIENCE": "aud",
        "GCP_SERVICE_ACCOUNT_EMAIL": "sa@x",
        "GCP_ALLOWED_MEMBER_DOMAINS": "acme.example",
        "GCP_EXPIRY_CEILING_HOURS": "24",
    }.items():
        monkeypatch.setenv(k, v)


def test_a_bad_request_id_replies_bad_payload(lane_env, caplog):
    with caplog.at_level("INFO"):
        out = handler.lambda_handler(_add_event(request_id="r1"), Ctx())
    assert out == {"ok": False, "error_code": "bad_payload"}
    assert "lane.refused" in caplog.text and "ERROR" not in caplog.text


@pytest.mark.parametrize("gcp_flag_state", ["on"], indirect=True)
def test_an_expired_grant_replies_grant_expired(lane_env, gcp_flag_state):
    out = handler.lambda_handler(_add_event(expires_epoch=int(time.time()) - 5), Ctx())
    assert out == {"ok": False, "error_code": "grant_expired"}


@pytest.mark.parametrize("gcp_flag_state", ["never_enabled", "killed"], indirect=True)
def test_the_flag_off_replies_provider_disabled(lane_env, gcp_flag_state):
    assert handler.lambda_handler(_add_event(), Ctx()) == {"ok": False, "error_code": "provider_disabled"}


def test_a_blank_setting_replies_credentials_missing(monkeypatch):
    monkeypatch.setenv("GCP_ALLOWED_MEMBER_DOMAINS", "")
    assert handler.lambda_handler(_add_event(), Ctx()) == {"ok": False, "error_code": "credentials_missing"}
