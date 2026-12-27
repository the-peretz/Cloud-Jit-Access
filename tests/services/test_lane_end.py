"""One bookkeeping wrapper around every lane removal (GCP plan Task 4)."""

import pytest

from src.services import lane_end

REMOVED = {
    "success": True,
    "error": None,
    "lane_outcome": "removed",
    "lane_duplicates": 0,
    "lane_held": {"a": 1},
    "lane_entries": [{"id": "e1"}],
}
ABSENT = {"success": True, "error": None, "lane_outcome": "absent", "lane_duplicates": 0}


class Calls:
    def __init__(self):
        self.marks = []
        self.outcomes = []
        self.handled = []
        self.alerts = []
        self.details = []
        self.marked_once = set()


@pytest.fixture
def world(monkeypatch):
    calls = Calls()

    def mark(request_id, *, sent_at):
        calls.marks.append(request_id)
        if request_id in calls.marked_once:
            return False
        calls.marked_once.add(request_id)
        return True

    monkeypatch.setattr(lane_end, "mark_lane_remove_sent", mark)
    monkeypatch.setattr(
        lane_end, "record_lane_end_outcome", lambda request_id, *, outcome: calls.outcomes.append((request_id, outcome))
    )

    def alert(client, *, reason, detail=None, **kw):
        calls.alerts.append(reason)
        calls.details.append(detail)

    monkeypatch.setattr(lane_end, "notify_operators", alert)
    monkeypatch.setattr(lane_end, "_END_HANDLERS", {})
    return calls


@pytest.fixture
def handler(world):
    def handle(request_id, result, *, first_attempt, client):
        world.handled.append((request_id, dict(result), first_attempt))

    lane_end.register_end_handler("fake", handle)
    return world


def test_no_handler_means_a_plain_call(world):
    result = {"success": True, "error": None}
    assert lane_end.revoke_with_bookkeeping("oci", "r1", lambda: result, client=None) is result
    assert world.marks == []


def test_no_request_id_means_a_plain_call(handler):
    assert lane_end.revoke_with_bookkeeping("fake", None, lambda: REMOVED, client=None) is REMOVED
    assert handler.marks == []


def test_handler_gets_the_outcome_and_first_attempt(handler):
    lane_end.revoke_with_bookkeeping("fake", "r1", lambda: REMOVED, client=None)
    lane_end.revoke_with_bookkeeping("fake", "r1", lambda: ABSENT, client=None)
    assert [(r["lane_outcome"], first) for _, r, first in handler.handled] == [("removed", True), ("absent", False)]
    assert handler.outcomes == [("r1", "removed"), ("r1", "absent")]


def test_the_big_keys_do_not_leave_the_function(handler):
    out = lane_end.revoke_with_bookkeeping("fake", "r1", lambda: REMOVED, client=None)
    assert "lane_entries" not in out and "lane_held" not in out and out["success"] is True
    assert out["lane_outcome"] == "removed"
    assert handler.handled[0][1]["lane_entries"] == [{"id": "e1"}]  # the handler still sees them


def test_a_failed_removal_is_not_recorded_or_handled(handler):
    lane_end.revoke_with_bookkeeping(
        "fake", "r1", lambda: {"success": False, "error_code": "lane_unavailable"}, client=None
    )
    assert handler.handled == [] and handler.outcomes == []
    assert handler.marks == ["r1"]  # the removal was still sent


def test_a_result_without_an_outcome_is_not_recorded(handler):
    lane_end.revoke_with_bookkeeping("fake", "r1", lambda: {"success": True, "error": None}, client=None)
    assert handler.outcomes == []


def test_a_failing_mark_counts_as_not_first(handler, monkeypatch):
    def boom(request_id, *, sent_at):
        raise RuntimeError("down")

    monkeypatch.setattr(lane_end, "mark_lane_remove_sent", boom)
    lane_end.revoke_with_bookkeeping("fake", "r1", lambda: REMOVED, client=None)
    assert handler.handled[0][2] is False


def test_a_handler_that_raises_does_not_fail_the_revoke(world):
    def bad(request_id, result, *, first_attempt, client):
        raise RuntimeError("x")

    lane_end.register_end_handler("fake", bad)
    out = lane_end.revoke_with_bookkeeping("fake", "r1", lambda: REMOVED, client="c")
    assert out["success"] is True
    assert world.alerts == ["end_handler_failed"]


def test_a_handler_failure_with_no_client_sends_no_alert(world):
    def bad(request_id, result, *, first_attempt, client):
        raise RuntimeError("x")

    lane_end.register_end_handler("fake", bad)
    assert lane_end.revoke_with_bookkeeping("fake", "r1", lambda: REMOVED, client=None)["success"] is True
    assert world.alerts == []


def test_an_exception_from_the_call_propagates(handler):
    def boom():
        raise RuntimeError("x")

    with pytest.raises(RuntimeError):
        lane_end.revoke_with_bookkeeping("fake", "r1", boom, client=None)
    assert handler.handled == []


# --- every lane removal site goes through the wrapper -------------------------------------------------------------


@pytest.fixture
def spy(monkeypatch):
    class Spy:
        wrapped = 0

    def fake(provider_id, request_id, call, *, client):
        Spy.wrapped += 1
        return call()

    monkeypatch.setattr(lane_end, "revoke_with_bookkeeping", fake)
    return Spy


def _provider(monkeypatch, module):
    class P:
        def revoke_role(self, *a, **k):
            return {"success": True, "error": None}

    monkeypatch.setattr(module, "get_provider", lambda _id: P())
    monkeypatch.setattr(module, "is_lane_provider", lambda _id: True)


def _row():
    from src.models.request import AccessRequest

    return AccessRequest.from_item(
        {
            "request_id": "r1",
            "user_email": "a@example.com",
            "slack_user_id": "U1",
            "account_id": "DEFAULT",
            "cloud_provider": "oci",
            "permission": "Admin",
            "justification": "j",
            "status": "granted",
            "created_at": "2026-11-19T09:00:00+00:00",
        }
    )


def test_provider_revoke_site(spy, monkeypatch):
    from src import app_revoke

    _provider(monkeypatch, app_revoke)
    monkeypatch.setattr(app_revoke, "get_access_request", lambda *a, **k: _row())
    app_revoke.process_provider_revoke("r1", deadline_ms=1)
    assert spy.wrapped == 1


def test_revoke_in_worker_site(spy, monkeypatch):
    from src.services import grant_execution

    monkeypatch.setattr(grant_execution, "is_lane_provider", lambda _id: True)
    provider = type("P", (), {"revoke_role": lambda self, *a, **k: {"success": True, "error": None}})()
    grant_execution.execute_revoke_role(provider, _row(), {}, in_revoke_worker=True, client=None)
    assert spy.wrapped == 1


def test_followup_remove_site(spy, monkeypatch):
    from src.services import lane_cleanup

    _provider(monkeypatch, lane_cleanup)
    monkeypatch.setattr(lane_cleanup, "shares_membership", lambda _id: False)
    lane_cleanup.process_lane_followup_remove(
        {
            "provider": "oci",
            "request_id": "r1",
            "account_id": "DEFAULT",
            "provider_principal_id": "u",
            "provider_permission_id": "g",
        },
        client=None,
        deadline_ms=1,
    )
    assert spy.wrapped == 1


def test_scheduled_expiry_site_runs_the_bookkeeping_with_the_rows_request_id(handler, monkeypatch):
    from unittest.mock import MagicMock

    from tests.services.lane_site_helpers import _run_scheduled_expiry

    provider = MagicMock()
    provider.revoke_role.return_value = REMOVED
    from src import app_revoke

    monkeypatch.setattr(app_revoke, "is_lane_provider", lambda _id: True)
    _run_scheduled_expiry(provider, "r-77", provider_id="fake")
    assert handler.marks == ["r-77"]
    assert handler.outcomes == [("r-77", "removed")]
    assert [(rid, first) for rid, _, first in handler.handled] == [("r-77", True)]


def test_a_handler_failure_names_the_provider_and_request(world, caplog):
    def bad(request_id, result, *, first_attempt, client):
        raise RuntimeError("secret@example.com")

    lane_end.register_end_handler("fake", bad)
    with caplog.at_level("ERROR"):
        lane_end.revoke_with_bookkeeping("fake", "r-9", lambda: REMOVED, client="c")
    assert world.alerts == ["end_handler_failed"]
    assert "fake" in world.details[0] and "r-9" in world.details[0]
    assert "secret@example.com" not in world.details[0]
    assert any("fake" in r.getMessage() and "r-9" in r.getMessage() for r in caplog.records)
    assert "secret@example.com" not in caplog.text
