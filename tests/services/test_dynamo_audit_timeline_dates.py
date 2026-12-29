from unittest.mock import patch

from src.services.dynamo import query_audit_events_for_request

BASE = ["2026-07-29", "2026-07-30", "2026-07-31", "2026-08-01", "2026-08-02", "2026-08-03"]


def _days(**kwargs):
    seen = []

    def recorder(day, **_kw):
        seen.append(day)
        return [], None

    with patch("src.services.dynamo.query_audit_events_for_date", side_effect=recorder):
        query_audit_events_for_request("req-1", date_hint="2026-08-01", **kwargs)
    return seen


def test_terminal_dates_are_read_beyond_the_creation_window():
    days = _days(extra_date_hints=("2026-08-08T10:00:00+00:00",))
    assert days == BASE + ["2026-08-08", "2026-08-09"]


def test_each_day_is_read_once():
    days = _days(extra_date_hints=("2026-08-02T01:00:00+00:00", "2026-08-02T05:00:00+00:00"))
    assert len(days) == len(set(days))
    assert days == sorted(days)
    assert days == BASE


def test_an_unparseable_hint_is_ignored():
    assert _days(extra_date_hints=("not-a-date",)) == BASE


def test_the_day_count_is_bounded():
    hints = tuple(f"2026-{m:02d}-15T00:00:00+00:00" for m in range(1, 13))
    assert len(_days(extra_date_hints=hints)) <= 16


def test_a_late_event_is_found():
    late = {"request_id": "req-1", "action": "request.expired", "timestamp": "2026-08-08T10:00:00#e9"}

    def recorder(day, **_kw):
        return ([late], None) if day == "2026-08-08" else ([], None)

    with patch("src.services.dynamo.query_audit_events_for_date", side_effect=recorder):
        result = query_audit_events_for_request(
            "req-1", date_hint="2026-08-01", extra_date_hints=("2026-08-08T10:00:00+00:00",)
        )
    assert result == [late]


def test_a_max_date_hint_does_not_overflow():
    days = _days(extra_date_hints=("9999-12-31T10:00:00+00:00",))
    assert days[:6] == BASE
    assert "9999-12-31" in days


def test_a_max_date_anchor_does_not_overflow():
    seen = []

    def recorder(day, **_kw):
        seen.append(day)
        return [], None

    with patch("src.services.dynamo.query_audit_events_for_date", side_effect=recorder):
        assert query_audit_events_for_request("req-1", date_hint="9999-12-31") == []
    assert seen[:4] == ["9999-12-28", "9999-12-29", "9999-12-30", "9999-12-31"]
