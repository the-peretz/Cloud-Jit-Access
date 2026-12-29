import logging
from dataclasses import replace
from datetime import timedelta
from unittest.mock import MagicMock

import pytest

from src.core.grant_coverage import Coverage
from src.services import grant_invariants as invariants
from src.services.grant_invariants import (
    FINDING_EVENT,
    LoadedRows,
    SweepDeps,
    detect_past_expiry,
    run_sweep,
)
from tests.support.grant_invariant_rows import CASEY, NOW_COVERED, NOW_UNCOVERED


def _ago(minutes, **kwargs):
    return replace(CASEY, expires_at=(NOW_COVERED - timedelta(minutes=minutes)).isoformat(), **kwargs)


def _deps(active, *, act=None, now=NOW_UNCOVERED, truncated=False):
    values = dict(
        now=now,
        load=lambda _now: LoadedRows(list(active), [], [], truncated),
        schedule_exists=lambda name: True,
        verify=lambda row: True,
        coverage=lambda **kwargs: Coverage("uncovered", None),
        sibling=lambda row: None,
        mark_alerted=MagicMock(return_value=True),
        notify=MagicMock(return_value=True),
    )
    if act is not None:
        values["act"] = act
    return SweepDeps(**values)


def _lines(caplog, token):
    return [r.getMessage() for r in caplog.records if token in r.getMessage()]


def test_event_names_and_constants():
    assert invariants.MAX_PAGES == 50
    assert invariants.NO_LADDER_GRACE == timedelta(minutes=30)
    assert invariants.OVERDUE_OPEN_EVENT == "cloud_access.grant_invariant.overdue_open"
    assert invariants.READ_TRUNCATED_EVENT == "cloud_access.grant_invariant.read_truncated"


def test_reader_cap_is_fifty_pages():
    assert invariants.MAX_PAGES == 50


def test_truncated_read_logs_the_alarm_token_and_never_reports_clean(monkeypatch, caplog):
    monkeypatch.setattr(invariants, "MAX_PAGES", 1)
    monkeypatch.setattr(invariants, "query_requests_by_status", lambda *a, **k: ([], {"cursor": "more"}))
    monkeypatch.setattr(invariants, "query_requests_by_status_created_after", lambda *a, **k: ([], None))
    caplog.set_level(logging.INFO)

    loaded = invariants.load_rows(NOW_COVERED)
    report = run_sweep(_deps([], truncated=loaded.truncated))

    assert loaded.truncated is True
    assert invariants.READ_TRUNCATED_EVENT in caplog.text
    assert report.truncated is True


def test_d1_uses_thirty_minutes_for_an_approved_row_with_no_retry_attempts():
    assert CASEY.status == "approved" and CASEY.expiry_attempts is None
    assert detect_past_expiry([_ago(31)], now=NOW_COVERED) != []
    assert detect_past_expiry([_ago(29)], now=NOW_COVERED) == []


def test_d1_keeps_102_minutes_once_a_retry_was_claimed():
    assert detect_past_expiry([_ago(60, expiry_attempts=1)], now=NOW_COVERED) == []
    assert len(detect_past_expiry([_ago(103, expiry_attempts=1)], now=NOW_COVERED)) == 1


@pytest.mark.parametrize("status", ["granted", "finalizing", "processing"])
def test_d1_keeps_102_minutes_for_non_approved_statuses(status):
    assert detect_past_expiry([_ago(60, status=status)], now=NOW_COVERED) == []
    assert len(detect_past_expiry([_ago(103, status=status)], now=NOW_COVERED)) == 1


def test_every_unresolved_d1_logs_overdue_open_each_tick(caplog):
    caplog.set_level(logging.INFO)
    deps = _deps([CASEY])
    run_sweep(deps)
    # The dedupe mark is won on tick 1; on tick 2 the row carries it, so no DM.
    marked = replace(CASEY, invariant_alerted_at=NOW_UNCOVERED.isoformat(), invariant_alerted_kind="D1")
    second = _deps([marked], now=NOW_UNCOVERED + timedelta(minutes=15))
    run_sweep(second)

    second.notify.assert_not_called()
    lines = _lines(caplog, invariants.OVERDUE_OPEN_EVENT)
    assert len(lines) == 2
    for line in lines:
        assert f"provider={CASEY.cloud_provider} account_id={CASEY.account_id}" in line
        assert CASEY.request_id not in line and CASEY.user_email not in line
    assert len(_lines(caplog, FINDING_EVENT)) == 2


@pytest.mark.parametrize("extra", ["auto=expired", "auto=covered_closed", "auto=stale"])
def test_a_d1_closed_by_act_logs_no_overdue_open(caplog, extra):
    caplog.set_level(logging.INFO)
    run_sweep(_deps([CASEY], act=lambda findings: {CASEY.request_id: extra + " detail"}))
    assert _lines(caplog, invariants.OVERDUE_OPEN_EVENT) == []


def test_a_d1_with_other_act_extras_still_logs_overdue_open(caplog):
    caplog.set_level(logging.INFO)
    run_sweep(_deps([CASEY], act=lambda findings: {CASEY.request_id: "auto=redrive_failed"}))
    assert len(_lines(caplog, invariants.OVERDUE_OPEN_EVENT)) == 1


def test_non_d1_findings_do_not_log_overdue_open(caplog):
    caplog.set_level(logging.INFO)
    row = replace(CASEY, expires_at=None)
    run_sweep(_deps([row]))
    assert _lines(caplog, invariants.OVERDUE_OPEN_EVENT) == []
