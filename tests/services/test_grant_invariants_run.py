import logging
from dataclasses import replace
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.core import grant_coverage
from src.core.grant_coverage import Coverage, classify_coverage
from src.services.dynamo import get_access_request, mark_invariant_alerted, save_access_request
from src.services.grant_invariants import (
    FINDING_EVENT,
    VIOLATION_EVENT,
    LoadedRows,
    SweepDeps,
    SweepReport,
    load_rows,
    run_sweep,
)
from tests.support.coverage_store import CoverageStore
from tests.support.grant_invariant_rows import COVERER, CASEY, NOW_COVERED, NOW_UNCOVERED, STUCK, ROBIN

TICK = "cloud_access.grant_invariant.tick"


def _loaded(active=(), failed=(), expired=(), truncated=False):
    return LoadedRows(list(active), list(failed), list(expired), truncated)


def _deps(rows, *, now=NOW_UNCOVERED, mark_result=True, notify_result=True, **overrides):
    values = dict(
        now=now,
        load=lambda _now: rows,
        schedule_exists=lambda name: True,
        verify=lambda row: True,
        coverage=lambda **kwargs: Coverage("uncovered", None),
        sibling=lambda row: None,
        mark_alerted=MagicMock(return_value=mark_result),
        notify=MagicMock(return_value=notify_result),
    )
    values.update(overrides)
    return SweepDeps(**values)


def _lines(caplog, token):
    return [record.getMessage() for record in caplog.records if token in record.getMessage()]


def test_flag_on_logs_findings_and_alerts_once(caplog):
    caplog.set_level(logging.INFO)
    deps = _deps(_loaded(active=[CASEY]))

    report = run_sweep(deps)

    assert [finding.kind for finding in report.findings] == ["D1"]
    assert len(_lines(caplog, FINDING_EVENT)) == 1
    assert len(_lines(caplog, VIOLATION_EVENT)) == 1
    deps.notify.assert_called_once()
    assert report.counts() == {"findings": 1, "alerted": 1, "truncated": False}


def test_a_second_tick_within_24h_logs_no_violation_and_sends_no_dm(caplog):
    caplog.set_level(logging.INFO)
    alerted = replace(
        CASEY,
        invariant_alerted_at=(NOW_UNCOVERED - timedelta(hours=1)).isoformat(),
        invariant_alerted_kind="D1",
    )
    deps = _deps(_loaded(active=[alerted]))

    report = run_sweep(deps)

    assert len(_lines(caplog, FINDING_EVENT)) == 1
    assert _lines(caplog, VIOLATION_EVENT) == []
    deps.mark_alerted.assert_not_called()
    deps.notify.assert_not_called()
    assert report.counts()["alerted"] == 0


def test_realerts_after_24_hours(caplog):
    caplog.set_level(logging.INFO)
    previous_at = (NOW_UNCOVERED - timedelta(hours=25)).isoformat()
    alerted = replace(CASEY, invariant_alerted_at=previous_at, invariant_alerted_kind="D1")
    deps = _deps(_loaded(active=[alerted]))

    report = run_sweep(deps)

    deps.mark_alerted.assert_called_once()
    assert deps.mark_alerted.call_args.kwargs["previous_at"] == previous_at
    assert deps.mark_alerted.call_args.kwargs["previous_kind"] == "D1"
    assert len(_lines(caplog, VIOLATION_EVENT)) == 1
    assert report.counts()["alerted"] == 1


def test_d4_alerts_once_per_row(caplog):
    caplog.set_level(logging.INFO)
    failed = replace(CASEY, request_id="fail0001", status="failed")
    fresh = _deps(_loaded(failed=[failed]))
    assert [f.kind for f in run_sweep(fresh).findings] == ["D4"]
    fresh.mark_alerted.assert_called_once()
    assert fresh.mark_alerted.call_args.kwargs["kind"] == "D4"

    violations_before = len(_lines(caplog, VIOLATION_EVENT))
    long_ago = (NOW_UNCOVERED - timedelta(days=30)).isoformat()
    already = replace(failed, invariant_alerted_at=long_ago, invariant_alerted_kind="D4")
    again = _deps(_loaded(failed=[already]))
    report = run_sweep(again)
    assert [f.kind for f in report.findings] == ["D4"]
    again.mark_alerted.assert_not_called()
    again.notify.assert_not_called()
    assert len(_lines(caplog, VIOLATION_EVENT)) == violations_before


def test_a_kind_change_realerts_inside_24h():
    expired_by_now = replace(
        CASEY,
        status="expired",
        resolved_at=(NOW_UNCOVERED - timedelta(minutes=10)).isoformat(),
        invariant_alerted_at=(NOW_UNCOVERED - timedelta(hours=1)).isoformat(),
        invariant_alerted_kind="D1",
    )
    deps = _deps(_loaded(expired=[expired_by_now]))

    report = run_sweep(deps)

    assert [f.kind for f in report.findings] == ["D5"]
    deps.mark_alerted.assert_called_once()
    assert deps.mark_alerted.call_args.kwargs["kind"] == "D5"
    assert deps.mark_alerted.call_args.kwargs["previous_kind"] == "D1"
    deps.notify.assert_called_once()


def test_a_row_matching_two_detectors_yields_one_finding(caplog):
    caplog.set_level(logging.INFO)
    past_and_unscheduled = replace(CASEY, scheduler_name=None, scheduler_arn=None)

    first = run_sweep(_deps(_loaded(active=[past_and_unscheduled])))
    assert [(f.kind, f.request_id) for f in first.findings] == [("D1", "a0000001")]

    alerted = replace(
        past_and_unscheduled,
        invariant_alerted_at=(NOW_UNCOVERED - timedelta(hours=1)).isoformat(),
        invariant_alerted_kind="D1",
    )
    second = _deps(_loaded(active=[alerted]))
    report = run_sweep(second)
    assert [f.kind for f in report.findings] == ["D1"]
    second.mark_alerted.assert_not_called()
    second.notify.assert_not_called()


def test_lost_dedupe_race_logs_no_violation(caplog):
    caplog.set_level(logging.INFO)
    deps = _deps(_loaded(active=[CASEY]), mark_result=False)

    report = run_sweep(deps)

    assert len(_lines(caplog, FINDING_EVENT)) == 1
    assert _lines(caplog, VIOLATION_EVENT) == []
    deps.notify.assert_not_called()
    assert report.counts() == {"findings": 1, "alerted": 0, "truncated": False}


def test_no_log_line_carries_an_email(caplog):
    caplog.set_level(logging.DEBUG)
    deps = _deps(_loaded(active=[CASEY, ROBIN, STUCK]))

    run_sweep(deps)

    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) >= 4
    assert all("@" not in message for message in messages)


def test_phases_run_in_order_and_act_extras_reach_the_dm():
    order = []
    details = []

    def load(_now):
        order.append("load")
        return _loaded(active=[CASEY])

    def act(findings):
        order.append("act")
        assert [finding.request_id for finding in findings] == ["a0000001"]
        return {"a0000001": "auto=x"}

    def mark(request_id, **kwargs):
        order.append("mark")
        return True

    def notify(detail):
        order.append("notify")
        details.append(detail)
        return True

    run_sweep(_deps(None, load=load, act=act, mark_alerted=mark, notify=notify))

    assert order == ["load", "act", "mark", "notify"]
    assert details == [
        "D1 request=a0000001 requester=casey@example.test provider=aws account=900000001003 "
        "permission=DevAdministratorAccess status=approved coverage=uncovered auto=x"
    ]


def test_the_violation_is_logged_before_slack_is_touched(caplog):
    caplog.set_level(logging.INFO)
    seen_before_notify = []

    def notify(detail):
        seen_before_notify.append(len(_lines(caplog, VIOLATION_EVENT)))
        return True

    run_sweep(_deps(_loaded(active=[CASEY]), notify=notify))

    assert seen_before_notify == [1]


@pytest.mark.parametrize("truncated", [False, True])
def test_every_tick_logs_one_tick_line(caplog, truncated):
    caplog.set_level(logging.INFO)

    run_sweep(_deps(_loaded(truncated=truncated)))

    assert _lines(caplog, TICK) == [f"{TICK} findings=0 alerted=0 truncated={truncated}"]


def test_run_sweep_returns_findings_and_counts():
    report = run_sweep(_deps(_loaded(active=[CASEY])))

    assert isinstance(report, SweepReport)
    assert isinstance(report.findings, tuple)
    assert report.findings[0].kind == "D1"
    assert report.counts() == {"findings": 1, "alerted": 1, "truncated": False}


@pytest.fixture
def coverage_rows():
    data = CoverageStore(CASEY, COVERER)
    with (
        patch.object(grant_coverage, "query_requests_by_status_created_after", side_effect=data.query),
        patch.object(grant_coverage, "get_access_request", side_effect=data.get),
        patch.object(grant_coverage, "_utc_now", return_value=NOW_COVERED),
    ):
        yield data


@pytest.mark.parametrize(
    ("now", "expected"),
    [(NOW_COVERED, "covered_by=a0000002"), (NOW_UNCOVERED, "uncovered")],
    ids=["before_16_39", "after_16_39"],
)
def test_d1_coverage_label_flips_at_16_39_for_casey(coverage_rows, now, expected):
    deps = _deps(_loaded(active=[CASEY]), now=now, coverage=classify_coverage)

    report = run_sweep(deps)

    assert report.findings[0].coverage == expected


def test_the_sweep_never_writes_status(moto_access_requests_table):
    failed = replace(CASEY, request_id="fail0001", status="failed")
    for row in (CASEY, ROBIN, STUCK, failed):
        save_access_request(row)
    before = {item["request_id"]: item for item in moto_access_requests_table.scan()["Items"]}

    deps = SweepDeps(
        now=NOW_UNCOVERED,
        load=load_rows,
        schedule_exists=lambda name: True,
        verify=lambda row: None,
        coverage=lambda **kwargs: Coverage("uncovered", None),
        sibling=lambda row: None,
        mark_alerted=mark_invariant_alerted,
        notify=lambda detail: True,
    )
    report = run_sweep(deps)

    after = {item["request_id"]: item for item in moto_access_requests_table.scan()["Items"]}
    assert sorted(f.request_id for f in report.findings) == sorted(["a0000001", "a0000003", "a0000004", "fail0001"])
    marked = {"invariant_alerted_at", "invariant_alerted_kind"}
    for request_id, item in before.items():
        assert set(after[request_id]) - set(item) <= marked
        assert {k: v for k, v in after[request_id].items() if k not in marked} == item
        assert after[request_id].get("invariant_alerted_at") is not None
    assert get_access_request("a0000001", consistent=True).invariant_alerted_kind == "D1"


def _moto_deps(now, notify):
    return SweepDeps(
        now=now,
        load=load_rows,
        schedule_exists=lambda name: True,
        verify=lambda row: None,
        coverage=lambda **kwargs: Coverage("uncovered", None),
        sibling=lambda row: None,
        mark_alerted=mark_invariant_alerted,
        notify=notify,
    )


def test_a_half_set_row_does_not_abort_the_tick(moto_access_requests_table, caplog):
    caplog.set_level(logging.INFO)
    half_set = replace(
        CASEY,
        request_id="half0001",
        invariant_alerted_at=(NOW_UNCOVERED - timedelta(hours=1)).isoformat(),
        invariant_alerted_kind=None,
    )
    save_access_request(half_set)
    save_access_request(ROBIN)
    notify = MagicMock(return_value=True)

    report = run_sweep(_moto_deps(NOW_UNCOVERED, notify))

    assert report.counts() == {"findings": 2, "alerted": 2, "truncated": False}
    notify.assert_called_once()
    assert get_access_request("a0000003", consistent=True).invariant_alerted_kind == "D2"
    assert get_access_request("half0001", consistent=True).invariant_alerted_kind == "D1"
    assert any("cloud_access.grant_invariant.tick" in r.getMessage() for r in caplog.records)


def test_two_ticks_page_once_then_again_only_after_24_hours(moto_access_requests_table, caplog):
    caplog.set_level(logging.INFO)
    save_access_request(CASEY)
    notify = MagicMock(return_value=True)

    first = run_sweep(_moto_deps(NOW_UNCOVERED, notify))
    second = run_sweep(_moto_deps(NOW_UNCOVERED + timedelta(minutes=15), notify))
    third = run_sweep(_moto_deps(NOW_UNCOVERED + timedelta(hours=24, minutes=1), notify))

    assert [first.counts()["alerted"], second.counts()["alerted"], third.counts()["alerted"]] == [1, 0, 1]
    assert notify.call_count == 2
    assert (
        get_access_request("a0000001", consistent=True).invariant_alerted_at
        == (NOW_UNCOVERED + timedelta(hours=24, minutes=1)).isoformat()
    )
    assert len(_lines(caplog, VIOLATION_EVENT)) == 2


def test_one_dm_per_tick_carries_every_kept_finding(caplog):
    caplog.set_level(logging.INFO)
    deps = _deps(_loaded(active=[CASEY, ROBIN, STUCK]))

    report = run_sweep(deps)

    assert report.counts()["alerted"] == 3
    deps.notify.assert_called_once()
    lines = deps.notify.call_args.args[0].splitlines()
    assert [line.split()[0] for line in lines] == ["D1", "D2", "D2"]
    assert {"request=a0000001", "request=a0000003", "request=a0000004"} <= set(
        token for line in lines for token in line.split()
    )


def test_a_notify_returning_false_logs_notify_failed_with_ids_only(caplog):
    caplog.set_level(logging.INFO)
    deps = _deps(_loaded(active=[CASEY]), notify_result=False)

    report = run_sweep(deps)

    failed = [r for r in caplog.records if "cloud_access.grant_invariant.notify_failed" in r.getMessage()]
    assert len(failed) == 1
    assert failed[0].levelno == logging.ERROR
    assert "request_ids=a0000001" in failed[0].getMessage()
    assert "@" not in failed[0].getMessage()
    assert report.counts() == {"findings": 1, "alerted": 1, "truncated": False}
    assert report.notified is False
    assert any(
        "cloud_access.grant_invariant.tick findings=1 alerted=1 truncated=False" in r.getMessage()
        for r in caplog.records
    )


def test_a_notify_that_raises_is_treated_as_undelivered_and_the_tick_still_logs(caplog):
    caplog.set_level(logging.INFO)
    deps = _deps(_loaded(active=[CASEY]), notify=MagicMock(side_effect=RuntimeError("slack down")))

    report = run_sweep(deps)

    assert report.notified is False
    assert len(_lines(caplog, "cloud_access.grant_invariant.notify_failed")) == 1
    assert any("cloud_access.grant_invariant.tick" in r.getMessage() for r in caplog.records)


def test_a_successful_notify_logs_no_notify_failure(caplog):
    caplog.set_level(logging.INFO)
    report = run_sweep(_deps(_loaded(active=[CASEY])))
    assert report.notified is True
    assert _lines(caplog, "notify_failed") == []


def test_a_row_read_as_approved_then_failed_in_one_tick_yields_one_finding():
    failed_copy = replace(CASEY, status="failed")

    report = run_sweep(_deps(_loaded(active=[CASEY], failed=[failed_copy])))

    assert [finding.kind for finding in report.findings] == ["D1"]


def test_the_tick_line_pins_lost_race_alerted_count(caplog):
    caplog.set_level(logging.INFO)
    run_sweep(_deps(_loaded(active=[CASEY]), mark_result=False))
    assert _lines(caplog, TICK) == [f"{TICK} findings=1 alerted=0 truncated=False"]


def test_the_report_carries_truncation_into_the_counts(caplog):
    caplog.set_level(logging.INFO)
    report = run_sweep(_deps(_loaded(active=[CASEY], truncated=True)))
    assert report.truncated is True
    assert report.counts()["truncated"] is True
    assert _lines(caplog, TICK) == [f"{TICK} findings=1 alerted=1 truncated=True"]
