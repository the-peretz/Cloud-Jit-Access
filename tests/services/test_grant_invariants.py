from dataclasses import replace
from datetime import timedelta
from decimal import Decimal

import pytest

from src.services.grant_invariants import (
    _aws_family,
    detect_expired_but_present,
    FINDING_EVENT,
    VIOLATION_EVENT,
    detect_failed_with_schedule,
    detect_missing_expiry,
    detect_missing_schedule,
    detect_past_expiry,
    due_for_alert,
)
from tests.support.grant_invariant_rows import COVERER, CASEY, NOW_COVERED, NOW_UNCOVERED, STUCK, ROBIN


def test_d1_reports_casey_past_expiry():
    assert detect_past_expiry([CASEY], now=NOW_COVERED) == [CASEY]
    assert detect_past_expiry([CASEY], now=NOW_UNCOVERED) == [CASEY]


def test_d1_grace_is_the_retry_chain_plus_margin():
    """72 min retry chain (120+600+3600 s) + 30 min margin. Literal on purpose: a changed delay table must fail here."""
    from src.app_revoke import EXPIRY_RETRY_DELAYS_SECONDS
    from src.services.grant_invariants import PAST_EXPIRY_GRACE

    assert EXPIRY_RETRY_DELAYS_SECONDS == (120, 600, 3600)
    assert PAST_EXPIRY_GRACE == timedelta(minutes=102)


def test_d1_honours_the_102_minute_grace():
    inside = replace(CASEY, expires_at=(NOW_COVERED - timedelta(minutes=101)).isoformat(), expiry_attempts=1)
    boundary = replace(CASEY, expires_at=(NOW_COVERED - timedelta(minutes=102)).isoformat(), expiry_attempts=1)
    outside = replace(CASEY, expires_at=(NOW_COVERED - timedelta(minutes=103)).isoformat(), expiry_attempts=1)
    old = replace(CASEY, expires_at=(NOW_COVERED - timedelta(days=2)).isoformat(), expiry_attempts=1)
    assert detect_past_expiry([inside], now=NOW_COVERED) == []
    assert detect_past_expiry([boundary], now=NOW_COVERED) == []
    assert detect_past_expiry([outside], now=NOW_COVERED) == [outside]
    assert detect_past_expiry([old], now=NOW_COVERED) == [old]


def test_d1_requires_an_active_status():
    row = replace(CASEY, status="expired")
    assert detect_past_expiry([row], now=NOW_COVERED) == []


def test_grant_pending_owned_by_reconciliation_is_not_reported():
    row = replace(CASEY, status="grant_pending", grant_expiry_due_at="2026-10-07T11:00:00+00:00")
    assert detect_past_expiry([row], now=NOW_COVERED) == []


def test_grant_pending_in_manual_review_past_expiry_is_reported():
    row = replace(
        CASEY,
        status="grant_pending",
        grant_expiry_due_at="2026-10-07T11:00:00+00:00",
        reconciliation_manual_review_at="2026-10-07T11:30:00+00:00",
    )
    assert detect_past_expiry([row], now=NOW_COVERED) == [row]


def test_grant_pending_with_reconciliation_alert_is_reported():
    row = replace(
        CASEY,
        status="grant_pending",
        grant_expiry_due_at="2026-10-07T11:00:00+00:00",
        reconciliation_alerted_at="2026-10-07T11:30:00+00:00",
    )
    assert detect_past_expiry([row], now=NOW_COVERED) == [row]


def test_other_status_with_expiry_due_marker_is_not_excluded():
    row = replace(CASEY, grant_expiry_due_at="2026-10-07T11:00:00+00:00")
    assert detect_past_expiry([row], now=NOW_COVERED) == [row]


def test_grant_pending_without_expiry_due_marker_is_reported():
    row = replace(CASEY, status="grant_pending")
    assert detect_past_expiry([row], now=NOW_COVERED) == [row]


def test_d2_reports_robin_and_the_stuck_processing_row():
    assert detect_missing_expiry([ROBIN, STUCK], now=NOW_COVERED) == [ROBIN, STUCK]


@pytest.mark.parametrize("status", ("approved", "granted", "finalizing", "grant_pending"))
def test_d2_reports_missing_expiry_for_each_non_processing_active_status(status):
    row = replace(ROBIN, status=status)
    assert detect_missing_expiry([row], now=NOW_COVERED) == [row]


def test_a_permanent_approved_row_is_d2_not_d1():
    """A permanent (time_limited: false) approved row has no expires_at and no schedule: D2 lists it, D1 never does.

    This is the standing list of permanent grants the owner asked for (LIFE-5); a detector change that drops
    it, or mislabels it as past-expiry, must fail here.
    """
    permanent = replace(ROBIN, status="approved", expires_at=None, scheduler_name=None, scheduler_arn=None)
    assert detect_past_expiry([permanent], now=NOW_UNCOVERED) == []
    assert detect_missing_expiry([permanent], now=NOW_UNCOVERED) == [permanent]


def test_d2_requires_an_active_status():
    row = replace(ROBIN, status="expired")
    assert detect_missing_expiry([row], now=NOW_COVERED) == []


def test_d2_reports_expiry_when_schedule_is_missing():
    row = replace(ROBIN, expires_at="2026-10-08T12:00:00+00:00")
    assert detect_missing_expiry([row], now=NOW_COVERED) == [row]


def test_d2_reports_missing_expiry_even_when_scheduled():
    row = replace(ROBIN, scheduler_name="revoke-a0000003", scheduler_arn="arn:scheduled")
    assert detect_missing_expiry([row], now=NOW_COVERED) == [row]


@pytest.mark.parametrize("expires_at", ["garbage", "", "2026-13-45"])
def test_d2_reports_unparseable_expiry(expires_at):
    row = replace(
        ROBIN,
        expires_at=expires_at,
        scheduler_name="revoke-a0000003",
        scheduler_arn="arn:scheduled",
    )
    assert detect_missing_expiry([row], now=NOW_COVERED) == [row]


@pytest.mark.parametrize("expires_at", [123, Decimal("123.45"), None, ["2026-10-08T12:00:00+00:00"]])
def test_d2_reports_non_string_expiry_as_unparseable(expires_at):
    row = replace(
        ROBIN,
        expires_at=expires_at,
        scheduler_name="revoke-a0000003",
        scheduler_arn="arn:scheduled",
    )
    assert detect_missing_expiry([row], now=NOW_COVERED) == [row]


def test_d2_ignores_a_live_processing_lease():
    row = replace(ROBIN, status="processing", processing_started_at=(NOW_COVERED - timedelta(minutes=20)).isoformat())
    assert detect_missing_expiry([row], now=NOW_COVERED) == []


def test_d2_does_not_report_processing_row_without_started_at():
    row = replace(STUCK, processing_started_at=None)
    assert detect_missing_expiry([row], now=NOW_COVERED) == []


def test_d2_processing_lease_boundary_is_strict_and_includes_grace():
    boundary = replace(
        STUCK,
        processing_started_at=(NOW_COVERED - timedelta(seconds=600) - timedelta(minutes=30)).isoformat(),
    )
    past_boundary = replace(
        STUCK,
        processing_started_at=(
            NOW_COVERED - timedelta(seconds=600) - timedelta(minutes=30) - timedelta(seconds=1)
        ).isoformat(),
    )
    assert detect_missing_expiry([boundary], now=NOW_COVERED) == []
    assert detect_missing_expiry([past_boundary], now=NOW_COVERED) == [past_boundary]


def test_d2_accepts_a_legacy_arn_only_fence():
    row = replace(ROBIN, expires_at="2026-10-08T12:00:00+00:00", scheduler_name=None, scheduler_arn="arn:legacy")
    assert detect_missing_expiry([row], now=NOW_COVERED) == []


def test_d3_reports_only_definitive_absence():
    row = replace(COVERER, resolved_at="2026-10-07T11:00:00+00:00")
    assert detect_missing_schedule([row], now=NOW_COVERED, schedule_exists=lambda _: False) == [row]
    assert detect_missing_schedule([row], now=NOW_COVERED, schedule_exists=lambda _: None) == []
    assert detect_missing_schedule([row], now=NOW_COVERED, schedule_exists=lambda _: True) == []


def test_d3_probes_stored_or_fallback_schedule_name():
    named = replace(COVERER, resolved_at="2026-10-07T11:00:00+00:00")
    fallback = replace(named, scheduler_name=None)
    probed = []

    def absent(name):
        probed.append(name)
        return False

    assert detect_missing_schedule([named, fallback], now=NOW_COVERED, schedule_exists=absent) == [named, fallback]
    assert probed == [named.scheduler_name, f"revoke-{fallback.request_id}"]


def test_d3_requires_expiry_after_now():
    row = replace(COVERER, expires_at=NOW_COVERED.isoformat(), resolved_at="2026-10-07T11:00:00+00:00")
    assert detect_missing_schedule([row], now=NOW_COVERED, schedule_exists=lambda _: False) == []


def test_d3_requires_resolved_grace_to_have_elapsed():
    boundary = replace(COVERER, resolved_at=(NOW_COVERED - timedelta(minutes=5)).isoformat())
    elapsed = replace(
        COVERER,
        resolved_at=(NOW_COVERED - timedelta(minutes=5) - timedelta(seconds=1)).isoformat(),
    )
    assert detect_missing_schedule([boundary], now=NOW_COVERED, schedule_exists=lambda _: False) == []
    assert detect_missing_schedule([elapsed], now=NOW_COVERED, schedule_exists=lambda _: False) == [elapsed]


def test_d3_requires_approved_status():
    row = replace(COVERER, status="granted", resolved_at="2026-10-07T11:00:00+00:00")
    assert detect_missing_schedule([row], now=NOW_COVERED, schedule_exists=lambda _: False) == []


def test_d1_treats_naive_expiry_as_utc():
    outside_grace = replace(
        COVERER,
        expires_at="2026-10-07T10:17:00",
        expiry_attempts=1,
    )
    inside_grace = replace(
        COVERER,
        expires_at="2026-10-07T10:19:00",
        expiry_attempts=1,
    )
    assert detect_past_expiry([outside_grace], now=NOW_COVERED) == [outside_grace]
    assert detect_past_expiry([inside_grace], now=NOW_COVERED) == []


def test_d4_reports_a_failed_row_that_kept_its_schedule():
    row = replace(CASEY, status="failed", scheduler_arn="arn:still-here")
    assert detect_failed_with_schedule([row], now=NOW_COVERED) == [row]


def test_d4_requires_failed_status():
    row = replace(CASEY, status="approved", scheduler_arn="arn:still-here")
    assert detect_failed_with_schedule([row], now=NOW_COVERED) == []


def test_d4_requires_scheduler_arn():
    row = replace(CASEY, status="failed", scheduler_arn=None)
    assert detect_failed_with_schedule([row], now=NOW_COVERED) == []


def test_d4_requires_expiry_past_grace():
    inside_grace = replace(
        CASEY,
        status="failed",
        scheduler_arn="arn:still-here",
        expires_at=(NOW_COVERED - timedelta(minutes=29)).isoformat(),
    )
    no_expiry = replace(inside_grace, expires_at=None)
    assert detect_failed_with_schedule([inside_grace, no_expiry], now=NOW_COVERED) == []


def test_d4_expiry_grace_boundary_is_strict():
    boundary = replace(
        CASEY,
        status="failed",
        scheduler_arn="arn:still-here",
        expires_at=(NOW_COVERED - timedelta(minutes=30)).isoformat(),
    )
    outside = replace(boundary, expires_at=(NOW_COVERED - timedelta(minutes=31)).isoformat())
    assert detect_failed_with_schedule([boundary], now=NOW_COVERED) == []
    assert detect_failed_with_schedule([outside], now=NOW_COVERED) == [outside]


@pytest.mark.parametrize("detector", ["D1", "D2", "D3", "D4"])
def test_every_detector_skips_agent_sessions_and_github_rows(detector):
    agent = replace(CASEY, grant_kind="agent_session")
    github = replace(CASEY, cloud_provider="github")
    if detector == "D1":
        found = detect_past_expiry([agent, github], now=NOW_COVERED)
    elif detector == "D2":
        agent = replace(ROBIN, grant_kind="agent_session")
        github = replace(ROBIN, cloud_provider="github")
        found = detect_missing_expiry([agent, github], now=NOW_COVERED)
    elif detector == "D3":
        live = replace(COVERER, resolved_at="2026-10-07T11:00:00+00:00")
        agent = replace(live, grant_kind="agent_session")
        github = replace(live, cloud_provider="github")
        found = detect_missing_schedule([agent, github], now=NOW_COVERED, schedule_exists=lambda _: False)
    else:
        agent = replace(agent, status="failed")
        github = replace(github, status="failed")
        found = detect_failed_with_schedule([agent, github], now=NOW_COVERED)
    assert found == []


def test_due_for_alert_first_time_kind_change_and_24h():
    assert due_for_alert(CASEY, "D1", now=NOW_COVERED)
    recent = replace(CASEY, invariant_alerted_at="2026-10-07T11:00:00+00:00", invariant_alerted_kind="D1")
    assert due_for_alert(recent, "D2", now=NOW_COVERED)
    assert due_for_alert(recent, "D1", now=NOW_COVERED) is False
    old = replace(recent, invariant_alerted_at="2026-10-06T11:59:00+00:00")
    assert due_for_alert(old, "D1", now=NOW_COVERED)
    malformed = replace(recent, invariant_alerted_at="not-a-time")
    assert due_for_alert(malformed, "D1", now=NOW_COVERED)


@pytest.mark.parametrize("kind", ["D1", "D2", "D3", "D5"])
def test_due_for_alert_realert_boundary_is_strict(kind):
    boundary = replace(
        CASEY,
        invariant_alerted_at=(NOW_COVERED - timedelta(hours=24)).isoformat(),
        invariant_alerted_kind=kind,
    )
    past_boundary = replace(
        boundary,
        invariant_alerted_at=(NOW_COVERED - timedelta(hours=24) - timedelta(seconds=1)).isoformat(),
    )
    assert due_for_alert(boundary, kind, now=NOW_COVERED) is False
    assert due_for_alert(past_boundary, kind, now=NOW_COVERED)


def test_due_for_alert_unparseable_d4_stamp_is_due():
    malformed = replace(CASEY, invariant_alerted_at="not-a-time", invariant_alerted_kind="D4")
    assert due_for_alert(malformed, "D4", now=NOW_COVERED)


def test_d4_is_never_due_again_once_alerted():
    alerted = replace(CASEY, invariant_alerted_at="2020-01-01T00:00:00+00:00", invariant_alerted_kind="D4")
    assert due_for_alert(alerted, "D4", now=NOW_COVERED) is False


def test_the_event_tokens_are_the_fixed_strings():
    assert FINDING_EVENT == "cloud_access.grant_invariant.finding"
    assert VIOLATION_EVENT == "cloud_access.grant_invariant.violation"


@pytest.mark.parametrize(
    ("provider", "expected"),
    [
        ("aws", True),
        ("aws-gov", True),
        ("tencent", False),
        ("alicloud", False),
        ("no-such-cloud", False),
        (None, False),
        ("", False),
    ],
)
def test_aws_family_is_catalog_driven_and_never_raises(provider, expected):
    assert _aws_family(provider) is expected


def test_an_unregistered_provider_is_skipped_by_d5_without_raising():
    row = replace(
        CASEY,
        status="expired",
        cloud_provider="no-such-cloud",
        resolved_at=(NOW_COVERED - timedelta(minutes=10)).isoformat(),
    )

    found = detect_expired_but_present(
        [row],
        now=NOW_COVERED,
        verify=lambda r: pytest.fail("verify reached for an out-of-scope provider"),
        coverage=lambda **kwargs: pytest.fail("coverage reached for an out-of-scope provider"),
        sibling=lambda r: None,
    )
    assert found == []


def test_d4_skips_a_failed_lane_row_whose_schedule_is_kept_by_design():
    """grant_reconciliation.failure_keeps_schedule: a lane keeps the expiry schedule on a failed row, permanently."""
    from src.services.grant_reconciliation import failure_keeps_schedule

    lane_row = replace(CASEY, status="failed", scheduler_arn="arn:kept", cloud_provider="oci")
    assert failure_keeps_schedule(lane_row)
    assert detect_failed_with_schedule([lane_row], now=NOW_COVERED) == []


def test_d4_still_reports_a_failed_non_lane_row_with_a_stale_schedule():
    row = replace(CASEY, status="failed", scheduler_arn="arn:stale", cloud_provider="aws")
    assert detect_failed_with_schedule([row], now=NOW_COVERED) == [row]
