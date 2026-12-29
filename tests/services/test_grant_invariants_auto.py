"""auto_expire: the sweep's bounded, claimed re-drive of overdue approved grants (dark behind two flags)."""

import logging
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

import src.app_revoke as revoke_module
from src.core.grant_coverage import Coverage
from src.services import grant_invariants as invariants
from src.services.grant_invariants import (
    AUTO_MAX_ROWS_PER_TICK,
    AUTO_MIN_REMAINING_MS,
    SWEEP_REDRIVE_INTERVAL,
    Finding,
    LoadedRows,
    SweepDeps,
    auto_expire,
    expiry_event_for,
    run_sweep,
)
from tests.core._scheduled_revoke_support import _fire, _provider
from tests.support.coverage_store import grant_row

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
OVERDUE = NOW - timedelta(hours=5)


def _row(request_id="r1", **kwargs):
    values = dict(expires_in=None, now=NOW)
    base = grant_row(
        request_id,
        **{
            **values,
            **{k: v for k, v in kwargs.items() if k in ("cloud_provider", "status", "grant_kind", "scheduled")},
        },
    )
    extra = {k: v for k, v in kwargs.items() if k not in ("cloud_provider", "status", "grant_kind", "scheduled")}
    return replace(base, expires_at=extra.pop("expires_at", OVERDUE.isoformat()), **extra)


def _finding(row, coverage="uncovered"):
    return Finding("D1", row.request_id, row.cloud_provider, row.account_id, row.status, row, coverage)


class Harness:
    """Fakes for the four injected effects, recording order across them."""

    def __init__(self, *, now=NOW, body=None, status=200, remaining=lambda: 900_000, claim_wins=True):
        self.now = now
        self.calls = []
        self.claimed_at = {}
        self.events = []
        self.sibling_for = {}
        self.result = {"statusCode": status, "body": body or "ok"}
        self.run_raises = None
        self.remaining = remaining
        self.claim_wins = claim_wins

    def sibling(self, row):
        self.calls.append(("sibling", row.request_id))
        outcome = self.sibling_for.get(row.request_id)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def claim(self, request_id, *, schedule_name, expires_at, claimed_at, not_before):
        self.calls.append(("claim", request_id))
        last = self.claimed_at.get(request_id)
        if not self.claim_wins or (last is not None and last >= not_before):
            return False
        self.claimed_at[request_id] = claimed_at
        return True

    def run(self, event):
        self.calls.append(("run", event["request_id"]))
        self.events.append(event)
        if self.run_raises is not None:
            raise self.run_raises
        return self.result

    def deps(self, **overrides):
        values = dict(
            now=self.now,
            load=lambda _now: LoadedRows([], [], [], False),
            schedule_exists=lambda name: True,
            verify=lambda row: True,
            coverage=lambda **kwargs: Coverage("uncovered", None),
            sibling=self.sibling,
            mark_alerted=MagicMock(return_value=True),
            notify=MagicMock(return_value=True),
            claim_redrive=self.claim,
            run_expiry=self.run,
            remaining_ms=self.remaining,
            auto_enabled=True,
        )
        values.update(overrides)
        return SweepDeps(**values)

    def ran(self):
        return [rid for kind, rid in self.calls if kind == "run"]


def test_constants():
    assert AUTO_MAX_ROWS_PER_TICK == 5
    assert SWEEP_REDRIVE_INTERVAL == timedelta(minutes=30)
    assert AUTO_MIN_REMAINING_MS == 60_000


def test_a_disabled_auto_keeps_the_alert_only_default():
    harness = Harness()
    deps = harness.deps(auto_enabled=False, claim_redrive=None, run_expiry=None)
    assert deps.act is invariants._no_action
    assert deps.auto_enabled is False


@pytest.mark.parametrize(
    ("body", "status", "outcome"),
    [
        ("ok", 200, "expired"),
        ("covered", 200, "covered_closed"),
        ("revoke_queued", 200, "queued"),
        ("coverage_unknown", 200, "skipped_unknown"),
        ("stale", 200, "stale"),
        ("revocation failed", 500, "failed"),
        ("status update failed", 500, "failed"),
        ("retry_scheduled", 202, "failed"),
    ],
)
def test_run_results_map_to_outcomes(body, status, outcome):
    harness = Harness(body=body, status=status)
    row = _row()
    assert auto_expire([_finding(row)], harness.deps()) == {row.request_id: f"auto={outcome}"}


def test_an_exception_is_a_failed_outcome_logged_by_class_only(caplog):
    caplog.set_level(logging.INFO)
    harness = Harness()
    harness.run_raises = RuntimeError("secret-user@example.test blew up")
    row = _row()
    assert auto_expire([_finding(row)], harness.deps()) == {row.request_id: "auto=failed"}
    assert "RuntimeError" in caplog.text
    assert "secret-user@example.test" not in caplog.text
    assert "user_email" not in caplog.text and row.user_email not in caplog.text


def test_outcome_lines_carry_no_email(caplog):
    caplog.set_level(logging.INFO)
    harness = Harness()
    row = _row()
    auto_expire([_finding(row)], harness.deps())
    line = next(r.getMessage() for r in caplog.records if "cloud_access.grant_invariant.auto" in r.getMessage())
    assert line == (
        f"cloud_access.grant_invariant.auto outcome=expired provider={row.cloud_provider} "
        f"account_id={row.account_id} request_id={row.request_id}"
    )


# Review Focus 5
@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"cloud_provider": "oci"}, "lane"),
        ({"cloud_provider": "gcp"}, "lane"),
        ({"cloud_provider": "azure-primary"}, "lane"),
        ({"cloud_provider": "azure-dev"}, "lane"),
        ({"cloud_provider": "azure-research"}, "lane"),
        ({"cloud_provider": "nonesuch"}, "unknown_provider"),
        ({"scheduler_name": None}, "no_fence"),
        ({"expires_at": None}, "no_fence"),
        ({"retire_requested_at": "2026-12-08T11:00:00+00:00"}, "retire_marker"),
        ({"grant_kind": "agent_session"}, "agent_session"),
        ({"status": "granted"}, "not_approved"),
        ({"status": "grant_pending"}, "not_approved"),
    ],
)
def test_out_of_scope_rows_are_reported_not_driven(overrides, reason):
    harness = Harness()
    row = _row(**overrides)
    assert auto_expire([_finding(row)], harness.deps()) == {row.request_id: f"auto=report_only:{reason}"}
    assert harness.calls == []


@pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws", "aws-gov"])
def test_the_four_in_scope_providers_are_driven(provider):
    harness = Harness()
    row = _row(cloud_provider=provider)
    assert auto_expire([_finding(row)], harness.deps()) == {row.request_id: "auto=expired"}
    assert harness.ran() == [row.request_id]


def test_only_d1_findings_are_considered():
    harness = Harness()
    row = _row()
    d2 = Finding("D2", row.request_id, row.cloud_provider, row.account_id, row.status, row, None)
    assert auto_expire([d2], harness.deps()) == {}
    assert harness.calls == []


# Binding carry (a): the sibling probe runs for EVERY re-drive, before anything is claimed or deleted.
def test_the_sibling_probe_precedes_the_claim_and_the_delete_for_every_row():
    harness = Harness()
    rows = [_row(f"r{i}") for i in range(3)]
    auto_expire([_finding(row) for row in rows], harness.deps())
    for row in rows:
        order = [kind for kind, rid in harness.calls if rid == row.request_id]
        assert order == ["sibling", "claim", "run"], row.request_id


def test_a_covered_finding_still_gets_the_sibling_probe():
    # D1's detect_past_expiry never looks at siblings; a covered row's re-drive closes it, so probe it too.
    harness = Harness(body="covered")
    row = _row()
    auto_expire([_finding(row, coverage="covered_by=other")], harness.deps())
    assert harness.calls[0] == ("sibling", row.request_id)


@pytest.mark.parametrize("sibling", [_row("sib"), RuntimeError("probe down")])
def test_transient_sibling_or_raising_sibling_skips_without_claim(sibling):
    harness = Harness()
    harness.sibling_for["r1"] = sibling
    row = _row("r1")
    assert auto_expire([_finding(row)], harness.deps()) == {"r1": "auto=skipped_sibling"}
    assert [kind for kind, _ in harness.calls] == ["sibling"]


# Binding carry (b)
def test_the_expiry_event_matches_the_schedule_payload_shape_and_has_no_attempt():
    from src.services.scheduler import _revocation_schedule_definition

    row = _row("shape", approved_duration_hours=4, provider_principal_id="p", provider_permission_id="ps")
    event = expiry_event_for(row)
    _, payload, _ = _revocation_schedule_definition(
        row.request_id,
        row.account_id,
        row.user_email,
        row.permission,
        row.cloud_provider,
        4,
        "arn:aws:lambda:us-east-1:1:function:f",
        "arn:aws:iam::1:role/r",
        None,
        "p",
        "ps",
    )
    assert event == {**payload, "expires_at": row.expires_at, "schedule_name": row.scheduler_name}
    assert "attempt" not in event


@pytest.mark.parametrize(
    ("approved", "requested", "expected"),
    [(3, 9, 3), (None, 9, 9), (None, None, "N/A")],
)
def test_expiry_event_duration_fallbacks(approved, requested, expected):
    row = _row(approved_duration_hours=approved, requested_duration_hours=requested)
    assert expiry_event_for(row)["duration_hours"] == expected


def test_expiry_event_snapshot_only_when_both_set_and_role_is_the_permission():
    both = expiry_event_for(_row(provider_principal_id="p", provider_permission_id="ps"))
    assert both["provider_principal_id"] == "p" and both["provider_permission_id"] == "ps"
    for only in (
        {"provider_principal_id": "p", "provider_permission_id": None},
        {"provider_principal_id": None, "provider_permission_id": "ps"},
    ):
        event = expiry_event_for(_row(**only))
        assert "provider_principal_id" not in event and "provider_permission_id" not in event
    row = _row()
    assert expiry_event_for(row)["role_name"] == row.permission


def test_every_re_drive_event_carries_no_attempt_key():
    harness = Harness()
    rows = [_row(f"r{i}") for i in range(3)]
    auto_expire([_finding(row) for row in rows], harness.deps())
    assert len(harness.events) == 3
    assert all("attempt" not in event for event in harness.events)


def test_a_sweep_re_drive_never_reaches_the_per_attempt_alert(caplog):
    """Real run_scheduled_expiry, a failing provider, the event auto_expire builds: no ladder, no alert."""
    row = _row(
        "req-secret-46",
        account_id="900000000006",
        user_email="secret-user@example.com",
        permission="DevAdministratorAccess",
    )
    row = replace(row, scheduler_name="revoke-req-secret-46")
    notify = MagicMock(return_value=True)
    holder = {}

    def run(event):
        with patch("src.app_revoke.classify_coverage", return_value=Coverage("uncovered", None)):
            result, expire, _ = _fire(
                caplog,
                origin="sweep",
                event=event,
                row=row,
                notify=notify,
                provider=_provider({"success": False, "error_code": "temporary"}),
            )
        holder["expire"] = expire
        return result

    harness = Harness()
    extras = auto_expire([_finding(row)], harness.deps(run_expiry=run))
    assert extras == {row.request_id: "auto=failed"}
    notify.assert_not_called()
    holder["expire"].assert_not_called()
    assert "cloud_access.revoke.expiry_delete_failed" not in caplog.text
    assert "cloud_access.revoke.sweep_redrive_failed" in caplog.text


# Binding carry (c)
@pytest.mark.parametrize("code", ["DeletionPending", "DeletionFailed", "DeletionStatusUnavailable"])
def test_unconfirmed_aws_deletion_is_not_a_success_and_writes_nothing(code, caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_AWS_CONFIRM_DELETION", "true")
    row = _row("req-secret-46", account_id="900000000006", permission="DevAdministratorAccess")
    row = replace(row, scheduler_name="revoke-req-secret-46")
    holder = {"expire": [], "audit": MagicMock()}

    def run(event):
        with patch("src.app_revoke.classify_coverage", return_value=Coverage("uncovered", None)):
            result, expire, _ = _fire(
                caplog,
                origin="sweep",
                event=event,
                row=row,
                audit=holder["audit"],
                provider=_provider({"success": False, "error": None, "error_code": code}),
            )
        holder["expire"].append(expire)
        return result

    harness = Harness()
    first = auto_expire([_finding(row)], harness.deps(run_expiry=run))
    assert first == {row.request_id: "auto=failed"}
    assert all(expire.call_count == 0 for expire in holder["expire"])
    # Only the failure record: no grant.expired success row.
    assert {c.args[0] for c in holder["audit"].call_args_list} <= {"grant.expire_failed"}

    # No blind loop: a second tick inside the claim interval does not re-drive it ...
    harness.now = NOW + timedelta(minutes=15)
    again = auto_expire(
        [_finding(replace(row, sweep_redrive_at=NOW.isoformat()))], harness.deps(now=harness.now, run_expiry=run)
    )
    assert again == {row.request_id: "auto=not_due"}
    assert len(holder["expire"]) == 1
    # ... and the next claim, after the interval, does.
    later = NOW + timedelta(minutes=31)
    auto_expire([_finding(replace(row, sweep_redrive_at=NOW.isoformat()))], harness.deps(now=later, run_expiry=run))
    assert len(holder["expire"]) == 2


# Binding carry (e)
def test_a_row_whose_coverage_is_unknown_is_never_re_driven():
    harness = Harness()
    row = _row()
    assert auto_expire([_finding(row, coverage="coverage_unknown")], harness.deps()) == {
        row.request_id: "auto=skipped_unknown"
    }
    assert harness.calls == []


# Review Focus 3
def test_failing_rows_rotate_and_are_not_retried_inside_the_interval():
    harness = Harness(body="revocation failed", status=500)
    rows = [_row(f"r{i}", expires_at=(OVERDUE + timedelta(minutes=i)).isoformat()) for i in range(7)]

    def tick(now):
        harness.calls.clear()
        harness.now = now
        current = [replace(row, sweep_redrive_at=harness.claimed_at.get(row.request_id)) for row in rows]
        auto_expire([_finding(row) for row in current], harness.deps(now=now))
        return [rid for kind, rid in harness.calls if kind == "run"]

    first = tick(NOW)
    assert first == ["r0", "r1", "r2", "r3", "r4"]
    second = tick(NOW + timedelta(minutes=15))
    assert second == ["r5", "r6"]
    assert not any(kind == "claim" and rid in first for kind, rid in harness.calls)
    third = tick(NOW + timedelta(minutes=31))
    assert third == ["r0", "r1", "r2", "r3", "r4"]


def test_a_lost_claim_is_not_due_and_does_not_count_toward_the_cap():
    harness = Harness()
    lost = _row("lost")
    winners = [_row(f"w{i}", expires_at=(OVERDUE + timedelta(minutes=i + 1)).isoformat()) for i in range(5)]
    original = harness.claim

    def claim(request_id, **kwargs):
        if request_id == "lost":
            harness.calls.append(("claim", request_id))
            return False
        return original(request_id, **kwargs)

    extras = auto_expire([_finding(row) for row in [lost, *winners]], harness.deps(claim_redrive=claim))
    assert extras["lost"] == "auto=not_due"
    assert harness.ran() == [f"w{i}" for i in range(5)]


def test_the_row_cap_defers_the_rest():
    harness = Harness()
    rows = [_row(f"r{i}", expires_at=(OVERDUE + timedelta(minutes=i)).isoformat()) for i in range(6)]
    extras = auto_expire([_finding(row) for row in rows], harness.deps())
    assert len(harness.ran()) == 5
    assert extras["r5"] == "auto=deferred"


def test_remaining_time_guard_defers_the_rest():
    budget = iter([900_000, 900_000, 59_999, 900_000])
    harness = Harness(remaining=lambda: next(budget))
    rows = [_row(f"r{i}", expires_at=(OVERDUE + timedelta(minutes=i)).isoformat()) for i in range(4)]
    extras = auto_expire([_finding(row) for row in rows], harness.deps())
    assert harness.ran() == ["r0", "r1"]
    assert extras["r2"] == "auto=deferred" and extras["r3"] == "auto=deferred"


def test_a_never_tried_row_precedes_a_tried_one_regardless_of_expiry():
    harness = Harness()
    tried = _row(
        "tried",
        expires_at=(OVERDUE - timedelta(days=1)).isoformat(),
        sweep_redrive_at=(NOW - timedelta(hours=2)).isoformat(),
    )
    fresh = _row("fresh", expires_at=OVERDUE.isoformat())
    auto_expire([_finding(tried), _finding(fresh)], harness.deps())
    assert harness.ran() == ["fresh", "tried"]


# Binding carry (d)
def test_a_truncated_read_re_drives_nothing_and_reports_it(caplog):
    caplog.set_level(logging.INFO)
    harness = Harness()
    row = _row(expires_at=(NOW - timedelta(days=1)).isoformat())
    deps = harness.deps(load=lambda now: LoadedRows([row], [], [], True))
    deps = replace(deps, act=lambda findings: auto_expire(findings, deps))
    report = run_sweep(deps)
    assert report.truncated is True and len(report.findings) == 1
    assert harness.calls == []
    notify_detail = deps.notify.call_args.args[0]
    assert "auto=report_only:truncated" in notify_detail


def test_an_untruncated_read_with_auto_enabled_re_drives():
    harness = Harness()
    row = _row(expires_at=(NOW - timedelta(days=1)).isoformat())
    deps = harness.deps(load=lambda now: LoadedRows([row], [], [], False))
    deps = replace(deps, act=lambda findings: auto_expire(findings, deps))
    run_sweep(deps)
    assert harness.ran() == [row.request_id]
    assert "auto=expired" in deps.notify.call_args.args[0]


def test_outcomes_reach_the_dm_detail():
    harness = Harness(body="revocation failed", status=500)
    row = _row(expires_at=(NOW - timedelta(days=1)).isoformat())
    deps = harness.deps(load=lambda now: LoadedRows([row], [], [], False))
    deps = replace(deps, act=lambda findings: auto_expire(findings, deps))
    run_sweep(deps)
    assert "auto=failed" in deps.notify.call_args.args[0]


def test_a_resolved_outcome_clears_overdue_open_but_a_failed_one_keeps_it(caplog):
    caplog.set_level(logging.INFO)
    for body, status, expect in (("ok", 200, 0), ("revocation failed", 500, 1)):
        caplog.clear()
        harness = Harness(body=body, status=status)
        row = _row(expires_at=(NOW - timedelta(days=1)).isoformat())
        deps = harness.deps(load=lambda now: LoadedRows([row], [], [], False))
        deps = replace(deps, act=lambda findings: auto_expire(findings, deps))
        run_sweep(deps)
        assert sum(invariants.OVERDUE_OPEN_EVENT in r.getMessage() for r in caplog.records) == expect


# Review Focus 1: a sweep re-drive and a late scheduled fire write once (real claim and fenced write in moto).
@pytest.fixture
def _real_row(moto_access_requests_table):
    row = replace(
        grant_row("req-race", expires_in=None, now=NOW, cloud_provider="aws"),
        expires_at=OVERDUE.replace(microsecond=0).isoformat(),
        scheduler_name="revoke-req-race",
    )
    moto_access_requests_table.put_item(Item=row.to_item())
    return row


def _drive(row, *, order, caplog):
    audit = MagicMock()
    ended = MagicMock()
    provider = _provider({"success": True})
    account = {"account_id": row.account_id, "account_name": "dev", "cloud_provider": "aws"}
    from src.services.dynamo import claim_sweep_redrive

    results = {}

    def schedule_event():
        return {
            "request_id": row.request_id,
            "account_id": row.account_id,
            "user_email": row.user_email,
            "role_name": row.permission,
            "cloud_provider": "aws",
            "duration_hours": 1,
            "schedule_name": row.scheduler_name,
            "expires_at": row.expires_at,
        }

    def run_expiry(event):
        return revoke_module.run_scheduled_expiry(event, MagicMock(), origin="sweep")

    harness = Harness()
    deps = harness.deps(claim_redrive=claim_sweep_redrive, run_expiry=run_expiry, sibling=lambda r: None)

    def sweep():
        results["sweep"] = auto_expire([_finding(row)], deps)[row.request_id]

    def late_fire():
        results["fire"] = revoke_module.lambda_handler(schedule_event(), MagicMock())

    with (
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke._get_slack_client", return_value=MagicMock()),
        patch("src.app_revoke.classify_coverage", return_value=Coverage("uncovered", None)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.core.grants.get_account", return_value=account),
        patch("src.core.audit.emit", audit),
        patch("src.app_revoke.emit_access_ended", ended),
    ):
        for step in order:
            {"sweep": sweep, "fire": late_fire}[step]()
    return results, audit, ended, provider


def _expired_calls(audit):
    return [c for c in audit.call_args_list if c.args and c.args[0] == "grant.expired"]


def test_sweep_then_a_late_scheduled_fire_write_once(_real_row, caplog):
    results, audit, ended, _ = _drive(_real_row, order=("sweep", "fire"), caplog=caplog)
    assert results["sweep"] == "auto=expired"
    assert results["fire"] == {"statusCode": 200, "body": "stale"}
    assert len(_expired_calls(audit)) == 1
    ended.assert_called_once()
    from src.services.dynamo import get_access_request

    assert get_access_request(_real_row.request_id, consistent=True).status == "expired"


def test_a_late_scheduled_fire_then_the_sweep_write_once(_real_row, caplog):
    results, audit, ended, provider = _drive(_real_row, order=("fire", "sweep"), caplog=caplog)
    assert results["fire"] == {"statusCode": 200, "body": "ok"}
    # The row is no longer approved, so the sweep's claim is lost and nothing is re-driven.
    assert results["sweep"] == "auto=not_due"
    assert len(_expired_calls(audit)) == 1
    ended.assert_called_once()
    provider.revoke_role.assert_called_once()


def test_the_non_lane_catalog_providers_are_exactly_the_four_that_are_driven():
    """The scope rule is "not a lane"; a new non-lane provider must be a deliberate decision here."""
    from src.core.provider_catalog import all_providers

    assert {e.id for e in all_providers() if e.lane is None} == {"tencent", "alicloud", "aws", "aws-gov"}
