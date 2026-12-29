"""Pure detectors for grant lifecycle invariants."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import logging
from typing import Callable, Literal, Mapping, NamedTuple

from src.models.request import AccessRequest
from src.core.grant_coverage import Coverage
from src.services.grant_reconciliation import failure_keeps_schedule
from src.core.provider_catalog import UnknownProvider, get as get_provider_entry
from src.services.dynamo import query_requests_by_status, query_requests_by_status_created_after

logger = logging.getLogger(__name__)

FINDING_EVENT = "cloud_access.grant_invariant.finding"
VIOLATION_EVENT = "cloud_access.grant_invariant.violation"
OVERDUE_OPEN_EVENT = "cloud_access.grant_invariant.overdue_open"
READ_TRUNCATED_EVENT = "cloud_access.grant_invariant.read_truncated"
AUTO_EVENT = "cloud_access.grant_invariant.auto"

GRACE = timedelta(minutes=30)
# D1 only. PR1 retries chain (EXPIRY_RETRY_DELAYS_SECONDS = (120, 600, 3600), each delay counted from the
# previous attempt): attempts land at +2, +12 and +72 min and the third exhausts at +72 min. D1 waits out that
# chain plus the 30-min margin, so it never pages a row the retries still own: 72 + 30 = 102 min.
PAST_EXPIRY_GRACE = timedelta(minutes=102)
# An approved row nobody has claimed a retry for (expiry_attempts is None) is not on the ladder: only the
# original schedule's margin applies.
NO_LADDER_GRACE = timedelta(minutes=30)
# Extras from act() that mean the row was resolved this tick, so it is not overdue-open.
RESOLVED_EXTRAS = ("auto=expired", "auto=covered_closed", "auto=stale")
D3_RESOLVED_GRACE = timedelta(minutes=5)
REALERT_AFTER = {
    "D1": timedelta(hours=24),
    "D2": timedelta(hours=24),
    "D3": timedelta(hours=24),
    "D4": None,
    "D5": timedelta(hours=24),
}
ACTIVE_STATUSES = ("approved", "granted", "finalizing", "grant_pending", "processing")
PROCESSING_LEASE = timedelta(seconds=600)
# Mirrors core.processing_lease.PROCESSING_LEASE_SECONDS (#150 moved it out of approvals); not imported here to keep
# this module's import closure lean. tests/services/test_grant_invariants_lease_mirror.py pins the two equal.
PAGE_SIZE = 100
MAX_PAGES = 50
D5_MIN_AGE = timedelta(minutes=5)
D5_WINDOW = timedelta(minutes=35)
D5_LOOKBACK = timedelta(days=9)
# Automatic re-drive (revoke.expiry_sweep_auto_revoke): bounded per tick, and each row at most once per interval.
AUTO_MAX_ROWS_PER_TICK = 5
SWEEP_REDRIVE_INTERVAL = timedelta(minutes=30)
AUTO_MIN_REMAINING_MS = 60_000


class LoadedRows(NamedTuple):
    active: list[AccessRequest]
    failed: list[AccessRequest]
    expired: list[AccessRequest]
    truncated: bool


def _read_status(status: str, *, created_after: str | None = None) -> tuple[list[AccessRequest], bool]:
    if MAX_PAGES <= 0:
        raise ValueError("MAX_PAGES must be positive")
    rows = []
    cursor = None
    for _ in range(MAX_PAGES):
        if created_after is None:
            page, cursor = query_requests_by_status(status, limit=PAGE_SIZE, start_key=cursor)
        else:
            page, cursor = query_requests_by_status_created_after(
                status, created_after, limit=PAGE_SIZE, start_key=cursor
            )
        rows.extend(page)
        if cursor is None:
            return rows, False
    if cursor is not None:
        logger.warning("%s status=%s", READ_TRUNCATED_EVENT, status)
        return rows, True


def load_rows(now: datetime) -> LoadedRows:
    active = []
    truncated = False
    for status in ACTIVE_STATUSES:
        rows, status_truncated = _read_status(status)
        active.extend(rows)
        truncated |= status_truncated
    failed, status_truncated = _read_status("failed")
    truncated |= status_truncated
    expired, status_truncated = _read_status("expired", created_after=(now - D5_LOOKBACK).isoformat())
    truncated |= status_truncated
    return LoadedRows(active, failed, expired, truncated)


def detect_expired_but_present(
    rows: list[AccessRequest],
    *,
    now: datetime,
    verify: Callable[[AccessRequest], bool | None],
    coverage: Callable[..., Coverage],
    sibling: Callable[[AccessRequest], AccessRequest | None],
) -> list[tuple[AccessRequest, Coverage]]:
    found = []
    earliest = now - D5_WINDOW
    latest = now - D5_MIN_AGE
    for row in rows:
        if not _in_scope(row) or not _aws_family(row.cloud_provider):
            continue
        resolved = _parse(row.resolved_at)
        if resolved is None or not (earliest < resolved <= latest):
            continue
        try:
            if sibling(row) is not None:
                continue
        except Exception as error:
            logger.warning(
                "cloud_access.grant_invariant.sibling_check_skipped exception_class=%s", type(error).__name__
            )
            continue
        if verify(row) is not True:
            continue
        result = coverage(
            request_id=row.request_id,
            user_email=row.user_email,
            account_id=row.account_id,
            permission=row.permission,
            cloud_provider=row.cloud_provider,
            expires_at=None,
            provider_principal_id=row.provider_principal_id,
            provider_permission_id=row.provider_permission_id,
            now=now,
        )
        if result.kind != "covered":
            found.append((row, result))
    return found


@dataclass(frozen=True)
class Finding:
    kind: Literal["D1", "D2", "D3", "D4", "D5"]
    request_id: str
    provider: str
    account_id: str
    status: str
    row: AccessRequest = field(compare=False, repr=False)
    coverage: str | None


def _aws_family(provider_id: str | None) -> bool:
    # Catalog-driven so a new AWS partition is covered without editing this file;
    # an unregistered provider is out of scope, never a reason to abort the tick.
    try:
        return get_provider_entry(provider_id).family == "aws"
    except UnknownProvider:
        return False


def _in_scope(row: AccessRequest) -> bool:
    return row.grant_kind != "agent_session" and row.cloud_provider != "github"


def _parse(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


def detect_past_expiry(rows: list[AccessRequest], *, now: datetime) -> list[AccessRequest]:
    found = []
    for row in rows:
        if not _in_scope(row) or row.status not in ACTIVE_STATUSES:
            continue
        grace = NO_LADDER_GRACE if row.status == "approved" and row.expiry_attempts is None else PAST_EXPIRY_GRACE
        expiry = _parse(row.expires_at)
        if expiry is None or expiry >= now - grace:
            continue
        if (
            row.status == "grant_pending"
            and row.grant_expiry_due_at
            and not row.reconciliation_alerted_at
            and not row.reconciliation_manual_review_at
        ):
            # Reconciliation owns this due row until it alerts or requests manual review.
            continue
        found.append(row)
    return found


def detect_missing_expiry(rows: list[AccessRequest], *, now: datetime) -> list[AccessRequest]:
    found = []
    for row in rows:
        if not _in_scope(row) or row.status not in ACTIVE_STATUSES:
            continue
        if row.status == "processing":
            started = _parse(row.processing_started_at)
            if started is None or started >= now - PROCESSING_LEASE - GRACE:
                continue
        if _parse(row.expires_at) is None or not (row.scheduler_name or row.scheduler_arn):
            found.append(row)
    return found


def detect_missing_schedule(
    rows: list[AccessRequest], *, now: datetime, schedule_exists: Callable[[str], bool | None]
) -> list[AccessRequest]:
    cutoff = now - D3_RESOLVED_GRACE
    found = []
    for row in rows:
        if not _in_scope(row) or row.status != "approved":
            continue
        expiry, resolved = _parse(row.expires_at), _parse(row.resolved_at)
        if expiry is None or expiry <= now or resolved is None or resolved >= cutoff:
            continue
        schedule_name = row.scheduler_name or f"revoke-{row.request_id}"
        if schedule_exists(schedule_name) is False:
            found.append(row)
    return found


def detect_failed_with_schedule(rows: list[AccessRequest], *, now: datetime) -> list[AccessRequest]:
    cutoff = now - GRACE
    return [
        row
        for row in rows
        if _in_scope(row)
        and row.status == "failed"
        and bool(row.scheduler_arn)
        # A lane (or a kept-schedule flag) keeps the schedule on a failed row by design; the same predicate
        # grant_reconciliation and the create path use, so the three cannot disagree.
        and not failure_keeps_schedule(row)
        and (_parse(row.expires_at) is not None and _parse(row.expires_at) < cutoff)
    ]


def due_for_alert(row: AccessRequest, kind: str, *, now: datetime) -> bool:
    if row.invariant_alerted_at is None or row.invariant_alerted_kind != kind:
        return True
    alerted_at = _parse(row.invariant_alerted_at)
    if alerted_at is None:
        return True
    interval = REALERT_AFTER[kind]
    if interval is None:
        return False
    return alerted_at < now - interval


def _no_action(findings: list["Finding"]) -> Mapping[str, str]:
    return {}


@dataclass(frozen=True)
class SweepDeps:
    """Every side effect of one tick, injected so run_sweep stays pure.

    Fields PR3 or later add must carry defaults: this order is the contract.
    """

    now: datetime
    load: Callable[[datetime], LoadedRows]
    schedule_exists: Callable[[str], bool | None]
    verify: Callable[[AccessRequest], bool | None]
    coverage: Callable[..., Coverage]
    sibling: Callable[[AccessRequest], AccessRequest | None]
    mark_alerted: Callable[..., bool]
    notify: Callable[[str], bool]
    act: Callable[[list[Finding]], Mapping[str, str]] = _no_action
    # Automatic re-drive (dark). act stays _no_action unless the caller binds auto_expire to these.
    claim_redrive: Callable[..., bool] | None = None
    run_expiry: Callable[[dict], Mapping] | None = None
    remaining_ms: Callable[[], int] = lambda: 0
    auto_enabled: bool = False


@dataclass(frozen=True)
class SweepReport:
    findings: tuple[Finding, ...]
    alerted: int
    truncated: bool
    # Not part of counts(): the handler result stays counts-only. False means the
    # kept findings' DM was not delivered; their VIOLATION lines were still logged.
    notified: bool = True

    def counts(self) -> dict:
        return {"findings": len(self.findings), "alerted": self.alerted, "truncated": self.truncated}


def _coverage_label(result: Coverage) -> str:
    if result.kind == "covered":
        return f"covered_by={result.covering.request_id}"
    if result.kind == "uncovered":
        return "uncovered"
    return "coverage_unknown"


def _claim(findings: list[Finding], claimed: set[str], kind: str, row: AccessRequest, coverage: str | None) -> None:
    # One finding per row; callers pass detectors in precedence order D1 > D2 > D3.
    if row.request_id in claimed:
        return
    claimed.add(row.request_id)
    findings.append(
        Finding(
            kind=kind,
            request_id=row.request_id,
            provider=row.cloud_provider,
            account_id=row.account_id,
            status=row.status,
            row=row,
            coverage=coverage,
        )
    )


def _detect(loaded: LoadedRows, deps: SweepDeps) -> list[Finding]:
    now = deps.now
    findings: list[Finding] = []
    claimed: set[str] = set()
    for row in detect_past_expiry(loaded.active, now=now):
        result = deps.coverage(
            request_id=row.request_id,
            user_email=row.user_email,
            account_id=row.account_id,
            permission=row.permission,
            cloud_provider=row.cloud_provider,
            expires_at=row.expires_at,
            provider_principal_id=row.provider_principal_id,
            provider_permission_id=row.provider_permission_id,
            now=now,
        )
        _claim(findings, claimed, "D1", row, _coverage_label(result))
    active = [row for row in loaded.active if row.request_id not in claimed]
    for row in detect_missing_expiry(active, now=now):
        _claim(findings, claimed, "D2", row, None)
    active = [row for row in active if row.request_id not in claimed]
    for row in detect_missing_schedule(active, now=now, schedule_exists=deps.schedule_exists):
        _claim(findings, claimed, "D3", row, None)
    for row in detect_failed_with_schedule(loaded.failed, now=now):
        _claim(findings, claimed, "D4", row, None)
    for row, result in detect_expired_but_present(
        loaded.expired,
        now=now,
        verify=deps.verify,
        coverage=deps.coverage,
        sibling=deps.sibling,
    ):
        _claim(findings, claimed, "D5", row, _coverage_label(result))
    return findings


def expiry_event_for(row: AccessRequest) -> dict:
    """The scheduled-expiry payload for a row, as ``scheduler._revocation_schedule_definition`` builds it.

    Never carries ``attempt``: that key routes a retry-ladder event, and a sweep re-drive is not one.
    """
    if isinstance(row.approved_duration_hours, int):
        duration = row.approved_duration_hours
    elif isinstance(row.requested_duration_hours, int):
        duration = row.requested_duration_hours
    else:
        duration = "N/A"
    event = {
        "request_id": row.request_id,
        "account_id": row.account_id,
        "user_email": row.user_email,
        "role_name": row.permission,
        "cloud_provider": row.cloud_provider,
        "duration_hours": duration,
        "schedule_name": row.scheduler_name,
        "expires_at": row.expires_at,
    }
    if row.provider_principal_id and row.provider_permission_id:
        event["provider_principal_id"] = row.provider_principal_id
        event["provider_permission_id"] = row.provider_permission_id
    return event


def _auto_log(outcome: str, row: AccessRequest) -> None:
    logger.info(
        "%s outcome=%s provider=%s account_id=%s request_id=%s",
        AUTO_EVENT,
        outcome,
        row.cloud_provider,
        row.account_id,
        row.request_id,
    )


def _out_of_scope_reason(finding: Finding) -> str | None:
    row = finding.row
    if row.status != "approved":
        return "not_approved"
    if row.grant_kind == "agent_session":
        return "agent_session"
    if row.retire_requested_at:
        return "retire_marker"
    try:
        entry = get_provider_entry(row.cloud_provider)
    except UnknownProvider:
        return "unknown_provider"
    # Tencent, Alicloud, AWS and AWS GovCloud are exactly the catalog's non-lane providers; every new cloud is a
    # lane (CLAUDE.md), whose revoke has its own bulkhead and bookkeeping and is never re-driven from here.
    if entry.lane is not None:
        return "lane"
    if not (row.scheduler_name and row.expires_at):
        return "no_fence"
    return None


_RUN_OUTCOMES = {
    "ok": "expired",
    "covered": "covered_closed",
    "revoke_queued": "queued",
    "coverage_unknown": "skipped_unknown",
    "stale": "stale",
}


def auto_truncated(findings: list[Finding]) -> dict[str, str]:
    """A truncated read can miss a newer covering grant, so nothing is re-driven: alarm only."""
    extras = {}
    for finding in findings:
        if finding.kind != "D1":
            continue
        extras[finding.request_id] = "auto=report_only:truncated"
        _auto_log("report_only:truncated", finding.row)
    return extras


def auto_expire(findings: list[Finding], deps: SweepDeps) -> dict[str, str]:
    """Re-drive overdue approved grants through the scheduled-expiry path (``origin="sweep"``).

    Bounded: at most AUTO_MAX_ROWS_PER_TICK claims won per tick, never-tried rows first, each row claimed at
    most once per SWEEP_REDRIVE_INTERVAL, and nothing started with under AUTO_MIN_REMAINING_MS left. The
    identical-sibling probe runs before every claim because D1 does not look at siblings.
    """
    extras: dict[str, str] = {}
    eligible: list[Finding] = []
    for finding in findings:
        if finding.kind != "D1":
            continue
        reason = _out_of_scope_reason(finding)
        if reason is not None:
            extras[finding.request_id] = f"auto=report_only:{reason}"
            _auto_log(f"report_only:{reason}", finding.row)
        elif finding.coverage == "coverage_unknown":
            # Could not look at coverage: never delete on a guess. The row stays overdue-open.
            extras[finding.request_id] = "auto=skipped_unknown"
            _auto_log("skipped_unknown", finding.row)
        else:
            eligible.append(finding)
    eligible.sort(
        key=lambda f: (f.row.sweep_redrive_at is not None, f.row.sweep_redrive_at or "", f.row.expires_at or "")
    )

    def record(finding: Finding, outcome: str) -> None:
        extras[finding.request_id] = f"auto={outcome}"
        _auto_log(outcome, finding.row)

    now = deps.now
    not_before = (now - SWEEP_REDRIVE_INTERVAL).isoformat()
    claims_won = 0
    stopped = False
    for finding in eligible:
        row = finding.row
        # Once out of budget or time the tick stays stopped, whatever the clock says on a later row.
        stopped = stopped or claims_won >= AUTO_MAX_ROWS_PER_TICK or deps.remaining_ms() < AUTO_MIN_REMAINING_MS
        if stopped:
            record(finding, "deferred")
            continue
        last = _parse(row.sweep_redrive_at)
        if last is not None and last >= now - SWEEP_REDRIVE_INTERVAL:
            # Same test the claim applies; saves the sibling probe's reads for a row that cannot be claimed.
            record(finding, "not_due")
            continue
        try:
            sibling = deps.sibling(row)
        except Exception as error:
            logger.warning("%s sibling_probe_failed exception_class=%s", AUTO_EVENT, type(error).__name__)
            record(finding, "skipped_sibling")
            continue
        if sibling is not None:
            record(finding, "skipped_sibling")
            continue
        try:
            won = deps.claim_redrive(
                row.request_id,
                schedule_name=row.scheduler_name,
                expires_at=row.expires_at,
                claimed_at=now.isoformat(),
                not_before=not_before,
            )
        except Exception as error:
            logger.error("%s claim_failed exception_class=%s", AUTO_EVENT, type(error).__name__)
            record(finding, "failed")
            continue
        if not won:
            record(finding, "not_due")
            continue
        claims_won += 1
        try:
            result = deps.run_expiry(expiry_event_for(row))
        except Exception as error:
            logger.error("%s run_failed exception_class=%s", AUTO_EVENT, type(error).__name__)
            record(finding, "failed")
            continue
        status = result.get("statusCode") if isinstance(result, Mapping) else None
        body = result.get("body") if isinstance(result, Mapping) else None
        outcome = _RUN_OUTCOMES.get(body) if status == 200 else None
        record(finding, outcome or "failed")
    return extras


def _detail_line(finding: Finding, extras: Mapping[str, str]) -> str:
    row = finding.row
    parts = [
        finding.kind,
        f"request={finding.request_id}",
        f"requester={row.user_email}",
        f"provider={finding.provider}",
        f"account={finding.account_id}",
        f"permission={row.permission}",
        f"status={finding.status}",
    ]
    if finding.coverage is not None:
        parts.append(f"coverage={finding.coverage}")
    extra = extras.get(finding.request_id)
    if extra:
        parts.append(extra)
    return " ".join(parts)


def run_sweep(deps: SweepDeps) -> SweepReport:
    """One sweep tick. Phase order is fixed: load, detect, act, finding lines, mark, violation line, DM.

    The dedupe mark is written BEFORE the DM, the inverse of notify_operators'
    notify-before-mark convention. The mark is the concurrency claim and the
    violation line is the page. A crash between mark and log loses that row's
    page for 24 h, and so does a notify that returns False; both are accepted
    and logged. The sweep never changes a row's status and never deletes.
    """
    loaded = deps.load(deps.now)
    findings = _detect(loaded, deps)
    extras = auto_truncated(findings) if deps.auto_enabled and loaded.truncated else deps.act(findings)
    for finding in findings:
        logger.warning(
            "%s kind=%s provider=%s account_id=%s request_id=%s coverage=%s",
            FINDING_EVENT,
            finding.kind,
            finding.provider,
            finding.account_id,
            finding.request_id,
            finding.coverage or "none",
        )
    for finding in findings:
        # Unalarmed-by-dedupe on purpose: this line repeats every tick while a D1 stays unresolved, so the
        # overdue-open alarm stays red. No request_id or email: identifiers go to the admin DM only.
        if finding.kind == "D1" and not extras.get(finding.request_id, "").startswith(RESOLVED_EXTRAS):
            logger.error("%s provider=%s account_id=%s", OVERDUE_OPEN_EVENT, finding.provider, finding.account_id)
    kept: list[Finding] = []
    for finding in findings:
        if not due_for_alert(finding.row, finding.kind, now=deps.now):
            continue
        won = deps.mark_alerted(
            finding.request_id,
            kind=finding.kind,
            alerted_at=deps.now.isoformat(),
            previous_at=finding.row.invariant_alerted_at,
            previous_kind=finding.row.invariant_alerted_kind,
        )
        if not won:
            continue
        logger.error(
            "%s kind=%s provider=%s account_id=%s",
            VIOLATION_EVENT,
            finding.kind,
            finding.provider,
            finding.account_id,
        )
        kept.append(finding)
    notified = True
    if kept:
        detail = "\n".join(_detail_line(finding, extras) for finding in kept)
        try:
            delivered = deps.notify(detail)
        except Exception as error:
            logger.error("cloud_access.grant_invariant.notify_raised exception_class=%s", type(error).__name__)
            delivered = False
        if not delivered:
            notified = False
            logger.error(
                "cloud_access.grant_invariant.notify_failed findings=%d request_ids=%s",
                len(kept),
                ",".join(finding.request_id for finding in kept),
            )
    logger.info(
        "cloud_access.grant_invariant.tick findings=%d alerted=%d truncated=%s",
        len(findings),
        len(kept),
        loaded.truncated,
    )
    return SweepReport(findings=tuple(findings), alerted=len(kept), truncated=loaded.truncated, notified=notified)
