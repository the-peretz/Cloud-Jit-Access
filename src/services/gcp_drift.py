"""Google Cloud's alert-only drift report (GCP plan Task 11, spec 5.5).

Every run reads the access list of each project that has a live bot grant, or one that ended inside the look-back, and
compares it with the bot's request rows. It never writes to Google. Three directions are reported:

* ``grant_without_binding``: a confirmed live grant whose tagged binding is not in the list;
* ``binding_without_grant``: a ``cab-jit <request id>`` binding with no live grant behind it (the row ended, or never
  existed, or belongs to another project);
* ``binding_not_as_written``: the tagged binding exists but its role, member or expiry is not what the bot wrote.

Untagged access is never reported. A discrepancy alerts only when the previous SUCCESSFUL read of the same project
also showed it, so a failed read is evidence of nothing. Keys are ``<project>|<request id or title>|<direction>`` and
carry no member or email. Entries are never logged at INFO or above.

State lives under ``lane_drift.state_key("gcp")``: per project ``last_ok`` / ``first_seen`` / ``seen`` / ``alerted``,
plus ``empty_runs`` and ``not_running_alerted``. A project that still has an alerted key stays in scope after its grants
age out, so its resolution is observed.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timedelta, timezone

from src.core.gcp import BINDING_TITLE_PREFIX, is_request_id
from src.core.grant_coverage import COVERAGE_LOOKBACK
from src.core.lanes import LANE_LIVE_STATUSES, lane_alert_names, lane_timing
from src.services import lane_cleanup, lane_drift
from src.services.dynamo import get_access_request, query_requests_by_status_created_after
from src.services.gcp_end import entry_matches_row
from src.services.ops_notify import notify_operators
from src.services.providers import get_provider

logger = logging.getLogger(__name__)

PROVIDER_ID = "gcp"
LOOKBACK = timedelta(days=7)
ENDED_STATUSES = ("revoked", "expired")
NOT_RUNNING_AFTER = timedelta(minutes=30)
EMPTY_RUNS_ALERT = 3
GRANT_WITHOUT_BINDING = "grant_without_binding"
BINDING_WITHOUT_GRANT = "binding_without_grant"
BINDING_NOT_AS_WRITTEN = "binding_not_as_written"

#: Rows past these statuses have a confirmed add; processing and grant_pending are still being decided.
_CONFIRMED_STATUSES = frozenset({"granted", "finalizing", "approved"})
_DM_LINE_CAP = 40
_UNSAFE = re.compile(r"[^A-Za-z0-9 _.\-]")


def _expired(deadline_ms: int) -> bool:
    return time.time() * 1000 >= deadline_ms


def _parse(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _title_ident(title: str) -> str:
    return _UNSAFE.sub("?", title)[:64]


def _ended_rows(created_after: str, deadline_ms: int) -> tuple[list, bool]:
    rows: list = []
    for status in ENDED_STATUSES:
        start_key = None
        for _ in range(lane_drift.DRIFT_MAX_PAGES):
            if _expired(deadline_ms):
                return rows, False
            try:
                page, start_key = query_requests_by_status_created_after(
                    status, created_after, limit=100, start_key=start_key
                )
            except Exception as error:
                logger.error("gcp_drift.ended_walk_failed exception_class=%s", type(error).__name__)
                return rows, False
            rows.extend(row for row in page if row.cloud_provider == PROVIDER_ID)
            if start_key is None:
                break
        else:
            return rows, False
    return rows, True


def _expects_binding(row, now: datetime) -> bool:
    confirmed = _parse(getattr(row, "lane_add_confirmed_at", None))
    expires_at = _parse(getattr(row, "expires_at", None))
    return (
        row.status in _CONFIRMED_STATUSES
        and not getattr(row, "lane_end_requested_at", None)
        and confirmed is not None
        and (now - confirmed).total_seconds() >= lane_timing(PROVIDER_ID).confirmed_grant_min_age_seconds
        and expires_at is not None
        and expires_at > now
    )


def _discrepancies(project: str, entries: list, rows: dict[str, object], now: datetime) -> set[str]:
    """The discrepancy keys of one project's list. Raises on a failed row lookup: the project then counts as unread."""
    found: set[str] = set()
    tagged_ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        title = entry.get("title")
        if not isinstance(title, str) or not title.startswith(BINDING_TITLE_PREFIX):
            continue
        tagged_id = title[len(BINDING_TITLE_PREFIX) :]
        if not is_request_id(tagged_id):
            found.add(f"{project}|{_title_ident(title)}|{BINDING_WITHOUT_GRANT}")
            continue
        tagged_ids.add(tagged_id)
        row = rows.get(tagged_id)
        if row is None:
            row = get_access_request(tagged_id, consistent=True)
        if (
            row is None
            or getattr(row, "cloud_provider", None) != PROVIDER_ID
            or getattr(row, "account_id", None) != project
            or getattr(row, "status", None) not in LANE_LIVE_STATUSES
        ):
            found.add(f"{project}|{tagged_id}|{BINDING_WITHOUT_GRANT}")
        elif getattr(row, "lane_end_requested_at", None):
            continue  # the removal is already in flight
        elif not entry_matches_row(entry, row):
            found.add(f"{project}|{tagged_id}|{BINDING_NOT_AS_WRITTEN}")
    for request_id, row in rows.items():
        if request_id not in tagged_ids and _expects_binding(row, now):
            found.add(f"{project}|{request_id}|{GRANT_WITHOUT_BINDING}")
    return found


def _strings(value) -> set[str]:
    return {item for item in value or [] if isinstance(item, str)} if isinstance(value, list) else set()


def _previous(stored: dict) -> dict:
    projects = {}
    raw = stored.get("projects")
    for project, body in (raw if isinstance(raw, dict) else {}).items():
        if isinstance(body, dict):
            projects[project] = {
                "last_ok": _parse(body.get("last_ok")),
                "first_seen": _parse(body.get("first_seen")),
                "seen": _strings(body.get("seen")),
                "alerted": _strings(body.get("alerted")),
            }
    empty = lane_drift._count(stored.get("empty_runs"))
    return {
        "generation": lane_drift._count(stored.get("generation")) or 0,
        "projects": projects,
        "empty_runs": empty or 0,
        "not_running_alerted": stored.get("not_running_alerted") is True,
    }


def _document(generation: int, projects: dict, empty_runs: int, not_running_alerted: bool, now: datetime) -> dict:
    return {
        "generation": generation,
        "projects": {
            name: {
                "last_ok": body["last_ok"].isoformat() if body["last_ok"] else None,
                "first_seen": body["first_seen"].isoformat() if body["first_seen"] else None,
                "seen": sorted(body["seen"]),
                "alerted": sorted(body["alerted"]),
            }
            for name, body in sorted(projects.items())
        },
        "empty_runs": empty_runs,
        "not_running_alerted": not_running_alerted,
        "updated_at": now.isoformat(),
    }


def _send(client, reason: str, headline: str, lines: list[str]) -> bool:
    shown = lines[:_DM_LINE_CAP]
    detail = f"{headline} Lane: {PROVIDER_ID}.\n" + "\n".join(shown)
    if len(lines) > len(shown):
        detail += f"\n... and {len(lines) - len(shown)} more"
    try:
        delivered = notify_operators(client, reason=reason, detail=detail, lane_names=lane_alert_names(PROVIDER_ID))
    except Exception as error:
        logger.error("gcp_drift.alert_failed reason=%s exception_class=%s", reason, type(error).__name__)
        return False
    if delivered is not True:
        logger.warning("gcp_drift.alert_undelivered reason=%s", reason)
    return delivered is True


def run(*, client, now: datetime) -> dict:
    """One drift comparison. Never sends a write to Google."""
    result = {
        "provider": PROVIDER_ID,
        "complete": False,
        "read": 0,
        "found": 0,
        "resolved": 0,
        "open": 0,
        "not_running": False,
        "budget_exhausted": False,
    }
    deadline_ms = int(time.time() * 1000) + lane_drift.DRIFT_RUN_SECONDS * 1000
    try:
        previous = _previous(lane_drift.load_state(PROVIDER_ID))
    except Exception as error:
        logger.error("gcp_drift.state_read_failed exception_class=%s", type(error).__name__)
        return {**result, "not_running": True}

    try:
        live_rows, live_ok = lane_cleanup.iter_lane_live_rows(
            PROVIDER_ID,
            created_after=(now - COVERAGE_LOOKBACK).isoformat(),
            max_pages=lane_drift.DRIFT_MAX_PAGES,
            deadline_ms=deadline_ms,
        )
        ended_rows, ended_ok = _ended_rows((now - LOOKBACK).isoformat(), deadline_ms)
    except Exception as error:
        logger.error("gcp_drift.rows_failed exception_class=%s", type(error).__name__)
        return {**result, "not_running": True}
    walk_ok = live_ok and ended_ok

    by_project: dict[str, dict[str, object]] = {}
    for row in [*live_rows, *ended_rows]:
        if row.account_id:
            by_project.setdefault(row.account_id, {})[row.request_id] = row
    if walk_ok:
        scope = set(by_project) | {name for name, body in previous["projects"].items() if body["alerted"]}
    else:
        # A cut-short walk is evidence of nothing: every stored project keeps its state exactly as it was.
        scope = set(previous["projects"])

    projects: dict[str, dict] = {}
    for name in scope:
        old = previous["projects"].get(name) or {}
        projects[name] = {
            "last_ok": old.get("last_ok"),
            "first_seen": old.get("first_seen") or now,
            "seen": old.get("seen", set()),
            "alerted": old.get("alerted", set()),
        }

    order = (
        []
        if not walk_ok
        else sorted(scope, key=lambda n: (projects[n]["last_ok"] or datetime.min.replace(tzinfo=timezone.utc), n))
    )
    found: set[str] = set()
    resolved: set[str] = set()
    read = 0
    attempted = 0
    try:
        provider = get_provider(PROVIDER_ID) if order else None
    except Exception as error:
        logger.error("gcp_drift.provider_failed exception_class=%s", type(error).__name__)
        order = []
    for name in order:
        if _expired(deadline_ms):
            break
        attempted += 1
        try:
            entries = provider.list_entries(name, deadline_ms=deadline_ms)
            if not isinstance(entries, list):
                raise TypeError("entries is not a list")
            keys = _discrepancies(name, entries, by_project.get(name, {}), now)
        except Exception as error:
            logger.error("gcp_drift.read_failed project=%s exception_class=%s", name, type(error).__name__)
            continue
        body = projects[name]
        found |= (keys & body["seen"]) - body["alerted"]
        resolved |= body["alerted"] - keys
        body["alerted"] = body["alerted"] & keys
        body["seen"] = keys
        body["last_ok"] = now
        read += 1

    stale = any(now - (body["last_ok"] or body["first_seen"]) >= NOT_RUNNING_AFTER for body in projects.values())
    empty_runs = previous["empty_runs"] + 1 if read == 0 and (scope or not walk_ok) else 0
    not_running = stale or empty_runs >= EMPTY_RUNS_ALERT
    not_running_alerted = previous["not_running_alerted"] and not_running
    complete = walk_ok and read == len(scope)
    budget_exhausted = walk_ok and attempted < len(order)
    stalest_age_s = max(
        (int((now - (body["last_ok"] or body["first_seen"])).total_seconds()) for body in projects.values()),
        default=0,
    )
    logger.info(
        "gcp_drift.coverage scope=%d read=%d attempted=%d budget_exhausted=%s stalest_age_s=%d",
        len(scope),
        read,
        attempted,
        "true" if budget_exhausted else "false",
        stalest_age_s,
    )
    open_keys = set(found)
    for body in projects.values():
        open_keys |= body["alerted"]
    result.update(
        complete=complete,
        read=read,
        found=len(found),
        resolved=len(resolved),
        open=len(open_keys),
        not_running=not_running,
        budget_exhausted=budget_exhausted,
    )

    generation = previous["generation"] + 1
    try:
        written = lane_drift.save_state(
            PROVIDER_ID, _document(generation, projects, empty_runs, not_running_alerted, now)
        )
    except Exception as error:
        logger.error("gcp_drift.state_write_failed exception_class=%s", type(error).__name__)
        return {
            **result,
            "complete": False,
            "found": 0,
            "resolved": 0,
            "open": 0,
            "not_running": True,
            "budget_exhausted": False,
        }
    if not written:
        logger.warning("gcp_drift.state_write_refused")
        return {
            **result,
            "complete": False,
            "found": 0,
            "resolved": 0,
            "open": 0,
            "not_running": True,
            "budget_exhausted": False,
        }

    delivered_found = bool(found) and _send(
        client,
        "lane_drift_found",
        "Project access lists do not match the bot's grants (project, request id or title, direction):",
        sorted(found),
    )
    if resolved:
        _send(
            client,
            "lane_drift_resolved",
            "These mismatches are no longer seen (project, request id or title, direction):",
            sorted(resolved),
        )
    delivered_not_running = (
        not_running
        and not not_running_alerted
        and _send(client, "lane_drift_not_running", "The drift report is not reading the projects it should.", [])
    )
    if delivered_found or delivered_not_running:
        if delivered_found:
            for body in projects.values():
                body["alerted"] |= found & body["seen"]
        try:
            if not lane_drift.save_state(
                PROVIDER_ID,
                _document(generation + 1, projects, empty_runs, not_running_alerted or delivered_not_running, now),
            ):
                logger.warning("gcp_drift.delivered_write_refused")
        except Exception as error:
            logger.error("gcp_drift.delivered_write_failed exception_class=%s", type(error).__name__)
    return result


lane_drift.register_runner(PROVIDER_ID, run)
