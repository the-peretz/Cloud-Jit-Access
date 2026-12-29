"""Alert-only membership drift report, lane-neutral runner (spec 5.1a, "the drift report").

Every catalog entry with a ``lane`` gets one comparison: the group members the lane lists against the live grants
the bot holds. The runner never writes to a cloud. A cloud can apply a write after the caller gave up on it, so no
lock on our side fences it; the report only tells ops about a mismatch, and ops investigate by hand.

What a group is, how its members are listed and how a row maps to a membership sits behind a per-lane
``LaneAdapter`` (``oci_drift`` is the first). Per-lane state lives in the config table under
``<provider id>_drift_report_state``; the alert is raised on two consecutive COMPLETE runs. A run is complete only
when every list and the grant query finished inside one run deadline, so a failed or partial run provides no
evidence either way: it only moves the incomplete counter.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone
from decimal import Decimal

from src.core.grant_coverage import COVERAGE_LOOKBACK
from src.core.provider_catalog import all_providers
from src.services.dynamo import get_config_value, put_config_value_if_newer
from src.services.ops_notify import notify_operators

logger = logging.getLogger(__name__)

DRIFT_ACTION = "lane_drift_report"
DRIFT_RUN_SECONDS = 25
DRIFT_CONFIRM_RUNS = 2
DRIFT_INCOMPLETE_ALERT_RUNS = 3
# Logged on every run while true (not deduped like the Slack alert) so a CloudWatch alarm stays red until it clears.
DRIFT_OPEN_EVENT = "cloud_access.lane_drift.open"
DRIFT_NOT_RUNNING_EVENT = "cloud_access.lane_drift.not_running"
#: Upper bound on pages per status; the run deadline is the real bound, this only stops a runaway loop.
DRIFT_MAX_PAGES = 10_000
MEMBER_WITHOUT_GRANT = "member_without_grant"
GRANT_WITHOUT_MEMBER = "grant_without_member"
_DM_LINE_CAP = 40


class LaneAdapter:
    """The lane-specific half of a drift comparison. A membership is ``(scope, group, user)`` strings."""

    def groups(self) -> list[tuple[str, str]]:
        """Every configured ``(scope, group)`` to list. Empty means "not configured": the run is incomplete."""
        raise NotImplementedError

    def list_members(self, scope: str, group: str, *, deadline_ms: int) -> list[str]:
        raise NotImplementedError

    def live_rows(self, *, created_after: str, deadline_ms: int) -> tuple[list, bool]:
        """The lane's live request rows and whether the walk finished (not truncated, no deadline, no read error)."""
        raise NotImplementedError

    def membership_of(self, row) -> tuple[str, str, str] | None:
        raise NotImplementedError

    def expect_member(self, row, now: datetime) -> bool:
        """True when the row is far enough along that its user MUST be listed (the lane's timing rule)."""
        raise NotImplementedError


_ADAPTERS: dict[str, LaneAdapter] = {}


def register_adapter(provider_id: str, adapter: LaneAdapter) -> None:
    _ADAPTERS[provider_id] = adapter


_RUNNERS: dict[str, Callable] = {}


def register_runner(provider_id: str, runner: Callable) -> None:
    """A lane with its own comparison replaces the adapter path: ``runner(*, client, now) -> dict``."""
    _RUNNERS[provider_id] = runner


def load_state(provider_id: str) -> dict:
    """The raw stored drift document, ``{}`` when absent."""
    stored = get_config_value(state_key(provider_id), consistent=True)
    return stored if isinstance(stored, dict) else {}


def save_state(provider_id: str, state: dict) -> bool:
    """Fenced by ``state["generation"]``; False when another writer already holds that generation or a newer one."""
    return put_config_value_if_newer(state_key(provider_id), state) is True


def lane_provider_ids() -> tuple[str, ...]:
    return tuple(entry.id for entry in all_providers() if entry.lane)


def state_key(provider_id: str) -> str:
    return f"{provider_id}_drift_report_state"


def _discrepancy_key(scope: str, group: str, user: str, direction: str) -> str:
    # DynamoDB cannot store tuples; a delimiter-joined string round-trips and sorts.
    return f"{scope}|{group}|{user}|{direction}"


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


def _collect(adapter: LaneAdapter, provider_id: str, now: datetime, deadline_ms: int) -> set[str] | None:
    """The discrepancy keys, or None when the run is incomplete (nothing may be concluded from it)."""
    try:
        groups = adapter.groups()
    except Exception as error:
        logger.error("lane_drift.groups_failed provider=%s exception_class=%s", provider_id, type(error).__name__)
        return None
    if not groups:
        logger.error("lane_drift.no_groups provider=%s", provider_id)
        return None
    listed: dict[tuple[str, str], set[str]] = {}
    for scope, group in groups:
        if _expired(deadline_ms):
            logger.error("lane_drift.deadline provider=%s stage=list", provider_id)
            return None
        try:
            ids = adapter.list_members(scope, group, deadline_ms=deadline_ms)
        except Exception as error:
            logger.error("lane_drift.list_failed provider=%s exception_class=%s", provider_id, type(error).__name__)
            return None
        if not isinstance(ids, list) or not all(isinstance(item, str) and item for item in ids):
            logger.error("lane_drift.bad_list provider=%s", provider_id)
            return None
        listed[(scope, group)] = set(ids)
    try:
        rows, rows_complete = adapter.live_rows(
            created_after=(now - COVERAGE_LOOKBACK).isoformat(), deadline_ms=deadline_ms
        )
    except Exception as error:
        logger.error("lane_drift.rows_failed provider=%s exception_class=%s", provider_id, type(error).__name__)
        return None
    if not rows_complete or _expired(deadline_ms):
        logger.error("lane_drift.deadline provider=%s stage=query", provider_id)
        return None

    live: set[tuple[str, str, str]] = set()
    expected: set[tuple[str, str, str]] = set()
    for row in rows:
        membership = adapter.membership_of(row)
        expires_at = _parse(getattr(row, "expires_at", None))
        if membership is None or expires_at is None or expires_at <= now:
            continue
        live.add(membership)
        if adapter.expect_member(row, now):
            expected.add(membership)

    found: set[str] = set()
    for (scope, group), members in listed.items():
        for user in members:
            if (scope, group, user) not in live:
                found.add(_discrepancy_key(scope, group, user, MEMBER_WITHOUT_GRANT))
    for scope, group, user in expected:
        if (scope, group) in listed and user not in listed[(scope, group)]:
            found.add(_discrepancy_key(scope, group, user, GRANT_WITHOUT_MEMBER))
    return found


def _count(value) -> int | None:
    """A stored counter: DynamoDB hands numbers back as ``Decimal``. Bool and non-integral values are garbage."""
    if isinstance(value, bool) or not isinstance(value, (int, Decimal)):
        return None
    if isinstance(value, Decimal) and value != value.to_integral_value():
        return None
    return int(value)


def _read_state(provider_id: str) -> dict:
    fresh = {
        "generation": 0,
        "discrepancies": [],
        "alerted": [],
        "incomplete_runs": 0,
        "not_running_alerted": False,
    }
    stored = get_config_value(state_key(provider_id), consistent=True)
    if stored is None:
        return fresh
    generation = _count(stored.get("generation")) if isinstance(stored, dict) else None
    incomplete = _count(stored.get("incomplete_runs")) if isinstance(stored, dict) else None
    if generation is None or incomplete is None:
        # Unreadable state restarts the confirmation count; the fence then refuses the write, which is logged.
        logger.error("lane_drift.state_unreadable provider=%s", provider_id)
        return fresh
    return {
        "generation": generation,
        "discrepancies": [k for k in stored.get("discrepancies") or [] if isinstance(k, str)],
        "alerted": [k for k in stored.get("alerted") or [] if isinstance(k, str)],
        "incomplete_runs": incomplete,
        "not_running_alerted": stored.get("not_running_alerted") is True,
    }


def _alert(client, provider_id: str, reason: str, headline: str, lines: list[str]) -> bool:
    """True only when the notification was delivered."""
    shown = lines[:_DM_LINE_CAP]
    more = len(lines) - len(shown)
    detail = f"{headline} Lane: {provider_id}.\n" + "\n".join(shown)
    if more > 0:
        detail += f"\n... and {more} more"
    try:
        delivered = notify_operators(client, reason=reason, detail=detail) is True
    except Exception as error:
        logger.error(
            "lane_drift.alert_failed provider=%s reason=%s exception_class=%s",
            provider_id,
            reason,
            type(error).__name__,
        )
        return False
    if not delivered:
        logger.warning("lane_drift.alert_undelivered provider=%s reason=%s", provider_id, reason)
    return delivered


def _record_delivery(provider_id: str, state: dict, **changes) -> None:
    """Second fenced write, after a delivered alert. A refused or failed write only means a re-send next run."""
    try:
        if not put_config_value_if_newer(
            state_key(provider_id), {**state, **changes, "generation": state["generation"] + 1}
        ):
            logger.warning("lane_drift.delivered_write_refused provider=%s", provider_id)
    except Exception as error:
        logger.error(
            "lane_drift.delivered_write_failed provider=%s exception_class=%s", provider_id, type(error).__name__
        )


def run_drift_report(*, client, now: datetime, provider_id: str) -> dict:
    """One drift comparison for one lane. Never sends a lane write; see the module docstring."""
    adapter = _ADAPTERS.get(provider_id)
    if provider_id not in lane_provider_ids():
        raise ValueError(f"{provider_id} is not a lane provider")
    runner = _RUNNERS.get(provider_id)
    if runner is not None:
        result = runner(client=client, now=now)
    else:
        result = _run_adapter(client=client, now=now, provider_id=provider_id, adapter=adapter)
    if result.get("open", 0) > 0:
        logger.warning("%s provider=%s count=%d", DRIFT_OPEN_EVENT, provider_id, result["open"])
    if result.get("not_running"):
        log_not_running(provider_id)
    return result


def log_not_running(provider_id: str) -> None:
    """Fixed text only: this token feeds an alarm that must stay red when a run fails before it can report."""
    logger.warning("%s provider=%s", DRIFT_NOT_RUNNING_EVENT, provider_id)


def run_with_adapter(*, client, now: datetime, provider_id: str, adapter: LaneAdapter | None) -> dict:
    result = {
        "provider": provider_id,
        "complete": False,
        "found": [],
        "resolved": [],
        "incomplete_runs": 0,
        "open": 0,
        "not_running": False,
    }
    if adapter is None:
        logger.error("lane_drift.no_adapter provider=%s", provider_id)
        result["not_running"] = True
        return result

    deadline_ms = int(now.timestamp() * 1000) + DRIFT_RUN_SECONDS * 1000
    current = _collect(adapter, provider_id, now, deadline_ms)
    try:
        previous = _read_state(provider_id)
    except Exception as error:
        logger.error("lane_drift.state_read_failed provider=%s exception_class=%s", provider_id, type(error).__name__)
        result["not_running"] = True
        return result

    state = {
        "generation": previous["generation"] + 1,
        "discrepancies": previous["discrepancies"],
        "alerted": previous["alerted"],
        "incomplete_runs": previous["incomplete_runs"] + 1,
        "not_running_alerted": previous["not_running_alerted"],
        "updated_at": now.isoformat(),
    }
    found: list[str] = []
    resolved: list[str] = []
    if current is not None:
        alerted = set(previous["alerted"])
        found = sorted((current & set(previous["discrepancies"])) - alerted)
        resolved = sorted(alerted - current)
        state["discrepancies"] = sorted(current)
        # Newly found keys join ``alerted`` only after their alert was delivered (second write below).
        state["alerted"] = sorted(alerted & current)
        state["incomplete_runs"] = 0
        state["not_running_alerted"] = False

    # The fence write comes first: a refused write means another run owns this generation, so nothing is sent.
    try:
        written = put_config_value_if_newer(state_key(provider_id), state)
    except Exception as error:
        logger.error("lane_drift.state_write_failed provider=%s exception_class=%s", provider_id, type(error).__name__)
        result["not_running"] = True
        return result
    if not written:
        logger.warning("lane_drift.state_write_refused provider=%s", provider_id)
        result["not_running"] = True
        return result

    result.update(complete=current is not None, incomplete_runs=state["incomplete_runs"])
    if current is None:
        result["not_running"] = state["incomplete_runs"] >= DRIFT_INCOMPLETE_ALERT_RUNS
        # Fires on every incomplete run from the threshold until a delivery is recorded, so one Slack outage cannot
        # swallow the only report that the drift check itself is down.
        if (
            state["incomplete_runs"] >= DRIFT_INCOMPLETE_ALERT_RUNS
            and not state["not_running_alerted"]
            and _alert(
                client,
                provider_id,
                "lane_drift_not_running",
                f"The drift report has not completed {DRIFT_INCOMPLETE_ALERT_RUNS} runs in a row.",
                [],
            )
        ):
            _record_delivery(provider_id, state, not_running_alerted=True)
        return result

    result.update(found=found, resolved=resolved, open=len(current & set(previous["discrepancies"])))
    if found and _alert(
        client,
        provider_id,
        "lane_drift_found",
        "Group membership does not match the bot's grants (scope|group|user|direction):",
        found,
    ):
        _record_delivery(provider_id, state, alerted=sorted(set(state["alerted"]) | set(found)))
    if resolved:
        _alert(
            client,
            provider_id,
            "lane_drift_resolved",
            "These mismatches are no longer seen (scope|group|user|direction):",
            resolved,
        )
    return result


_run_adapter = run_with_adapter


def run_all_lanes(*, client, now: datetime) -> list[dict]:
    """Every catalog lane in turn; one lane's failure never blocks another's report."""
    results = []
    for provider_id in lane_provider_ids():
        try:
            results.append(run_drift_report(client=client, now=now, provider_id=provider_id))
        except Exception as error:
            logger.error("lane_drift.run_failed provider=%s exception_class=%s", provider_id, type(error).__name__)
            results.append(
                {
                    "provider": provider_id,
                    "complete": False,
                    "found": [],
                    "resolved": [],
                    "incomplete_runs": 0,
                    "open": 0,
                    "not_running": True,
                }
            )
            log_not_running(provider_id)
    return results
