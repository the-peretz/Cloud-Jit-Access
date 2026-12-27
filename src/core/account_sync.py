"""Manual cloud-account sync: trigger, cooldown and per-provider status.

Transport-agnostic. The revoke Lambda runs the sync itself (src/app_revoke.py);
this module queues it asynchronously and reads back the audit rows the sync
writes. It must not import src.services.sync or src.services.providers.
"""

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Optional

import boto3

from src.core import audit, provider_catalog
from src.core.errors import SyncCooldown, Transient
from src.services.dynamo import query_audit_events_for_date

logger = logging.getLogger(__name__)

ACCOUNT_SYNC_COOLDOWN_SECONDS: int = 300
ACCOUNT_SYNC_STATUS_LOOKBACK_HOURS: int = 24
ACCOUNT_SYNC_MAX_PAGES: int = 20
SYNC_REQUESTED_ACTION = "sync.requested"

_SYNC_RESULT_ACTIONS = frozenset({"sync.completed", "sync.failed"})
_SYNC_ACTIONS = _SYNC_RESULT_ACTIONS | {SYNC_REQUESTED_ACTION}
_PAGE_LIMIT = 200


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def enqueue_account_sync() -> None:
    function_name = os.environ.get("REVOKE_LAMBDA_NAME")
    if not function_name or not function_name.strip():
        raise RuntimeError("Revoke Lambda function name is unavailable")

    response = boto3.client("lambda").invoke(
        FunctionName=function_name,
        Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live"),
        InvocationType="Event",
        Payload=json.dumps({"action": "sync_accounts", "trigger": "manual"}).encode("utf-8"),
    )
    if response.get("StatusCode") != 202:
        raise RuntimeError(f"account sync invoke not accepted: StatusCode={response.get('StatusCode')}")
    logger.info("Queued manual account sync")


def _parse_event_time(value) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    # The audit writer always emits UTC; a naive value is read as UTC rather than dropped.
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _recent_sync_rows(now: datetime, since: datetime) -> tuple[list[dict], bool]:
    """Sync-related audit rows from ``since`` to ``now``, paged across UTC partitions.

    Returns ``(rows, truncated)``. The page cap is shared across every partition
    read, so a pathological partition cannot make a request read unboundedly;
    ``truncated`` is True when the cap stopped the read before it was exhausted.
    """
    rows: list[dict] = []
    pages = 0
    day = now.date()
    while day >= since.date():
        start_key = None
        while True:
            if pages >= ACCOUNT_SYNC_MAX_PAGES:
                logger.warning(
                    "Account sync audit read stopped at the page cap (pages=%d)",
                    pages,
                )
                return rows, True
            items, start_key = query_audit_events_for_date(
                day.isoformat(),
                start_ts=since.isoformat(),
                limit=_PAGE_LIMIT,
                start_key=start_key,
                newest_first=True,
            )
            pages += 1
            rows.extend(item for item in items if isinstance(item, dict) and item.get("action") in _SYNC_ACTIONS)
            if start_key is None:
                break
        day -= timedelta(days=1)
    return rows, False


def _latest_requested(rows: list[dict]) -> tuple[Optional[dict], Optional[datetime]]:
    """The ``sync.requested`` row with the greatest ``event_time``, never row order."""
    best_row, best_at = None, None
    for row in rows:
        if row.get("action") != SYNC_REQUESTED_ACTION:
            continue
        at = _parse_event_time(row.get("event_time"))
        if at is None:
            continue
        if best_at is None or at > best_at:
            best_row, best_at = row, at
    return best_row, best_at


def request_account_sync(*, actor: str, actor_type: str) -> dict:
    now = _utc_now()
    cooldown = timedelta(seconds=ACCOUNT_SYNC_COOLDOWN_SECONDS)
    try:
        rows, truncated = _recent_sync_rows(now, now - cooldown)
    except Exception as error:
        logger.error(
            "Could not read the audit log for the account sync cooldown (exception_class=%s)",
            type(error).__name__,
        )
        raise Transient("Could not read the account sync cooldown", reason_code="audit_read_failed") from error
    # A capped read may have hidden a sync.requested row, so the cooldown cannot be proven to have passed.
    if truncated:
        logger.error(
            "Account sync cooldown read hit the page cap (ACCOUNT_SYNC_MAX_PAGES=%d); refusing to invoke",
            ACCOUNT_SYNC_MAX_PAGES,
        )
        raise Transient("Could not read the account sync cooldown", reason_code="audit_read_failed")

    _, last_at = _latest_requested(rows)
    if last_at is not None and last_at + cooldown > now:
        cooldown_until = (last_at + cooldown).isoformat()
        raise SyncCooldown(
            f"An account sync was requested recently; try again after {cooldown_until}",
            cooldown_until=cooldown_until,
        )

    # Enqueue before audit: a row that claims a sync was requested must mean the
    # invoke was accepted, otherwise the cooldown would block a retry that never ran.
    try:
        enqueue_account_sync()
    except Exception as error:
        logger.error(
            "Could not queue the manual account sync (exception_class=%s, error_code=%s)",
            type(error).__name__,
            getattr(error, "response", {}).get("Error", {}).get("Code"),
        )
        raise Transient("Could not queue the account sync", reason_code="sync_enqueue_failed") from error

    if audit.emit(SYNC_REQUESTED_ACTION, actor, actor_type, details={"trigger": "manual"}) is None:
        logger.error("sync.requested audit row was not written; the cooldown will not see this request")

    return {
        "status": "queued",
        "requested_at": now.isoformat(),
        "cooldown_until": (now + cooldown).isoformat(),
    }


def _display_name(provider_id: str) -> str:
    try:
        return provider_catalog.get(provider_id).display_name
    except Exception:
        return provider_id


def _plain(value):
    """DynamoDB returns Decimal; the console and JSON need int or float."""
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def account_sync_status() -> dict:
    now = _utc_now()
    cooldown = timedelta(seconds=ACCOUNT_SYNC_COOLDOWN_SECONDS)
    try:
        rows, _ = _recent_sync_rows(now, now - timedelta(hours=ACCOUNT_SYNC_STATUS_LOOKBACK_HOURS))
    except Exception as error:
        logger.error(
            "Could not read the audit log for the account sync status (exception_class=%s)",
            type(error).__name__,
        )
        raise Transient("Could not read the account sync status", reason_code="audit_read_failed") from error

    requested_row, requested_at = _latest_requested(rows)
    last_requested = None
    cooldown_until = None
    if requested_row is not None and requested_at is not None:
        last_requested = {"at": requested_row["event_time"], "by": requested_row.get("actor")}
        until = requested_at + cooldown
        if until > now:
            cooldown_until = until.isoformat()

    latest: dict[str, tuple[datetime, dict]] = {}
    for row in rows:
        if row.get("action") not in _SYNC_RESULT_ACTIONS:
            continue
        provider = row.get("provider")
        if not isinstance(provider, str) or not provider:
            continue
        at = _parse_event_time(row.get("event_time"))
        if at is None:
            continue
        current = latest.get(provider)
        if current is None or at > current[0]:
            latest[provider] = (at, row)

    providers = []
    for provider_id in sorted(latest):
        _, row = latest[provider_id]
        providers.append(
            {
                "provider": provider_id,
                "display_name": _display_name(provider_id),
                "status": "completed" if row["action"] == "sync.completed" else "failed",
                "at": row["event_time"],
                "details": _plain(row.get("details") or {}),
            }
        )

    return {
        "last_requested": last_requested,
        "cooldown_until": cooldown_until,
        "providers": providers,
    }
