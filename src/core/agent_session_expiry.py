"""LIFE-7: move expired ``agent_session`` rows out of ``approved``.

Nothing else ends an agent session's row: vending checks ``expires_at`` itself, so an expired row sat in the
``approved`` partition forever and every ``approved`` walk paid for it. The 6-hourly sync calls this behind
``agent_sessions.close_expired``. A closed row is ``expired``; the write is conditional on the expiry that was read.
"""

import logging
from datetime import datetime

from src.core import audit
from src.services import dynamo

logger = logging.getLogger(__name__)

PAGE_SIZE = 100


def _expired(row, now: datetime) -> str | None:
    """The row's ``expires_at`` when it is an agent_session whose parseable, tz-aware expiry has passed."""
    if getattr(row, "grant_kind", None) != "agent_session":
        return None
    raw = getattr(row, "expires_at", None)
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed > now:
        return None
    return raw


def close_expired_agent_sessions(*, now: datetime, max_pages: int = 20, max_closes: int = 500) -> dict:
    """Walk ``approved`` oldest-first and close expired agent sessions. Never raises for one bad row.

    ``truncated`` is True when the page cap or the close cap stopped the walk with a live cursor.
    """
    scanned = closed = 0
    pages = 0
    cursor = None
    truncated = False
    while True:
        rows, cursor = dynamo.query_requests_by_status_oldest_first("approved", limit=PAGE_SIZE, start_key=cursor)
        pages += 1
        for row in rows:
            if closed >= max_closes:
                truncated = True  # an unread row remains on this page
                break
            scanned += 1
            expires_at = _expired(row, now)
            if expires_at is None:
                continue
            try:
                if not dynamo.close_expired_agent_session(
                    row.request_id, expires_at=expires_at, closed_at=now.isoformat()
                ):
                    continue
                closed += 1
                audit.emit(
                    "grant.expired",
                    audit.SYSTEM_ACTOR,
                    "system",
                    provider=row.cloud_provider,
                    request_id=row.request_id,
                    details={"grant_kind": "agent_session", "trigger": "agent_session_close"},
                )
            except Exception as error:
                logger.warning("agent_session.close_failed exception_class=%s", type(error).__name__)
        if truncated or cursor is None:
            break
        if closed >= max_closes or pages >= max_pages:
            truncated = True
            break
    return {"scanned": scanned, "closed": closed, "truncated": truncated}
