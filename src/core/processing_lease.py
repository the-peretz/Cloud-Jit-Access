"""Processing-lease helpers for the approve path (stdlib only, no src imports).

Split out of ``core.approvals`` so ``grant_coverage`` and ``grant_reconciliation`` can read the lease rule
without importing ``approvals`` (which imports both).
"""

from datetime import datetime, timedelta, timezone

PROCESSING_LEASE_SECONDS = 600


def normalized_utc_timestamp(value) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return None
    return timestamp.astimezone(timezone.utc).isoformat()


def processing_lease_is_live(request, *, now: datetime | None = None) -> bool:
    """Is this ``processing`` row still owned by a live approve attempt?

    Mirrors ``claim_request_processing``'s own staleness rule
    (``processing_started_at`` older than ``PROCESSING_LEASE_SECONDS`` is
    reclaimable). An unreadable stamp counts as LIVE: every claim writes one,
    and refusing a duplicate is recoverable where a duplicate grant is not.
    """
    started = normalized_utc_timestamp(getattr(request, "processing_started_at", None))
    if started is None:
        return True
    current = now or datetime.now(timezone.utc)
    return datetime.fromisoformat(started) > current - timedelta(seconds=PROCESSING_LEASE_SECONDS)
