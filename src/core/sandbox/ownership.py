"""Who owns a pool account's Identity Center assignment (Plan 2 Task 5a, spec G3/H2).

Two access rows can name ONE assignment: the same principal and permission set on the same account, granted
under two different leases. The assignment is a single provider object, so it may be deleted only when no row
of the CURRENT lease still needs it. :func:`owns_assignment` is that rule, and it is the only copy.

A row owns the pair only while ALL of these hold:

* the lease is the account's current lease, ``active``, with an ``expires_at`` in the future;
* the row is on that account and stamped with that lease's id, and carries both provider ids;
* EITHER the row is SETTLED and its own deadline (``expires_at``, written when the grant was scheduled)
  parses and is in the future, OR it is IN_FLIGHT and started within the last 30 minutes.

An in-flight row owns the pair only for that bounded window, and never justifies a recreate (5b). A missing
or unparseable time is never an owner: guessing a zone or a default could keep access alive.

Pure functions plus one locator. The locator (:func:`pool_rows_for_account`) walks GSI partitions, which are
eventually consistent, so its rows only LOCATE candidates: every decision re-reads the row consistently.
"""

from datetime import UTC, datetime, timedelta

from src.models.request import AccessRequest
from src.services.dynamo import list_requests_by_status_newest_first

#: The grant is complete (or scheduled): the row's own ``expires_at`` is the proof of ownership.
SETTLED = frozenset({"approved", "granted", "finalizing"})
#: The grant is still being made: the assignment may exist or not, and may be gone any moment.
IN_FLIGHT = frozenset({"processing", "initializing", "grant_pending"})
IN_FLIGHT_WINDOW = timedelta(minutes=30)

#: A start time this far ahead of ``now`` is clock skew; further ahead is a corrupt value, never an owner.
_START_SKEW = timedelta(minutes=1)

PAGE_LIMIT = 100


def _parse_instant(value) -> datetime | None:
    """A timezone-aware UTC instant, or None for anything that is not one (the gate's own rule)."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _has_id(value) -> bool:
    return isinstance(value, str) and bool(value)


def _lease_is_open(lease: dict | None, now: datetime) -> bool:
    if not lease or lease.get("status") != "active" or not lease.get("lease_id"):
        return False
    expires_at = _parse_instant(lease.get("expires_at"))
    return expires_at is not None and expires_at > now


def lease_is_open(lease: dict | None, now: datetime) -> bool:
    """Whether ``lease`` is ``active`` with a future ``expires_at``: the only state in which the account is open."""
    return _lease_is_open(lease, now.astimezone(UTC))


def parse_instant(value) -> datetime | None:
    """A timezone-aware UTC instant, or None (the gate's own rule)."""
    return _parse_instant(value)


def owns_assignment(row: AccessRequest, lease: dict | None, now: datetime) -> bool:
    """Whether ``row`` justifies keeping its (principal, permission set) assignment under ``lease``."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    now = now.astimezone(UTC)
    if not _lease_is_open(lease, now):
        return False
    if row.account_id != lease.get("account_id") or row.sandbox_lease_id != lease["lease_id"]:
        return False
    if not _has_id(row.provider_principal_id) or not _has_id(row.provider_permission_id):
        return False

    if row.status in SETTLED:
        deadline = _parse_instant(row.expires_at)
        return deadline is not None and deadline > now
    if row.status in IN_FLIGHT:
        started = _parse_instant(row.grant_started_at)
        return started is not None and now - IN_FLIGHT_WINDOW <= started <= now + _START_SKEW
    return False


def _walk_pool_candidates(
    keep, *, limit: int | None = None, max_pages: int | None = None, rotate: int = 0
) -> list[AccessRequest]:
    """Every SETTLED and IN_FLIGHT row ``keep`` accepts. Each status partition is walked to a ``None`` cursor
    and nothing else ends the walk: a short or empty page proves nothing. Never a table Scan: it uses the
    ``by_status`` index, the same pattern as ``core.grants.list_active_grants``.

    ``limit`` (matched rows) and ``max_pages`` (pages per status partition) bound the walk for a caller that
    runs it every pass; both default to unbounded, which is what every ownership decision needs. ``rotate``
    starts the walk that many partitions into the (sorted) status list, wrapping, so a capped walk run every
    pass can reach the later partitions.
    """
    found: list[AccessRequest] = []
    statuses = sorted(SETTLED | IN_FLIGHT)
    offset = rotate % len(statuses)
    for status in statuses[offset:] + statuses[:offset]:
        start_key = None
        pages = 0
        while True:
            page, start_key = list_requests_by_status_newest_first(status, limit=PAGE_LIMIT, start_key=start_key)
            pages += 1
            found.extend(row for row in page if keep(row))
            if limit is not None and len(found) >= limit:
                return found[:limit]
            if start_key is None or (max_pages is not None and pages >= max_pages):
                break
    return found


def pool_rows_for_account(account_id: str) -> list[AccessRequest]:
    """Every SETTLED and IN_FLIGHT AWS row on exactly ``account_id``. Locator only.

    The match is exact (``list_active_grants`` filters by substring).
    """
    return _walk_pool_candidates(lambda row: row.account_id == account_id and row.cloud_provider == "aws")


def rows_with_retire_marker(
    account_id: str | None = None, *, limit: int | None = None, max_pages: int | None = None, rotate: int = 0
) -> list[AccessRequest]:
    """Every AWS row carrying a durable retire marker (``retire_requested_at``), for convergence (5b).

    A marker is written when a queued retire met an in-flight row, so the row may have settled since:
    both status sets are walked. ``account_id`` narrows to one account by exact match. Locator only: the
    caller re-reads a row consistently before acting (``retire.retire_marked_row`` does). ``limit``,
    ``max_pages`` and ``rotate`` bound and start the walk (see :func:`_walk_pool_candidates`); convergence passes all.
    """
    return _walk_pool_candidates(
        lambda row: (
            bool(row.retire_requested_at)
            and row.cloud_provider == "aws"
            and (account_id is None or row.account_id == account_id)
        ),
        limit=limit,
        max_pages=max_pages,
        rotate=rotate,
    )
