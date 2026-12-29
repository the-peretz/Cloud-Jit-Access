"""Read-only audit endpoint. No business logic (Global Constraints).

**Admins and the console ``audit`` console role only, deliberately.** Audit rows
key on ``actor``, not on the requester a row is *about*, so a per-user scope has
no sound definition: ``actor == me`` would hide every event an approver performed
about the caller, and ``request_id in my requests`` needs a reverse index that
does not exist. The log holds every user's activity, so a wrong scope leaks the
whole organization's history. ``_require_audit_reader`` refuses anyone else with
403 before any query runs.

**Pagination is a date fan-out.** The table's partition key is ``date`` and its
sort key is the composite ``"{iso}#{event_id}"``, so a range query is a bounded
walk over one partition per day. The cursor therefore names BOTH the date to
resume at and the intra-partition ``LastEvaluatedKey`` -- neither alone can
resume mid-partition. The key belongs to its own partition only and is never
carried into the next date's query. ``next_token`` is unsigned and
attacker-controlled, so the admin check is re-applied on every page as a
dependency; the cursor is never trusted for anything but a position.

**THE PAGINATION CONTRACT -- the same one ``routers/requests.py`` states.**

``actor``/``action``/``actor_type``/``provider`` are POST-FILTERS applied after
each partition page is read, not key conditions. A page is therefore free to
come back **empty while later pages still hold matching events**. Consequences,
both mandatory:

* **A client MUST iterate until ``next_token`` is null.** An empty ``items``
  list is NOT a terminator.
* **``next_token is None`` is the ONLY end-of-iteration signal.**

**Ordering is per-page, NOT global.** ``query_audit_events_for_date`` hardcodes
``ScanIndexForward=True`` (``src/services/dynamo.py``), so every partition read
returns that date's OLDEST rows first, and this module sorts only the rows of
the page it just built. Consecutive pages therefore interleave -- at ``limit=2``
over one busy date the sequence runs ``11:00, 10:00, 13:00, 12:00, ...``. This
is stated in the OpenAPI description so clients needing a globally ordered range
know to collect every page and sort the union themselves. Reversing the scan
would mean changing ``query_audit_events_for_date``'s signature, which is Task
1's surface and out of scope here.

**The page is never cut to ``limit``.** Sorting descending and then slicing
would discard the OLDEST rows of the page while the cursor resumes past
everything read -- those events would be unreachable forever. ``limit`` is a
per-date read budget, so a page may hold somewhat more than ``limit`` rows.

**A cursor belongs to the query that minted it.** The date range determines the
fan set and the filters determine what each page discarded, so both are
fingerprinted into the cursor and a mismatch is a 400 rather than a silently
short listing that still ends with a null token.

``source`` is deliberately NOT a query parameter. It lives inside ``details``
and is absent on scheduled expiry (``app_revoke`` emits ``grant.expired`` with
the request record possibly ``None``), so a ``source=`` filter would have to
treat absence as a non-match and would silently hide exactly those rows.
"""

import logging
from datetime import date, timedelta
from typing import Optional

from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, Query

from src.api.auth import Principal, admin_or_role_allows, require_principal
from src.api.errors import ApiError
from src.api.pagination import DEFAULT_LIMIT, MAX_LIMIT, decode_token, encode_token
from src.api.schemas import AuditListResponse, audit_event
from src.api.scopes import require_scope
from src.core.audit import ACTIONS, ACTOR_TYPES
from src.security.console_permissions import role_allows
from src.services.dynamo import query_audit_events_for_date

logger = logging.getLogger(__name__)
router = APIRouter(tags=["audit"])

_AUDIT_ROUTE = "GET /v1/audit"

# The audit table partitions by date, so a range is a fan-out. Bound it so one
# request can never turn into an unbounded number of queries.
MAX_DATE_RANGE_DAYS = 31


def _invalid_token() -> ApiError:
    """The same opaque 400 pagination.py raises. Never echo the token back."""
    return ApiError("invalid_next_token", "next_token is not valid", 400)


def _parse_date(value: str, field: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ApiError("invalid_date_range", f"{field} must be an ISO date (YYYY-MM-DD)", 422)


def _descending_dates(from_date: str, to_date: str) -> list[str]:
    start = _parse_date(from_date, "from_date")
    end = _parse_date(to_date, "to_date")
    if end < start:
        raise ApiError("invalid_date_range", "to_date must not precede from_date", 422)
    span = (end - start).days + 1
    if span > MAX_DATE_RANGE_DAYS:
        raise ApiError(
            "invalid_date_range",
            f"date range must not exceed {MAX_DATE_RANGE_DAYS} days",
            422,
        )
    return [(end - timedelta(days=offset)).isoformat() for offset in range(span)]


def _filter_fingerprint(
    from_date: str,
    to_date: str,
    actor: Optional[str],
    action: Optional[str],
    actor_type: Optional[str],
    provider: Optional[str],
) -> dict:
    """The query a cursor was minted under. Not an authorization record.

    The reader is re-checked by ``_require_audit_reader`` on every page and is
    never read from here.
    """
    return {
        "from_date": from_date,
        "to_date": to_date,
        "actor": (actor.strip().casefold() if actor else None),
        "action": action or None,
        "actor_type": actor_type or None,
        "provider": provider or None,
    }


def _decode_cursor(next_token: Optional[str], *, dates: list[str], fingerprint: dict):
    """``(resume_date, resume_key)`` from a client token, or ``(None, None)``.

    Shape-checked so a bad cursor is a clean 400 rather than a 500 from boto3,
    and range-checked so a cursor naming a date outside the requested window is
    refused instead of silently restarting the fan-out at page 1.

    ``last_key`` is OPTIONAL: a cursor may name a date with no key at all,
    meaning "resume at the beginning of this partition" -- that is what an
    exhausted date whose successor is untouched produces.
    """
    cursor = decode_token(next_token)
    if cursor is None:
        return None, None

    if cursor.get("filters") != fingerprint:
        logger.info("Rejected audit cursor minted under a different query")
        raise _invalid_token()

    resume_date = cursor.get("date")
    if not isinstance(resume_date, str) or resume_date not in dates:
        raise _invalid_token()

    resume_key = cursor.get("last_key")
    if resume_key is not None:
        # An empty dict is not a usable ExclusiveStartKey.
        if not isinstance(resume_key, dict) or not resume_key:
            raise _invalid_token()
    return resume_date, resume_key


_LIST_DESCRIPTION = """\
Query the append-only audit log over a date range. **Admins and the console
`audit` console role only** -- audit rows key on the actor, not the requester, so
there is no sound per-user scope; anyone else receives `403 not_authorized`.

`from_date` and `to_date` are both required, inclusive, and may span at most 31
days: the log is partitioned by date, so a range is a query per day.

**Ordering is newest-first WITHIN a page, not across pages.** Each date
partition is read oldest-first, and only the rows of the current page are
sorted before they are returned, so consecutive pages interleave: with
`limit=2` over one busy date you may see `11:00, 10:00` then `13:00, 12:00`.
The sequence is therefore not globally monotonic. A client that needs the whole
range in strict newest-first order must collect every page (until `next_token`
is `null`) and sort the union itself on `timestamp`.

**Pagination: iterate until `next_token` is `null`. An empty `items` list is
NOT the end of the results.**

The `actor`, `action`, `actor_type` and `provider` filters are applied after
each day's page is read from the database, so a page can legitimately come back
with `items: []` while later pages still contain matching events. Stopping on
an empty page will silently miss data.

`next_token` being `null` is the only end-of-results signal.

`limit` is a per-date read budget rather than an exact page size: a page is
never cut, so it may hold somewhat more than `limit` rows. It never holds fewer
than the query produced.

A `next_token` belongs to the query that produced it. Replaying one with a
different date range or filter set returns `400 invalid_next_token`; keep every
other query parameter identical while paginating.

There is no `source` filter: `source` lives inside `details` and is absent on
scheduled expiry, so filtering on it would hide those events entirely.
"""


def _require_audit_reader(principal: Principal = Depends(require_principal)) -> Principal:
    """The console ``audit`` console role, or the unchanged ``audit:read`` scope AND admin pair.

    A role holder never gets ``audit:read``; the role stands in for both gates on this route only.
    """
    if not role_allows(principal, _AUDIT_ROUTE):
        require_scope("audit:read")(principal)
    return admin_or_role_allows(principal, _AUDIT_ROUTE)


@router.get(
    "/v1/audit",
    response_model=AuditListResponse,
    summary="Query the audit log",
    description=_LIST_DESCRIPTION,
)
def list_audit_events(
    principal: Principal = Depends(_require_audit_reader),
    from_date: str = Query(..., pattern=r"^\d{4}-\d{2}-\d{2}$"),
    to_date: str = Query(..., pattern=r"^\d{4}-\d{2}-\d{2}$"),
    actor: Optional[str] = None,
    action: Optional[str] = None,
    actor_type: Optional[str] = None,
    provider: Optional[str] = None,
    limit: int = Query(
        DEFAULT_LIMIT,
        ge=1,
        le=MAX_LIMIT,
        description=(
            "Per-date read budget, not an exact page size. A page is never cut, "
            "so it may hold somewhat more than `limit` rows. Raising it reduces "
            "the number of empty pages but does not eliminate them -- iterate "
            "until `next_token` is null."
        ),
    ),
    next_token: Optional[str] = None,
) -> AuditListResponse:
    if action is not None and action not in ACTIONS:
        raise ApiError("invalid_filter", f"Unknown action '{action}'", 422)
    if actor_type is not None and actor_type not in ACTOR_TYPES:
        raise ApiError("invalid_filter", f"Unknown actor_type '{actor_type}'", 422)

    dates = _descending_dates(from_date, to_date)
    fingerprint = _filter_fingerprint(from_date, to_date, actor, action, actor_type, provider)
    resume_date, start_key = _decode_cursor(next_token, dates=dates, fingerprint=fingerprint)
    if resume_date is not None:
        dates = dates[dates.index(resume_date) :]

    normalized_actor = fingerprint["actor"]

    def _survives(item: dict) -> bool:
        if action is not None and item.get("action") != action:
            return False
        if actor_type is not None and item.get("actor_type") != actor_type:
            return False
        if provider is not None and item.get("provider") != provider:
            return False
        if normalized_actor is not None:
            stored = item.get("actor")
            if not isinstance(stored, str) or stored.strip().casefold() != normalized_actor:
                return False
        return True

    collected: list[dict] = []
    next_cursor = None

    for index, day in enumerate(dates):
        try:
            page, last_key = query_audit_events_for_date(day, limit=limit, start_key=start_key)
        except ClientError as error:
            # A decoded cursor is well-formed but never validated against the
            # table's key schema (see pagination.py). DynamoDB rejecting it is a
            # bad token, not a server fault.
            logger.info(
                "Rejected audit listing cursor (date=%s exception_class=%s)",
                day,
                type(error).__name__,
            )
            raise _invalid_token()
        # The cursor's key names a position inside ITS partition only; carrying
        # it into the next date's query would be a key from another partition.
        start_key = None
        collected.extend(item for item in page if _survives(item))

        if last_key is not None:
            # This partition still has rows: resume here, after this key.
            next_cursor = {"date": day, "last_key": last_key, "filters": fingerprint}
            break
        if len(collected) >= limit and index + 1 < len(dates):
            # This date is exhausted and the budget is spent; resume at the next
            # date from its beginning. No last_key -- there is nothing to resume
            # after. Note the page itself is NOT cut: every row read is returned.
            next_cursor = {"date": dates[index + 1], "filters": fingerprint}
            break

    # Newest first: dates already descend, and each partition ascends, so one
    # descending sort over the composite sort key orders the whole page.
    collected.sort(key=lambda i: str(i.get("timestamp", "")), reverse=True)
    return AuditListResponse(
        items=[audit_event(i) for i in collected],
        next_token=encode_token(next_cursor),
    )
