"""Read-only access-request endpoints. No business logic (Global Constraints).

Route bodies are: authorize -> call a dynamo reader -> serialize -> return.

**Authorization is applied in this module, on every page.** There is exactly one
index behind the listing (``by_status``); a caller's scope is a post-filter over
each queried page, never a property of the cursor. ``src/api/pagination.py``
tokens are UNSIGNED and attacker-controlled, so a forged or replayed
``next_token`` can at most name a page -- it can never name a scope. Every
branch below recomputes the scope from ``principal``.

Pagination is lossless: a page returns every row its queries produced, and the
cursor is built only from real ``LastEvaluatedKey``s. That makes ``limit`` a
per-status query budget rather than an exact page size -- see ``list_requests``.

**THE PAGINATION CONTRACT -- read this before copying the pattern.**

Authorization scoping is a POST-FILTER applied after each page is queried, not
a key condition. A page is therefore free to come back **empty while later
pages still hold the caller's rows**: DynamoDB returned a page, and none of it
survived the caller's scope. The sparser a caller's share of the table, the
more empty pages they see -- a user owning 1 row in an 81-row table has been
observed getting **5 consecutive empty pages, each with a non-null
next_token**, before their row appeared.

Consequences, both mandatory:

* **A client MUST iterate until ``next_token`` is null.** An empty ``items``
  list is NOT a terminator. A client that stops on the first empty page
  silently drops rows -- and it will look like it worked, because losslessness
  guarantees the rows are still reachable, just not yet delivered.
* **``next_token is None`` is the ONLY end-of-iteration signal.** It is emitted
  only when every queried status is exhausted.

Any endpoint copying this pattern inherits the same contract and must restate
it in its OpenAPI ``description`` so clients see it too. The behavior is pinned
by ``test_empty_page_with_a_token_is_normal_and_must_not_end_iteration``.
"""

import logging
from datetime import date, timedelta
from typing import Literal, Optional

from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, Query

from src.api.auth import is_admin_or_role
from src.api.deps import CurrentPrincipal
from src.api.errors import ApiError
from src.api.pagination import DEFAULT_LIMIT, MAX_LIMIT, decode_token, encode_token
from src.api.schemas import (
    RequestDetail,
    RequestListResponse,
    audit_event,
    request_summary,
)
from src.api.scopes import require_scope
from src.core.errors import NotFound
from src.core.grants import (
    account_matches_filter,
    normalize_account_filter,
    normalize_requester_filter,
    requester_matches_filter,
)
from src.services.dynamo import (
    get_access_request,
    query_audit_events_for_request,
    query_requests_by_status,
    query_requests_by_status_between,
)

logger = logging.getLogger(__name__)
router = APIRouter(tags=["requests"])

# Every status a request can hold. Used both as the query-param allowlist (an
# unknown value is a 422 from FastAPI, never a query) and as the fan-out set.
RequestStatus = Literal[
    "pending",
    "initializing",
    "processing",
    "approved",
    "grant_pending",
    "finalizing",
    "granted",
    "denied",
    "expired",
    "revoked",
    "failed",
]

# Fanned over when no status filter is given. Ordered most-interesting-first so
# a truncated page is still useful. Also the allowlist a cursor's per-status
# keys are validated against -- a cursor may name a page, never a new partition.
FAN_STATUSES: tuple[str, ...] = (
    "pending",
    "grant_pending",
    "finalizing",
    "approved",
    "granted",
    "denied",
    "expired",
    "revoked",
    "initializing",
    "processing",
    "failed",
)

# Identical text for "no such request" and "not yours". A distinguishable
# response would confirm an id exists, which is an enumeration oracle.
_NOT_FOUND_MESSAGE = "Request not found"

# Emitted once per request lifecycle by request.created, but resume_submission
# is the redrive/Lambda-retry entry point, so a single request_id can carry
# several. The earliest is the true creation; the rest are retry noise.
_CREATED_ACTION = "request.created"


def _invalid_token() -> ApiError:
    """The same opaque 400 pagination.py raises. Never echo the token back."""
    return ApiError("invalid_next_token", "next_token is not valid", 400)


def _normalize_email(value: Optional[str]) -> str:
    """Casefolded email for comparison. A blank never matches anything."""
    return value.strip().casefold() if isinstance(value, str) else ""


def _filter_fingerprint(
    provider: str | None,
    account: str | None,
    from_date: str | None,
    to_date: str | None,
    requester: str | None = None,
) -> dict:
    """The post-filter set a cursor was minted under.

    Mirrors ``routers/grants.py::_filter_fingerprint``. Emphatically NOT an
    authorization record: the caller's scope (``scope_email``, exact-match) is
    re-derived from the principal on every page regardless of what a cursor
    claims, and has no representation here.

    ``requester`` IS recorded here, unlike the authorization scope: since the
    admin-or-viewer substring narrowing below, it is a genuine post-filter -- the
    same argument that puts ``account`` in this fingerprint applies to it.
    Changing it mid-pagination would silently omit rows the OLD filter already
    discarded from an earlier page, the same failure mode ``account`` guards
    against. It is recorded NORMALIZED via
    :func:`src.core.grants.normalize_requester_filter`, the same trim+lower
    core applies, so cosmetic whitespace/casing differences between two pages
    of the same query do not 400.

    ``account`` is recorded NORMALIZED, so cosmetic whitespace differences
    ("1111" vs " 1111 ") do not invalidate an otherwise identical query.

    ``requester`` defaults to ``None`` (rather than being a required
    positional) so existing callers built before the admin substring filter
    existed keep working unchanged.
    """
    return {
        "provider": provider or None,
        "account": normalize_account_filter(account),
        "from_date": from_date or None,
        "to_date": to_date or None,
        "requester": normalize_requester_filter(requester),
    }


def _decode_cursor(next_token: Optional[str], *, statuses: tuple[str, ...], filters: dict) -> dict[str, dict]:
    """Per-status resume keys from a client token: ``{"keys": {status: key}}``.

    Validated against ``FAN_STATUSES`` so a hand-crafted cursor cannot steer the
    query at an arbitrary partition, and shape-checked so a bad one is a clean
    400 rather than a 500 from boto3.

    A cursor belongs to the query that minted it. The cursor therefore records
    both the status set (``"statuses"``) and the post-filter set
    (``"filters"``, see :func:`_filter_fingerprint`) it was minted under, and
    replaying it under a different ``?status=`` -- or a different
    ``?provider=``/``?account=``/``?requester=`` (substring
    filter)/date range -- is a 400. Comparing against the cursor's *keys*
    alone is not enough: a fan-out cursor whose other statuses all exhausted
    holds one key, which is indistinguishable from a single-status cursor. Left
    unchecked, a changed ``?status=`` would skip every status the cursor lacks
    a key for and return an empty page with a null token -- reading to the
    client exactly like "you have reached the end".

    This is emphatically NOT an authorization check -- the caller's scope is
    re-derived from the principal either way.
    """
    cursor = decode_token(next_token)
    if cursor is None:
        return {}

    minted_under = cursor.get("statuses")
    if not isinstance(minted_under, list) or list(statuses) != minted_under:
        logger.info("Rejected cursor minted under a different status filter")
        raise _invalid_token()

    # The POST-FILTERS bind the cursor too -- `statuses` alone left `?account=`
    # (and `?provider=`, `?from=`, `?to=`) free to change mid-pagination,
    # returning page two of a DIFFERENT query under a 200. `account` is now a
    # substring match fed by a 300ms-debounced text box, so this is the
    # ordinary keystroke path, not a hand-edited URL. Matches
    # routers/grants.py, which has always bound its post-filters.
    if cursor.get("filters") != filters:
        logger.info("Rejected cursor minted under a different filter set")
        raise _invalid_token()

    keys = cursor.get("keys")
    if not isinstance(keys, dict) or not keys:
        raise _invalid_token()

    validated: dict[str, dict] = {}
    for status, key in keys.items():
        # BOTH clauses are live. The equality gate above constrains `statuses`,
        # not `keys`: a cursor may declare statuses=["pending"] (matching
        # ?status=pending exactly, so the gate passes) while its keys map names
        # a DIFFERENT valid status. Without the second clause that key is
        # accepted and then silently skipped by the query loop, so the caller
        # gets a page that quietly omits rows. Verified: removing it lets
        # {"statuses": ["pending"], "keys": {"granted": {...}}} through.
        if status not in FAN_STATUSES or status not in statuses:
            raise _invalid_token()
        # An empty dict is not a usable ExclusiveStartKey.
        if not isinstance(key, dict) or not key:
            raise _invalid_token()
        validated[status] = key
    return validated


def _within_dates(created_at: str, from_date: Optional[str], to_date: Optional[str]) -> bool:
    if from_date and created_at[:10] < from_date:
        return False
    if to_date and created_at[:10] > to_date:
        return False
    return True


def _next_day(day: Optional[str]) -> str:
    """The calendar day after a bare ``YYYY-MM-DD`` ('' for None or an invalid date)."""
    if not day:
        return ""
    try:
        return (date.fromisoformat(day) + timedelta(days=1)).isoformat()
    except (ValueError, OverflowError):
        return ""


def _created_window(from_date: Optional[str], to_date: Optional[str]) -> Optional[tuple[Optional[str], Optional[str]]]:
    """The ``created_at`` key-condition window for the date filters, or None when undated."""
    created_before = _next_day(to_date) or None
    if not from_date and created_before is None:
        # Undated, or a to_date that cannot form a bound (impossible calendar
        # day, 9999-12-31): the unbounded read with the post-filter deciding.
        return None
    return (from_date or None, created_before)


def _visible_to(request, scope_email: str) -> bool:
    """THE authorization filter. ``scope_email`` empty means "no restriction".

    **SECURITY INVARIANT.** This is an EXACT match (``==``) and must NEVER
    become a substring test. ``scope_email`` is the forced authorization scope
    of a caller who is neither an admin nor a console ``requests`` viewer (see
    ``list_requests`` below) -- if this were ever loosened to substring
    matching, "alice@corp.com" (a literal substring of "malice@corp.com") would
    see a colleague's requests. The admin-or-viewer
    SUBSTRING narrowing lives in a SEPARATE parameter, ``requester_filter``,
    applied in :func:`_post_filter` via
    :func:`src.core.grants.requester_matches_filter` -- it carries no
    authorization weight and must never be fed into this function.
    """
    if not scope_email:
        return True
    return _normalize_email(request.user_email) == scope_email


def _post_filter(
    requests,
    *,
    scope_email,
    provider,
    account,
    from_date,
    to_date,
    requester_filter=None,
):
    """``account`` and ``requester_filter`` match as case-insensitive SUBSTRINGs.

    ``account`` is fed straight from what a user types into the console's
    Account box, where an exact match returned an empty page -- under an
    authoritative "no requests match" empty state -- for every partial id.
    Mirrors ``core.grants.list_active_grants`` and the name/id substring
    semantics ``dynamo.get_accounts_by_provider`` already applies to the
    pickers. A full id is still a substring of itself, so callers passing a
    complete account id are unaffected. Trimming and the whitespace-only case
    live in ``core.grants.normalize_account_filter`` -- ONE definition of the
    rule, shared with ``list_active_grants``.

    ``requester_filter`` is the admin-or-viewer narrowing counterpart of
    ``scope_email``: it is a SUBSTRING match applied via
    :func:`src.core.grants.requester_matches_filter`, normalized by
    :func:`src.core.grants.normalize_requester_filter` -- the same rule
    ``core.grants.list_active_grants`` applies, ONE definition shared between
    the two routers. It must be ``None`` (its default) whenever the caller is
    neither an admin nor a ``requests`` viewer: see ``list_requests``, which
    never passes it for anyone else. Applying BOTH ``scope_email`` (exact) and
    ``requester_filter`` (substring) is safe -- they compose as an AND, and only ``scope_email``
    carries authorization weight.
    """
    wanted_account = normalize_account_filter(account)
    return [
        r
        for r in requests
        if _visible_to(r, scope_email)
        and (provider is None or r.cloud_provider == provider)
        and account_matches_filter(r.account_id, wanted_account)
        and requester_matches_filter(r.user_email, requester_filter)
        and _within_dates(r.created_at or "", from_date, to_date)
    ]


def _collapse_duplicate_created(events: list[dict]) -> list[dict]:
    """Keep only the EARLIEST ``request.created`` event.

    ``resume_submission`` re-emits it on every redrive/Lambda retry, so a
    timeline can legitimately carry several for one request_id. Every other
    action is real history and is left untouched -- a request can genuinely be
    reconciled or notified more than once.
    """
    created = [e for e in events if e.get("action") == _CREATED_ACTION]
    if len(created) <= 1:
        return events

    # query_audit_events_for_request already sorts ascending by the composite
    # timestamp, but do not depend on that: pick the minimum explicitly.
    earliest = min(created, key=lambda e: str(e.get("timestamp") or e.get("event_time") or ""))
    return [e for e in events if e.get("action") != _CREATED_ACTION or e is earliest]


_LIST_DESCRIPTION = """\
List access requests, newest first. Admins and holders of the console
`requests` console role see everyone's; all other callers see only their own.

**Pagination: iterate until `next_token` is `null`. An empty `items` list is
NOT the end of the results.**

Results are filtered for your access after each page is read from the
database, so a page can legitimately come back with `items: []` while later
pages still contain your requests. If your requests are a small fraction of
the total, expect several empty pages in a row -- each carrying a non-null
`next_token`. Stopping on an empty page will silently miss data.

`next_token` being `null` is the only end-of-results signal.

`account` matches as a case-insensitive **substring** of the account id, so
a partial id narrows the listing instead of returning nothing. A complete
account id still resolves to exactly that account.

`requester` matches as a case-insensitive **substring** of the requester's
email, same as `account` -- but ONLY for an admin or a `requests` console role
caller. For anyone else,
`requester` is silently discarded and the listing is always scoped to that
caller's own address by exact match; such a caller can never widen or narrow
their own scope through this parameter.

Date filters bound the database read itself, so a date-filtered page is
rarely empty.

`limit` is a per-status query budget rather than an exact page size: with no
`status` filter the listing fans out across every status, so a page may hold
somewhat more than `limit` rows. It never holds fewer than the query produced.

A `next_token` belongs to the query that produced it. Replaying one with a
different `status`, `provider`, `account`, `requester`, or date filter
returns `400 invalid_next_token`; keep every other query parameter identical
while paginating.
"""


@router.get(
    "/v1/requests",
    response_model=RequestListResponse,
    summary="List access requests",
    description=_LIST_DESCRIPTION,
    dependencies=[Depends(require_scope("requests:read"))],
)
def list_requests(
    principal: CurrentPrincipal,
    status: Optional[RequestStatus] = None,
    provider: Optional[str] = None,
    requester: Optional[str] = None,
    account: Optional[str] = None,
    from_date: Optional[str] = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    to_date: Optional[str] = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    limit: int = Query(
        DEFAULT_LIMIT,
        ge=1,
        le=MAX_LIMIT,
        description=(
            "Per-status query budget, not an exact page size. Without a status "
            "filter the listing fans out over every status, so a page may hold "
            "somewhat more than `limit` rows; it is never fewer than the query "
            "produced. Raising it reduces the number of empty pages but does "
            "not eliminate them -- iterate until `next_token` is null."
        ),
    ),
    next_token: Optional[str] = None,
) -> RequestListResponse:
    # An inverted range matches nothing; answer before decoding any cursor.
    if from_date and to_date and from_date > to_date:
        return RequestListResponse(items=[], next_token=None)
    window = _created_window(from_date, to_date)

    # The status set is decided BEFORE the cursor is decoded, so the cursor can
    # be checked against it: a cursor belongs to the query that minted it.
    statuses = (status,) if status else FAN_STATUSES
    fingerprint = _filter_fingerprint(provider, account, from_date, to_date, requester)
    resume_keys = _decode_cursor(next_token, statuses=statuses, filters=fingerprint)

    # THE authorization decision, recomputed from the principal on every page.
    #
    # **SECURITY INVARIANT.** `scope_email` (exact match, `_visible_to`) and
    # `requester_filter` (substring match, `_post_filter`) are two DIFFERENT
    # variables and must never be collapsed into one. Before the admin
    # substring filter existed, an admin's `?requester=` was fed straight into
    # `scope_email` as an exact-match narrowing -- fine while it stayed exact,
    # but that is exactly the dual-role shape that makes a *substring* filter
    # dangerous: `scope_email` also is what forces a non-admin's visibility to
    # their own rows, and "alice@corp.com" is a literal substring of
    # "malice@corp.com". A non-admin's scope is therefore ALWAYS their own
    # address (`scope_email`), computed below, and the client-supplied
    # `requester` is usable ONLY as `requester_filter`, and ONLY for an admin
    # -- an admin has no forced scope, so `scope_email` stays open ("") for
    # them and `requester_filter` does the narrowing instead. A console
    # `requests` viewer (`sees_all`) reads as an admin does here, and only here.
    sees_all = is_admin_or_role(principal, "GET /v1/requests?scope=all")
    if sees_all:
        scope_email = ""
        requester_filter = normalize_requester_filter(requester)
    else:
        scope_email = _normalize_email(principal.email)
        requester_filter = None
        if not scope_email:
            # A principal with no usable email can be scoped to nothing, so it
            # must see nothing rather than fall through to an open scope.
            return RequestListResponse(items=[], next_token=None)

    rows: list = []
    next_keys: dict[str, dict] = {}
    # Fan-out shares the page budget; +1 keeps every status able to contribute.
    per_status = limit if status else max(1, limit // len(statuses) + 1)

    for fan_status in statuses:
        # On a resumed page, only statuses the cursor still has a key for are
        # unexhausted; the rest were fully drained on an earlier page.
        if resume_keys and fan_status not in resume_keys:
            continue
        try:
            if window is None:
                page, last_key = query_requests_by_status(
                    fan_status, limit=per_status, start_key=resume_keys.get(fan_status)
                )
            else:
                page, last_key = query_requests_by_status_between(
                    fan_status,
                    created_from=window[0],
                    created_before=window[1],
                    limit=per_status,
                    start_key=resume_keys.get(fan_status),
                )
        except ClientError as error:
            # A decoded cursor is well-formed but never validated against the
            # table's key schema (see pagination.py). DynamoDB rejecting it is a
            # bad token, not a server fault.
            logger.info(
                "Rejected request listing cursor (status=%s exception_class=%s)",
                fan_status,
                type(error).__name__,
            )
            raise _invalid_token()
        rows.extend(page)
        if last_key:
            next_keys[fan_status] = last_key

    filtered = _post_filter(
        rows,
        scope_email=scope_email,
        provider=provider,
        account=account,
        from_date=from_date,
        to_date=to_date,
        requester_filter=requester_filter,
    )
    filtered.sort(key=lambda r: r.created_at or "", reverse=True)

    # Every row this page queried is returned -- the page is NEVER cut, and the
    # cursor is derived solely from real LastEvaluatedKeys. Cutting the merged
    # page and synthesising a resume key silently loses rows: an
    # ExclusiveStartKey resumes strictly AFTER the row it names, so a key built
    # from the first withheld row skips that row on every subsequent page, and
    # a status that already reported a LastEvaluatedKey has a key pointing past
    # everything fetched. Pagination is lossless instead, at the cost of
    # `limit` being a per-status query budget rather than an exact page size:
    # a fan-out page holds at most `per_status * len(statuses)` rows,
    # ~`limit + len(FAN_STATUSES)`.
    # The cursor records the status set AND the post-filter set it was minted
    # under, so replaying it under a different ?status= or a different
    # provider/account/date filter is a clean 400 rather than a silently wrong
    # page. See _filter_fingerprint.
    cursor = {"statuses": list(statuses), "keys": next_keys, "filters": fingerprint} if next_keys else None
    return RequestListResponse(
        items=[request_summary(r) for r in filtered],
        next_token=encode_token(cursor),
    )


@router.get(
    "/v1/requests/{request_id}",
    response_model=RequestDetail,
    summary="Request detail including its audit timeline",
    dependencies=[Depends(require_scope("requests:read"))],
)
def get_request(request_id: str, principal: CurrentPrincipal) -> RequestDetail:
    request = get_access_request(request_id)

    # "Not found" and "not yours" are the SAME response, by construction: a 403
    # here would confirm the id exists and turn this endpoint into an id
    # enumeration oracle. The audit log is not touched on the denied path.
    if request is None:
        raise NotFound(_NOT_FOUND_MESSAGE)
    if not is_admin_or_role(principal, "GET /v1/requests/{request_id}?scope=all"):
        caller = _normalize_email(principal.email)
        owner = _normalize_email(request.user_email)
        if not caller or not owner or caller != owner:
            raise NotFound(_NOT_FOUND_MESSAGE)

    ended_hints = [
        v
        for v in (
            request.resolved_at,
            request.granted_at,
            request.expires_at,
            request.revoked_at,
            request.status_updated_at,
        )
        if isinstance(v, str) and v
    ]
    events = query_audit_events_for_request(
        request_id,
        date_hint=(request.created_at or "")[:10] or None,
        extra_date_hints=ended_hints,
    )
    return RequestDetail(
        request=request_summary(request),
        audit_timeline=[audit_event(e) for e in _collapse_duplicate_created(events)],
    )
