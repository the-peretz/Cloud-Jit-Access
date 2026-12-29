"""Read-only grant endpoints. Delegates to core.grants (Global Constraints).

Route bodies are: authorize -> call core -> serialize -> return.

**Authorization is applied in this module, on every page.** A caller's scope is
handed to ``core.grants.list_active_grants`` as its ``requester_scope``
keyword -- the EXACT-match parameter, never the substring
``requester_filter`` (admins and ``requests`` viewers only) -- and is recomputed from ``principal`` every time.
``next_token`` is UNSIGNED and attacker-controlled (see
``src/api/pagination.py``), so a forged or replayed cursor can at most name a
page -- it can never name a scope.

**THE CURSOR IS CORE'S SHAPE, NOT A BARE ``LastEvaluatedKey``.**
``ACTIVE_GRANT_STATUSES`` spans four GSI partitions, so ``list_active_grants``
returns ``{"status": <grant status>, "key": <LastEvaluatedKey>}`` and validates
the same shape on the way back in -- raising ``ValueError`` for an unknown
status, which would reach a route body as an unhandled 500. The cursor is
therefore decoded with :func:`src.api.pagination.decode_grants_cursor`, which
turns a hand-crafted one into a clean 400 before core ever sees it.

**THE PAGINATION CONTRACT -- the same one ``routers/requests.py`` states.**

Every filter here (``requester``, ``provider``, ``account``) is a POST-FILTER
applied by core after each queried page comes back, not a key condition. A page
is therefore free to come back **empty while later pages still hold the caller's
grants**. Consequences, both mandatory:

* **A client MUST iterate until ``next_token`` is null.** An empty ``items``
  list is NOT a terminator.
* **``next_token is None`` is the ONLY end-of-iteration signal.**

**A cursor belongs to the query that minted it.** Core resumes at
``statuses[index(resume_status):]``, so a cursor minted at ``grant_pending``
makes the ``approved`` partition unreachable for the rest of the iteration.
Every ``approved`` row a *different* filter would have wanted was already read
and discarded under the OLD filter on an earlier page -- so replaying a cursor
with changed filters silently omits rows and still ends with a null token,
reading to a client exactly like "you have seen everything". The filters are
fingerprinted into the cursor and a mismatch is a 400.
"""

import logging
from typing import Optional

from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, Query

from src.api.auth import is_admin_or_role
from src.api.deps import CurrentPrincipal
from src.api.errors import ApiError
from src.api.pagination import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    decode_grants_cursor,
    encode_token,
)
from src.api.schemas import GrantListResponse, grant_summary
from src.api.scopes import require_scope
from src.core.grants import (
    list_active_grants,
    normalize_account_filter,
    normalize_requester_filter,
)

logger = logging.getLogger(__name__)
router = APIRouter(tags=["grants"])

# The one ValueError core.grants.list_active_grants raises about its start_key,
# copied verbatim from its `raise ValueError(...)`. Matched as a substring so a
# cursor-shaped ValueError is a 400 while every OTHER ValueError from core stays
# a 500 -- see the handler in list_grants. Pinned by
# test_unrelated_core_value_error_is_not_reported_as_a_bad_token.
_CURSOR_VALUE_ERROR = "start_key names an unknown grant status"


def _invalid_token() -> ApiError:
    """The same opaque 400 pagination.py raises. Never echo the token back."""
    return ApiError("invalid_next_token", "next_token is not valid", 400)


def _normalize_email(value: Optional[str]) -> str:
    """Casefolded email for comparison. A blank never matches anything."""
    return value.strip().casefold() if isinstance(value, str) else ""


def _scope_email(value: Optional[str]) -> str:
    """The caller's scope in the form core will actually compare against.

    ``core.grants.list_active_grants`` post-filters with
    ``request.user_email.lower() != requester_scope.lower()``. It strips
    nothing, and ``.lower()`` is not ``.casefold()`` -- the two diverge on
    non-ASCII local parts. So the value handed to core is stripped (to defeat a
    padded claim) and lowered with the SAME operation core applies to the other
    side of that comparison. Using ``_normalize_email``'s casefold here would
    make a casefolded needle chase a merely-lowered haystack.
    """
    return value.strip().lower() if isinstance(value, str) else ""


def _filter_fingerprint(requester: Optional[str], provider: Optional[str], account: Optional[str]) -> dict:
    """The post-filter set a cursor was minted under.

    Emphatically NOT an authorization record: ``requester`` here is always the
    client-supplied SUBSTRING filter value, never the forced authorization
    scope -- that scope is
    re-derived from the principal on every page regardless of what the cursor
    says, and deliberately has no representation in the fingerprint. It exists
    so a changed filter is a clean 400 rather than a silently short listing.

    One wrinkle: the RAW client-supplied ``requester`` is fingerprinted even
    for a caller who is neither an admin nor a ``requests`` viewer, whose
    filter value is otherwise discarded entirely. So such a caller who changes ``?requester=`` mid-pagination gets a
    ``400 invalid_next_token`` for a parameter that changed nothing about
    their results. That is deliberately left as-is -- it fails CLOSED (a
    spurious restart, never a widened view), and special-casing it here would
    put an ``is_admin`` branch into a function whose entire contract is that
    it carries no authorization weight.

    ``requester`` is recorded NORMALIZED, matching ``account``: core trims and
    lowers both needles (:func:`normalize_requester_filter`,
    :func:`normalize_account_filter`), so " Alexm " and "alexm" are the SAME
    filter and must paginate as one query. Fingerprinting either raw string
    would 400 a caller whose text box merely gained a trailing space or a
    capital letter between pages -- this used to be true for ``account`` only;
    ``requester`` was fingerprinted RAW before this filter became substring
    matching, which is exactly that bug waiting to happen the moment a client
    normalizes casing differently across two requests.
    """
    return {
        # NORMALIZED, not raw -- see the docstring above for why this changed
        # from a bare `requester or None`.
        "requester": normalize_requester_filter(requester),
        "provider": provider or None,
        # NORMALIZED, not raw: core trims the needle, so " 1111 " and "1111"
        # are the same filter and must paginate as one query. Fingerprinting
        # the raw string would 400 a caller whose text box merely gained a
        # trailing space between pages.
        "account": normalize_account_filter(account),
    }


_LIST_DESCRIPTION = """\
List grants that may still confer live cloud access, newest first WITHIN each
status partition.
Admins and holders of the console `requests` console role see everyone's; all
other callers see only their own.

Ordering caveat: the listing walks the active statuses in a fixed order
(`approved`, `granted`, `finalizing`, `grant_pending`) and is newest-first only
*inside* each one -- it is NOT a single global sort. Every `approved` grant
therefore precedes every `grant_pending` one, however recent. Normally this is
invisible, since a grant passes through the non-`approved` states in well under
a minute; but a grant STUCK mid-provision sorts at the very END of the listing,
behind months of settled `approved` rows. When hunting a stuck grant, filter by
`status` rather than paging from the top.

**Pagination: iterate until `next_token` is `null`. An empty `items` list is
NOT the end of the results.**

The `requester`, `provider` and `account` filters are applied after each page
is read from the database, so a page can legitimately come back with
`items: []` while later pages still contain your grants. If your grants are a
small fraction of the total, expect several empty pages in a row -- each
carrying a non-null `next_token`. Stopping on an empty page will silently miss
data.

`next_token` being `null` is the only end-of-results signal.

`account` matches as a case-insensitive **substring** of the account id, so a
partial id narrows the listing instead of returning nothing. A complete
account id still resolves to exactly that account.

`requester` matches as a case-insensitive **substring** of the requester's
email, same as `account` -- but ONLY for an admin or a `requests` console role
caller. For anyone else,
`requester` is silently discarded and the listing is always scoped to that
caller's own address by exact match; such a caller can never widen or narrow
their own scope through this parameter.

`limit` is a per-status query budget rather than an exact page size: the
listing fans out across four grant statuses, so a page may hold somewhat more
than `limit` rows. It never holds fewer than the query produced.

A `next_token` belongs to the query that produced it. Replaying one with a
different `requester`, `provider` or `account` filter returns
`400 invalid_next_token`; keep every other query parameter identical while
paginating.

`active=false` is not supported -- use `GET /v1/requests` with a status filter
for historical grants.
"""


@router.get(
    "/v1/grants",
    response_model=GrantListResponse,
    summary="List active grants",
    description=_LIST_DESCRIPTION,
    dependencies=[Depends(require_scope("requests:read"))],
)
def list_grants(
    principal: CurrentPrincipal,
    active: bool = True,
    provider: Optional[str] = None,
    requester: Optional[str] = None,
    account: Optional[str] = None,
    limit: int = Query(
        DEFAULT_LIMIT,
        ge=1,
        le=MAX_LIMIT,
        description=(
            "Per-status query budget, not an exact page size. The listing fans "
            "out over four grant statuses, so a page may hold somewhat more "
            "than `limit` rows; it is never fewer than the query produced. "
            "Raising it reduces the number of empty pages but does not "
            "eliminate them -- iterate until `next_token` is null."
        ),
    ),
    next_token: Optional[str] = None,
) -> GrantListResponse:
    if not active:
        # Historical grants are GET /v1/requests with a status filter; supporting
        # active=false here would require a scan.
        raise ApiError(
            "unsupported_filter",
            "active=false is not supported; use GET /v1/requests with a status filter",
            422,
        )

    # THE authorization decision, recomputed from the principal on every page.
    #
    # **SECURITY INVARIANT.** `requester_scope` and `requester_filter` are two
    # DIFFERENT keyword arguments to core.grants.list_active_grants and must
    # NEVER be collapsed into one. `requester_scope` is core's EXACT-match
    # comparison and is the sole authorization boundary; `requester_filter`
    # is core's case-insensitive SUBSTRING match and carries no authorization
    # weight. Feeding the client-supplied `requester` into `requester_scope`
    # for a non-admin -- or ever letting a substring test decide a non-admin's
    # visibility -- would let e.g. "alice@corp.com" (a literal substring of
    # "malice@corp.com") see a colleague's live grants. A non-admin's scope is
    # therefore ALWAYS their own address, computed below, and the
    # client-supplied `requester` is usable ONLY as `requester_filter`, and
    # ONLY for an admin or a console `requests` viewer (`sees_all`), who reads
    # exactly what an admin reads.
    sees_all = is_admin_or_role(principal, "GET /v1/grants?scope=all")
    if sees_all:
        requester_scope = None
        requester_filter = requester or None
    else:
        # core treats a FALSY requester_scope as "no restriction at all", so a
        # blank principal email would open the scope to every grant in the
        # table rather than closing it. A principal that can be scoped to
        # nothing must see nothing: return an exhausted page without calling
        # core. A non-admin's `?requester=` is discarded outright here --
        # forced, not merely defaulted, and never reaches `requester_filter`
        # either.
        #
        # Normalized, not raw, on BOTH counts. core compares
        # `request.user_email.lower()` against the value handed in, and .lower()
        # neither strips nor casefolds:
        #   * whitespace -- a claim padded with spaces would match none of the
        #     caller's own grants;
        #   * casefold vs lower -- they diverge on non-ASCII local parts
        #     (e.g. "ß" casefolds to "ss" but lowers to "ß"), so a value
        #     casefolded here could never equal a value only lowered there.
        # Both fail closed rather than leaking, but routers/requests.py
        # normalizes both sides of its comparison (_visible_to) and this must
        # not silently diverge from it.
        requester_scope = _scope_email(principal.email)
        requester_filter = None
        if not requester_scope:
            return GrantListResponse(items=[], next_token=None)

    fingerprint = _filter_fingerprint(requester, provider, account)
    cursor = decode_grants_cursor(next_token)
    start_key = None
    if cursor is not None:
        if cursor.get("filters") != fingerprint:
            logger.info("Rejected grants cursor minted under a different filter set")
            raise _invalid_token()
        # Hand core exactly the two keys it reads, never the fingerprint.
        start_key = {"status": cursor["status"], "key": cursor["key"]}

    try:
        grants, last_key = list_active_grants(
            requester_scope=requester_scope,
            requester_filter=requester_filter,
            provider=provider,
            account_id=account,
            limit=limit,
            start_key=start_key,
        )
    except ClientError as error:
        # A decoded cursor is well-formed but never validated against the
        # table's key schema (see pagination.py). The key travels into core and
        # on to list_requests_by_status_newest_first, so DynamoDB's rejection
        # surfaces here. That is a bad token, not a server fault.
        logger.info(
            "Rejected grant listing cursor (exception_class=%s)",
            type(error).__name__,
        )
        raise _invalid_token()
    except ValueError as error:
        # Belt-and-braces for the ONE ValueError core raises about the cursor:
        # `start_key names an unknown grant status`. decode_grants_cursor
        # already rejects that shape, so this should be unreachable -- it exists
        # so a future core-side cursor check is a 400 rather than a 500 on page
        # 2. It is deliberately NOT a blanket ValueError handler: core also
        # raises ValueError for reasons that have nothing to do with the cursor
        # (e.g. list_requests_by_status_newest_first's "limit must be a
        # positive integer"),
        # and reporting one of those as `invalid_next_token` would send the
        # caller hunting a perfectly good token while hiding a real server bug.
        # Anything else re-raises and becomes a 500, which is the honest answer.
        if _CURSOR_VALUE_ERROR not in str(error):
            raise
        logger.info(
            "Rejected grant listing cursor at core (exception_class=%s)",
            type(error).__name__,
        )
        raise _invalid_token()

    # The page is NEVER cut and the cursor is built only from what core
    # returned, so pagination is lossless -- see the module docstring.
    next_cursor = None
    if last_key:
        next_cursor = {
            "status": last_key["status"],
            "key": last_key["key"],
            "filters": fingerprint,
        }
    return GrantListResponse(
        items=[grant_summary(g) for g in grants],
        next_token=encode_token(next_cursor),
    )
