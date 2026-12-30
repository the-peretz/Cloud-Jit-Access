"""Task 12: the bounded GitHub App API transport.

This module is the ONLY code in the GitHub JIT feature that ever talks to
github.com. Everything downstream -- the broker (13), sync (14), grant (17),
revoke (18), reconcile (19) -- goes through it.

Scope note (resolved ambiguity, see task-12-report.md section 0): this task
IMPLEMENTS ``put_collaborator_permission`` and ``delete_collaborator`` but
wires them to nothing. No caller exists until Tasks 17/18, and no test in
this task opens a socket. The plan's own checklist demands the role mapping
and the invitation outcome, both of which are meaningless without the
mutation methods existing.

**The central invariant.** An ambiguous result must never look like a
definite one. Spec section 7: "A ``204``, ``403``, or ``404`` alone is
insufficient proof of effective removal; distinguish inaccessible
installation/repository from genuinely removed managed assignment."
Concretely, here:

* ``404`` is ``UNKNOWN``/``not_found_or_inaccessible`` -- NEVER "absent".
  GitHub returns ``404`` both for "there is no such collaborator assignment"
  and for "your installation cannot see this repository at all" (App
  uninstalled, repository transferred out of the organization, token scoped
  elsewhere). Those are indistinguishable from the status alone, and
  treating the second as the first is how a permanent role gets deleted at
  expiry.
* ``204`` on DELETE is ``SUCCESS``, but the endpoint is IDEMPOTENT -- GitHub
  answers ``204`` whether it removed a real assignment or the user was never
  a direct collaborator. The result therefore reads
  ``endpoint_reports_no_direct_collaborator``, and Task 18 must NOT read it
  as proof that a managed grant existed and was removed.
* A GraphQL response carrying ``errors`` is a PARTIAL response, not a
  catalog. Its ``data`` is discarded, not returned truncated (Task 1's probe
  reached the same conclusion against real API shapes; the reason string
  ``graphql_errors`` is shared with it deliberately).
* Any pagination walk that could not finish reports ``complete=False``. An
  unavailable catalog must never become an empty successful sync.

**Typed outcomes, not truthy dictionaries.** Every method returns a frozen
dataclass whose ``outcome`` is a ``CallOutcome`` and whose ``reason`` is a
fixed structured code. ``provider_outcome_for`` is the single, total mapping
onto ``models.ProviderOutcome`` -- this module does not invent a parallel
lifecycle vocabulary.

**Redaction.** Discipline copied from Task 5's ``CanonicalizationError``:
structured reasons that echo nothing. No log statement here interpolates a
URL, a request body, ``str(exc)``, or the token; exception logging carries
``type(exc).__name__`` only (Task 1's probe pattern), never ``exc_info=True``.
``HTTPError.__str__`` embeds the request URL, which is exactly why it is
never formatted into a message.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import ProviderOutcome

logger = logging.getLogger(__name__)

#: Fixed API host. There is deliberately NO configurable base URL: a
#: caller-supplied host is precisely the hole this layer closes, since the
#: installation token travels in the Authorization header.
GITHUB_API_HOST = "api.github.com"
GITHUB_REST_BASE = f"https://{GITHUB_API_HOST}"
GITHUB_GRAPHQL_URL = f"https://{GITHUB_API_HOST}/graphql"

#: Kept equal to ``scripts/github_jit_probe.py``'s constant by a drift test.
#: Supported until 24 months after GitHub releases the next version (api-versions
#: doc); a retired version answers 410, which classifies UNKNOWN.
GITHUB_API_VERSION = "2026-03-10"

_ACCEPT = "application/vnd.github+json"

#: Matches the ``mutation`` KEYWORD introducing an operation, on a word
#: boundary -- identical to ``scripts/github_jit_probe.py``'s
#: ``assert_read_only_document``. A word boundary (not a substring test) so a
#: legitimate field like ``clientMutationIdentifier`` is not refused.
_GRAPHQL_MUTATION_KEYWORD = re.compile(r"\bmutation\b")

#: Explicit response/request byte caps. A response is capped on bytes
#: ACTUALLY READ, not on the Content-Length header, which a hostile or buggy
#: peer can understate.
#: This endpoint signals its outcome in the status: 201 = invitation created.
_HTTP_CREATED = 201

#: Statuses for which an empty body is the CORRECT, complete answer.
_NO_CONTENT_STATUSES = frozenset({204, 205, 304})

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 256 * 1024

#: Bounded pagination. Reaching either cap yields ``complete=False`` -- a
#: truncated walk proves nothing, so it must not be published as a snapshot.
MAX_REST_PAGES = 100
MAX_GRAPHQL_PAGES = 100
_REST_PER_PAGE = 100

#: GET retries only. Mutations are never retried here (see ``_request``).
MAX_GET_ATTEMPTS = 4

#: A read-only GraphQL POST gets one retry (two attempts), never more.
MAX_GRAPHQL_READ_ATTEMPTS = 2

#: Cap on how many individual GraphQL error entries are logged per response.
#: A response can carry an unbounded number of per-node errors; the point of
#: this diagnostic is "what kind of failure is this", not a full dump, so
#: entries beyond the cap are counted but not itemised.
GRAPHQL_ERROR_LOG_CAP = 5

#: GraphQL error ``type`` values are a small, fixed, enum-like vocabulary
#: (``FORBIDDEN``, ``NOT_FOUND``, ``INSUFFICIENT_SCOPES``, ``RATE_LIMITED``,
#: ``MAX_NODE_LIMIT_EXCEEDED``, ``SERVICE_UNAVAILABLE``, ...). This pattern is
#: an allowlist, not a denylist: a ``type`` that does not look like the
#: vocabulary (e.g. one crafted to smuggle free text) is logged as ``?``
#: rather than trusted verbatim. Matched with ``.fullmatch()``, not
#: ``.match()`` against an anchored ``$`` -- ``$`` matches before a trailing
#: ``\n``, which would let a value like ``"FORBIDDEN\n"`` inject a line break
#: into a structured log line despite "passing" the allowlist.
_GRAPHQL_ERROR_TYPE_RE = re.compile(r"[A-Z_]{1,64}")

#: A GraphQL error ``path`` element is either a field name (schema structure)
#: or a list index (structural position within a connection, e.g.
#: ``edges.3.node.user``). Both are safe; anything else is not trusted.
#: Length-bounded for the same reason the type pattern is bounded: an
#: attacker- or bug-controlled field name must not be able to grow the log
#: line without limit. Matched with ``.fullmatch()`` (see above).
_GRAPHQL_ERROR_PATH_ELEMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")

#: Path segments are also capped in COUNT, independent of the per-element
#: length cap -- a hostile or malformed ``path`` could otherwise be a
#: 10,000-element list within the 1MB response budget and still defeat the
#: per-element bound by sheer repetition.
_GRAPHQL_ERROR_PATH_SEGMENT_CAP = 16
_BASE_BACKOFF_SECONDS = 0.5


class BuiltInRole(str, enum.Enum):
    """The five built-in repository roles this feature supports."""

    READ = "read"
    TRIAGE = "triage"
    WRITE = "write"
    MAINTAIN = "maintain"
    ADMIN = "admin"


#: THE default-push trap. GitHub's ``PUT /repos/{owner}/{repo}/collaborators/
#: {username}`` DEFAULTS TO ``push`` when the ``permission`` field is omitted
#: -- an omitted field silently grants write. Every mapping is explicit here,
#: the PUT body is built by one function that always emits ``permission``,
#: and an unmapped role is refused before the wire (``unsupported_role``).
#: Kept equal to the Task 1 probe's mapping by a drift test.
ROLE_TO_PERMISSION: dict[BuiltInRole, str] = {
    BuiltInRole.READ: "pull",
    BuiltInRole.TRIAGE: "triage",
    BuiltInRole.WRITE: "push",
    BuiltInRole.MAINTAIN: "maintain",
    BuiltInRole.ADMIN: "admin",
}


class CallOutcome(str, enum.Enum):
    """Transport-level outcome of one logical API operation.

    ``NOT_ATTEMPTED`` and ``UNKNOWN`` are distinct for the same reason Task
    3's review made them distinct on ``ProviderOutcome``: ``NOT_ATTEMPTED``
    means the opener was NEVER invoked (a purely local refusal), while
    ``UNKNOWN`` means a call WAS made and its effect is not established. This
    module enforces that structurally -- every ``NOT_ATTEMPTED`` return
    happens before ``self._opener`` is reached.

    ``INVITATION`` is separate from ``SUCCESS`` because spec section 7 says a
    grant returning an invitation is an unexpected outcome: "do not mark
    active; reconcile and cancel the created invitation". Task 17 branches on
    this member and reads ``invitation_id`` off the result to cancel it --
    which is why it is a transport outcome in its own right rather than being
    collapsed into the lifecycle enum at this layer.
    """

    NOT_ATTEMPTED = "not_attempted"
    SUCCESS = "success"
    INVITATION = "invitation"
    REJECTED = "rejected"
    UNKNOWN = "unknown"


_PROVIDER_OUTCOME: dict[CallOutcome, ProviderOutcome] = {
    CallOutcome.NOT_ATTEMPTED: ProviderOutcome.NOT_ATTEMPTED,
    CallOutcome.SUCCESS: ProviderOutcome.OBSERVED_SUCCESS,
    # An invitation is NOT observed success: the user does not hold the role.
    # It is also not a definite rejection: an artifact WAS created and must be
    # cancelled. UNKNOWN is the lifecycle state that keeps the operation
    # pending and in reconciliation, which is what spec section 7 requires.
    CallOutcome.INVITATION: ProviderOutcome.UNKNOWN,
    CallOutcome.REJECTED: ProviderOutcome.DEFINITE_REJECTION,
    CallOutcome.UNKNOWN: ProviderOutcome.UNKNOWN,
}
assert set(_PROVIDER_OUTCOME) == set(CallOutcome), "every CallOutcome must map to a ProviderOutcome"


def provider_outcome_for(outcome: CallOutcome) -> ProviderOutcome:
    """The single, total transport -> lifecycle outcome mapping."""
    return _PROVIDER_OUTCOME[outcome]


@dataclasses.dataclass(frozen=True)
class ApiResult:
    """One API call's typed result. Never a truthy dictionary: callers must
    branch on ``outcome``, and ``bool(result)`` is deliberately not meaningful.

    ``reason`` is a fixed structured code -- it never echoes caller data, a
    URL, a response body, or an exception message (Task 5 discipline).
    """

    outcome: CallOutcome
    reason: str | None = None
    status: int | None = None
    data: Any = None
    invitation_id: int | None = None
    #: Whether this result is a COMPLETE answer to what was asked. False on
    #: every ambiguous path, and specifically on a GraphQL partial response
    #: (data present alongside ``errors``): a caller must be able to ask "is
    #: this a whole answer?" without re-deriving it from ``outcome`` and
    #: ``reason``, because forgetting that derivation is how a partial
    #: response gets treated as a catalog.
    complete: bool = False
    retry_after_seconds: int | None = None
    rate_limit_remaining: int | None = None
    rate_limit_reset: int | None = None

    @property
    def provider_outcome(self) -> ProviderOutcome:
        return provider_outcome_for(self.outcome)


@dataclasses.dataclass(frozen=True)
class PaginatedResult:
    """A paginated walk. ``complete`` is the load-bearing field: it is True
    ONLY when enumeration ran to the end. Callers must publish a snapshot
    only when ``complete`` is True (design section 6), because ``items`` on
    an incomplete walk is a truncated view, not a catalog."""

    outcome: CallOutcome
    complete: bool
    items: tuple[Any, ...] = ()
    reason: str | None = None
    status: int | None = None
    retry_after_seconds: int | None = None
    rate_limit_remaining: int | None = None
    rate_limit_reset: int | None = None
    #: What the walk cost, filled on every return path so a caller can see how
    #: close it ran to the 1 MiB page cap and to the worker budget.
    pages: int = 0
    max_page_bytes: int = 0
    elapsed_seconds: float = 0.0

    @property
    def provider_outcome(self) -> ProviderOutcome:
        return provider_outcome_for(self.outcome)


def _walk_outcome(outcome: CallOutcome, *, requests_issued: bool) -> CallOutcome:
    """Demote a walk-level ``NOT_ATTEMPTED`` to ``UNKNOWN`` once any request
    has gone out.

    A paginated walk is ONE logical operation. If page 1 was fetched and page
    2 was refused locally (off-host ``next`` link, exhausted budget), the
    operation as a whole cannot claim ``NOT_ATTEMPTED``: Task 19 reads that as
    "no call was made, nothing can be in flight", which is false -- page 1's
    request was issued and may still be in flight or have had effects. Only
    ``UNKNOWN`` is honest. The specific ``reason`` is preserved either way.
    """
    if outcome is CallOutcome.NOT_ATTEMPTED and requests_issued:
        return CallOutcome.UNKNOWN
    return outcome


@dataclasses.dataclass(frozen=True)
class GraphQLPage:
    """What a caller's ``extract`` callback returns for one GraphQL page."""

    nodes: Sequence[Any]
    has_next_page: bool
    end_cursor: str | None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disables redirect following outright.

    Returning ``None`` from ``redirect_request`` makes urllib raise the 3xx
    as an ``HTTPError`` instead of re-issuing the request, so the
    ``Authorization`` header carrying an installation token can never be
    replayed to a redirect target. This does NOT rely on urllib's own
    cross-host header stripping -- following is off, unconditionally, for
    every status.
    """

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):  # urllib's fixed signature; every argument is deliberately ignored
        return None


def _require_trusted_url(url: str) -> bool:
    """Whether ``url`` may be fetched with the credential attached.

    Applied to every URL that arrives FROM GitHub (a ``Link: <...>;
    rel="next"`` header). Uses exact ``hostname`` equality rather than a
    substring or suffix test, which is what rejects
    ``api.github.com.evil.example.com`` and the userinfo form
    ``https://api.github.com@evil.example.com/`` -- in the latter,
    ``hostname`` is ``evil.example.com``.
    """
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme == "https" and parsed.hostname == GITHUB_API_HOST


def _segment(value: str) -> str:
    """Percent-encode one path segment, escaping ``/`` too, so a crafted
    owner/repo/username can never walk out of the intended path."""
    return urllib.parse.quote(str(value), safe="")


_PLAIN_ID = re.compile(r"[1-9][0-9]*")


def _numeric_id(value: Any) -> int | None:
    """``value`` as a positive id, or None. A string must be plain ASCII digits:
    ``int()`` also takes padding, signs, ``_`` and other scripts' digits, which
    would turn a damaged id into another team's."""
    if isinstance(value, str):
        return int(value) if _PLAIN_ID.fullmatch(value) else None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _is_path_name(value: Any) -> bool:
    """Whether a login can be one path segment: ``quote`` leaves ``.`` and
    ``..`` as they are, and ``str()`` would turn ``None`` into a user name."""
    return isinstance(value, str) and value not in ("", ".", "..")


def _parse_next_link(link_header: str | None) -> str | None:
    """Extract the ``rel="next"`` URL from a REST ``Link`` header, unvalidated
    (the caller validates the host -- keeping parsing and trust separate
    means a parsing change cannot silently widen the trusted set)."""
    if not link_header:
        return None
    for part in link_header.split(","):
        pieces = part.split(";")
        if len(pieces) < 2:
            continue
        target = pieces[0].strip()
        if not (target.startswith("<") and target.endswith(">")):
            continue
        for parameter in pieces[1:]:
            key, _, value = parameter.strip().partition("=")
            if key.strip() == "rel" and value.strip().strip('"') == "next":
                return target[1:-1]
    return None


def _safe_graphql_error_type(entry: Any) -> str:
    """The error's ``type``, or ``?`` if absent or not the enum-like shape
    GitHub actually uses. Structural allowlisting, not a bare ``.get`` --
    GitHub error ``type`` is documented as a fixed vocabulary
    (``FORBIDDEN``, ``NOT_FOUND``, ``RATE_LIMITED``, ...), but a value that
    does not match that shape is untrusted and must not be logged verbatim,
    since ``message`` is not the only field an adversarial or buggy peer
    could try to smuggle free text through."""
    if not isinstance(entry, dict):
        return "?"
    value = entry.get("type")
    if isinstance(value, str) and _GRAPHQL_ERROR_TYPE_RE.fullmatch(value):
        return value
    return "?"


def _safe_graphql_error_path(entry: Any) -> str:
    """The error's ``path`` rendered as dotted structural segments, or ``?``
    if absent or malformed. A path element is either a field name or a list
    index into a connection (``edges.3.node.user``) -- both are schema
    structure. Anything else (non-string, non-int, or a string that does not
    look like an identifier) is replaced with ``?`` rather than trusted.

    Segments beyond ``_GRAPHQL_ERROR_PATH_SEGMENT_CAP`` are dropped (with a
    trailing ``...``): the per-element length is already bounded, but an
    unbounded NUMBER of elements is an independent way to grow the log line
    without limit.
    """
    if not isinstance(entry, dict):
        return "?"
    path = entry.get("path")
    if not isinstance(path, list) or not path:
        return "?"
    truncated = len(path) > _GRAPHQL_ERROR_PATH_SEGMENT_CAP
    segments = []
    for element in path[:_GRAPHQL_ERROR_PATH_SEGMENT_CAP]:
        if isinstance(element, int) and not isinstance(element, bool):
            segments.append(str(element))
        elif isinstance(element, str) and _GRAPHQL_ERROR_PATH_ELEMENT_RE.fullmatch(element):
            segments.append(element)
        else:
            segments.append("?")
    if truncated:
        segments.append("...")
    return ".".join(segments)


def _summarize_graphql_errors(errors: Any) -> str:
    """Build a safe, bounded summary of a GraphQL ``errors[]`` array for
    logging.

    LOG: ``type`` (a fixed enum-like string) and ``path`` (structural field
    names/indices) for up to ``GRAPHQL_ERROR_LOG_CAP`` entries, plus the
    total error count. Both are schema structure, not user data.

    NEVER LOG: ``message`` (free text from GitHub that MAY quote the query
    document or echo identity data -- the actual leak risk), ``extensions``,
    or ``locations``. This function never reads those keys.

    Individual entries that are missing ``type``/``path``, or are not even a
    dict, degrade to ``?`` rather than raising -- a malformed errors[] entry
    must not turn this diagnostic into a new crash.
    """
    if not isinstance(errors, list):
        return "errors=? count=?"
    total = len(errors)
    shown = errors[:GRAPHQL_ERROR_LOG_CAP]
    parts = [f"type={_safe_graphql_error_type(entry)} path={_safe_graphql_error_path(entry)}" for entry in shown]
    summary = "; ".join(parts)
    if total > len(shown):
        summary += f" (+{total - len(shown)} more)"
    return f"errors=[{summary}] count={total}"


def _header_int(headers: Any, name: str) -> int | None:
    try:
        raw = headers.get(name) if headers is not None else None
    except Exception:  # noqa: BLE001 -- a hostile header mapping must not break outcome classification
        return None
    if raw is None:
        return None
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return None


@dataclasses.dataclass(frozen=True)
class _RateLimitSignals:
    retry_after_seconds: int | None
    remaining: int | None
    reset: int | None

    @property
    def indicates_throttling(self) -> bool:
        return self.retry_after_seconds is not None or self.remaining == 0


def _rate_limit_signals(headers: Any) -> _RateLimitSignals:
    return _RateLimitSignals(
        retry_after_seconds=_header_int(headers, "Retry-After"),
        remaining=_header_int(headers, "X-RateLimit-Remaining"),
        reset=_header_int(headers, "X-RateLimit-Reset"),
    )


@dataclasses.dataclass(frozen=True)
class _RawResponse:
    """The classified result of one single HTTP attempt."""

    outcome: CallOutcome
    reason: str | None
    status: int | None
    body: bytes | None
    signals: _RateLimitSignals
    #: The raw, UNVALIDATED ``Link`` header. Only ``list_paginated`` reads it,
    #: and it passes every extracted URL through ``_require_trusted_url``
    #: before fetching: parsing and trust stay separate so a parsing change
    #: cannot silently widen the trusted set.
    link_header: str | None = None


_EMPTY_SIGNALS = _RateLimitSignals(None, None, None)

#: Statuses where the server demonstrably understood and refused the request,
#: so the mutation provably did not take effect -- the definition of
#: DEFINITE_REJECTION. Note 403 is NOT unconditionally here: a 403 carrying
#: rate-limit signals is GitHub's secondary-rate-limit shape, where the write
#: may or may not have landed, and that one is UNKNOWN.
_DEFINITE_REJECTION_REASONS: dict[int, str] = {
    401: "unauthorized",
    403: "forbidden",
    422: "unprocessable",
}

#: Reasons a GET may be retried. A DEFINITE_REJECTION is never retried: the
#: server gave a stable answer, and retrying only burns budget reserved for
#: expiry work.
_RETRYABLE_REASONS = frozenset({"rate_limited", "server_error", "transport_failure"})

#: GitHub's REST troubleshooting docs: a secondary-rate-limit 403 MAY arrive
#: with no ``retry-after`` header ("Otherwise, wait for at least one minute
#: before retrying"). Such a 403 is a RETRYABLE throttle, not a definite
#: refusal -- and DEFINITE_REJECTION is accepted by
#: ``_ALLOWED_OUTCOMES[FAILED]``, so misclassifying it would drive a grant to
#: TERMINAL failure on a transient condition. Detected from the error body's
#: own message, since the headers are absent by hypothesis.
_SECONDARY_RATE_LIMIT_MARKERS = ("secondary rate limit", "abuse detection")


def _looks_like_secondary_rate_limit(body: bytes | None) -> bool:
    if not body:
        return False
    try:
        text = body.decode("utf-8", errors="replace").lower()
    except Exception:  # noqa: BLE001 -- an undecodable body simply is not a match
        return False
    return any(marker in text for marker in _SECONDARY_RATE_LIMIT_MARKERS)


class GitHubApiClient:
    """Bounded transport for the GitHub App API.

    There is no ``base_url`` parameter by design. ``opener``, ``monotonic``
    and ``sleep`` are injectable purely so tests need no socket and no wall
    clock; production uses the module defaults.
    """

    def __init__(
        self,
        *,
        config: GitHubJitConfig,
        token: str,
        opener: Callable[[urllib.request.Request, float], Any] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._config = config
        # Never an attribute that a default dataclass/exception repr could
        # reach: __repr__ below is explicit and omits it entirely.
        self.__token = token
        self._opener = opener or self._build_default_opener()
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep or time.sleep
        # The WORKER's budget is anchored once, at construction -- one client
        # is built per worker invocation. Anchoring per call instead would
        # hand every individual call a fresh full worker_timeout_seconds, so
        # a worker already past its deadline would keep issuing requests that
        # its own invocation cannot outlive; the successor would then see an
        # in-flight call it believed had stopped, which is exactly the
        # "a local lease alone is not proof that a timed-out network
        # operation stopped" hazard (design section 6). Callers needing a
        # fresh budget construct a fresh client.
        self._budget_deadline = self._monotonic() + float(config.worker_timeout_seconds)

    @property
    def budget_seconds(self) -> float:
        """The worker budget this client was built with."""
        return float(self._config.worker_timeout_seconds)

    def __repr__(self) -> str:
        return f"GitHubApiClient(host={GITHUB_API_HOST!r}, api_version={GITHUB_API_VERSION!r})"

    __str__ = __repr__

    # -- opener -------------------------------------------------------------

    @staticmethod
    def default_opener_handlers() -> list[Any]:
        """The handler chain the production opener is built from. Exposed so
        the redirect suppression can be asserted without a network call."""
        opener = urllib.request.build_opener(_NoRedirectHandler)
        return list(opener.handlers)

    def _build_default_opener(self) -> Callable[[urllib.request.Request, float], Any]:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        return lambda request, timeout: opener.open(request, timeout=timeout)

    # -- public API ---------------------------------------------------------

    def get_repository(self, *, owner: str, repo: str) -> ApiResult:
        """Read one repository (Metadata read)."""
        return self._json_call(
            method="GET",
            url=f"{GITHUB_REST_BASE}/repos/{_segment(owner)}/{_segment(repo)}",
            body=None,
            deadline=self._new_deadline(),
        )

    def get_repository_by_id(self, *, repository_id: int | str) -> ApiResult:
        """Resolve a SAVED NUMERIC REPOSITORY ID to the repository as it is
        NOW (Metadata read, which every lane's token holds).

        The revoke worker is given only an entitlement key
        (``org_id/repository_id/user_id``) -- immutable ids, because names are
        renameable and transferable -- so it has no name to address
        ``/repos/{owner}/{repo}`` by. ``GET /repositories/{id}`` is keyed on
        the id the system stored, and a renamed repository still resolves.
        The caller must check ``id`` and ``owner.id`` before trusting the
        ``name`` it returns.
        """
        if isinstance(repository_id, bool) or not isinstance(repository_id, int):
            try:
                numeric = int(str(repository_id).strip())
            except (TypeError, ValueError):
                return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_repository_id")
        else:
            numeric = repository_id
        return self._json_call(
            method="GET",
            url=f"{GITHUB_REST_BASE}/repositories/{numeric:d}",
            body=None,
            deadline=self._new_deadline(),
        )

    def get_user_by_id(self, *, user_id: int | str) -> ApiResult:
        """Resolve a SAVED NUMERIC USER ID to its CURRENT login (Metadata).

        TASK 18 NEEDS THIS AND THE GRANT PATH DOES NOT. Both the GraphQL
        collaborators filter and the REST collaborator endpoints address a
        user BY LOGIN, and a login is renameable. At grant time the login is
        fresh, resolved from the organization's SAML identities moments
        earlier. At REVOKE time it can be hours or days stale:

        * a stale login makes the direct-role walk complete with no match --
          a FALSE ABSENT, which is exactly the input that must never reach a
          delete decision; and
        * the PUT/DELETE itself 404s, which is UNKNOWN, so cleanup never
          confirms and the lease never ends.

        ``GET /user/{account_id}`` is the ONLY lookup keyed on the immutable
        id, which is what this system actually stored. It is deliberately not
        ``resolve_identity_fresh``: that enumerates organization SAML
        identities and needs ``members:read``, which the revoke lane does not
        hold -- so on that lane the call is UNAVAILABLE and would fail for
        every revocation, which Task 15's rules turn into a permanently stuck
        lease rather than a clean refusal.

        A ``404`` is UNKNOWN like every other 404 here, and that matters more
        than usual: read as "the account is gone" it would justify skipping
        cleanup entirely.
        """
        # Pre-call, mirroring delete_repository_invitation: an id that is not
        # a plain integer must never be interpolated into a path. The
        # offending value is NOT echoed.
        if isinstance(user_id, bool) or not isinstance(user_id, int):
            try:
                numeric = int(str(user_id).strip())
            except (TypeError, ValueError):
                return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_user_id")
        else:
            numeric = user_id
        return self._json_call(
            method="GET",
            url=f"{GITHUB_REST_BASE}/user/{numeric:d}",
            body=None,
            deadline=self._new_deadline(),
        )

    def get_collaborator_permission(self, *, owner: str, repo: str, username: str) -> ApiResult:
        """Read a collaborator's permission (Administration read).

        NOTE for Tasks 15/17/18: the ``permission``/``role_name`` this returns
        is GitHub's HIGHEST EFFECTIVE role across every source, NOT the direct
        role (design section 6). It cannot serve as the saved direct baseline;
        Task 15 owns the source-specific method.
        """
        return self._json_call(
            method="GET",
            url=(
                f"{GITHUB_REST_BASE}/repos/{_segment(owner)}/{_segment(repo)}"
                f"/collaborators/{_segment(username)}/permission"
            ),
            body=None,
            deadline=self._new_deadline(),
        )

    def put_collaborator_permission(
        self, *, owner: str, repo: str, username: str, role: BuiltInRole | str
    ) -> ApiResult:
        """Set a collaborator's DIRECT repository role (Administration write).

        Attempted at most ONCE. There is no automatic retry here on any
        status, including 5xx and timeouts: a mutation that timed out may
        still apply remotely, so retrying is Task 19's decision under
        quarantine, not the transport's.
        """
        try:
            resolved = BuiltInRole(role)
        except ValueError:
            # Pre-call refusal: the opener is never reached, hence
            # NOT_ATTEMPTED. The offending value is NOT echoed.
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="unsupported_role")
        permission = ROLE_TO_PERMISSION[resolved]
        body = json.dumps({"permission": permission}).encode("utf-8")
        result = self._json_call(
            method="PUT",
            url=(f"{GITHUB_REST_BASE}/repos/{_segment(owner)}/{_segment(repo)}/collaborators/{_segment(username)}"),
            body=body,
            deadline=self._new_deadline(),
        )
        return self._classify_put_collaborator(result)

    def get_installation(self, *, installation_id: str, deadline: float) -> ApiResult:
        """Read ONE installation's own record, including the permissions the
        App actually holds (App JWT only).

        NOT the same question as a token's scope. A minted installation
        token's ``permissions`` echoes what was REQUESTED, so a lane minted
        ``administration: read`` cannot learn that the installation holds
        ``write`` -- which is why the sync lane's picker was empty. This
        endpoint answers it, and rejects a lane token with 401.

        EXACTLY ONE HTTP ATTEMPT, and that is the point of not routing
        through ``_json_call``. ``_json_call`` delegates to
        ``_attempt_with_safe_retries``, which retries a GET up to
        ``MAX_GET_ATTEMPTS`` (4) with backoff -- up to ~20s against a 30s
        Lambda. This call is an OPTIONAL enrichment of a token that has
        already been minted: it may never delay the broker's response, and
        the retry that matters happens at the next sync five minutes later,
        not inside this invocation.

        ``deadline`` is REQUIRED and has no default: the caller owns the
        bound, and a forgotten argument must be a TypeError rather than a
        silent full-budget call. It is compared against this client's own
        ``_monotonic`` clock (the same one every other call on this client
        shares) -- an ABSOLUTE point on that clock, not a duration. A caller
        holding a duration converts it with
        ``self._monotonic() + duration_seconds``; Task 2 anchors this one
        the same way ``_new_deadline`` anchors the worker budget, just
        independently and strictly smaller, so this lookup can never itself
        consume the budget a mint depends on.
        """
        remaining = self._remaining(deadline)
        if remaining <= 0:
            # Never touches the opener: a purely local refusal, matching
            # _attempt_with_safe_retries' own attempt==0 semantics.
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="deadline_exhausted")
        raw = self._attempt(
            method="GET",
            url=f"{GITHUB_REST_BASE}/app/installations/{_segment(str(installation_id))}",
            body=None,
            timeout=min(float(self._config.github_http_timeout_seconds), remaining),
        )
        if raw.outcome is not CallOutcome.SUCCESS:
            # Same classification and redaction every other failed call
            # gets -- only the retry loop is skipped.
            return self._result_from_raw(raw)
        # _result_from_raw deliberately never sets `data` (Task 13's
        # rate-limit-signal fix left success-body parsing to _json_call's own
        # 2xx branch, which this call bypasses along with the retry loop).
        # Replicate only the parsing this call needs: a successful body must
        # still decode, and an empty or malformed 2xx body is UNKNOWN, never
        # reported as data=None/complete=True (unknown-as-absent at body
        # level), matching _json_call's own rule for the identical shapes.
        if not raw.body:
            return ApiResult(
                CallOutcome.UNKNOWN,
                reason="empty_response_body",
                status=raw.status,
                retry_after_seconds=raw.signals.retry_after_seconds,
                rate_limit_remaining=raw.signals.remaining,
                rate_limit_reset=raw.signals.reset,
            )
        payload = self._decode_json(raw.body)
        if payload is _MALFORMED:
            return ApiResult(
                CallOutcome.UNKNOWN,
                reason="malformed_response",
                status=raw.status,
                retry_after_seconds=raw.signals.retry_after_seconds,
                rate_limit_remaining=raw.signals.remaining,
                rate_limit_reset=raw.signals.reset,
            )
        return ApiResult(
            CallOutcome.SUCCESS,
            status=raw.status,
            data=payload,
            complete=True,
            retry_after_seconds=raw.signals.retry_after_seconds,
            rate_limit_remaining=raw.signals.remaining,
            rate_limit_reset=raw.signals.reset,
        )

    def delete_collaborator(self, *, owner: str, repo: str, username: str) -> ApiResult:
        """Remove a DIRECT collaborator assignment (Administration write).

        Attempted at most once, as for PUT.

        A ``204`` here is ``SUCCESS`` with reason
        ``endpoint_reports_no_direct_collaborator``: the endpoint is
        idempotent and returns ``204`` even when the user was never a direct
        collaborator, so Task 18 must NOT read it as proof that a managed
        grant existed and was removed. A ``404`` is ``UNKNOWN``, never
        confirmed removal (spec section 7).
        """
        result = self._json_call(
            method="DELETE",
            url=(f"{GITHUB_REST_BASE}/repos/{_segment(owner)}/{_segment(repo)}/collaborators/{_segment(username)}"),
            body=None,
            deadline=self._new_deadline(),
        )
        if result.outcome is CallOutcome.SUCCESS:
            return dataclasses.replace(result, reason="endpoint_reports_no_direct_collaborator")
        return result

    def delete_repository_invitation(self, *, owner: str, repo: str, invitation_id: int | str) -> ApiResult:
        """Cancel a repository invitation (Administration write).

        Exists because ``CallOutcome.INVITATION`` would otherwise be an
        unactionable outcome: this module is the only code that talks to
        github.com, and spec section 7 requires the created invitation be
        cancelled under the same durable intent. Task 17 feeds this the
        ``invitation_id`` surfaced by ``put_collaborator_permission``.

        Attempted at most once, like every other mutation. A ``404`` is
        ``UNKNOWN``, not confirmed cancellation -- same reasoning as
        ``delete_collaborator``.
        """
        # Pre-call: an id that is not a plain integer must never be
        # interpolated into a path. The offending value is NOT echoed.
        if isinstance(invitation_id, bool) or not isinstance(invitation_id, int):
            try:
                numeric = int(str(invitation_id).strip())
            except (TypeError, ValueError):
                return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_invitation_id")
        else:
            numeric = invitation_id
        return self._json_call(
            method="DELETE",
            url=(f"{GITHUB_REST_BASE}/repos/{_segment(owner)}/{_segment(repo)}/invitations/{numeric:d}"),
            body=None,
            deadline=self._new_deadline(),
        )

    # -- teams --------------------------------------------------------------

    def get_team(self, *, organization_id: int | str, team_id: int | str) -> ApiResult:
        """Read one team by its numeric ids (Members read)."""
        organization, team = _numeric_id(organization_id), _numeric_id(team_id)
        if organization is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_organization_id")
        if team is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_team_id")
        return self._json_call(
            method="GET",
            url=f"{GITHUB_REST_BASE}/organizations/{organization:d}/team/{team:d}",
            body=None,
            deadline=self._new_deadline(),
        )

    def get_org_membership(self, *, organization_login: str, username: str) -> ApiResult:
        """Read a user's organization membership (Members read)."""
        if not _is_path_name(organization_login):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_organization_login")
        if not _is_path_name(username):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_username")
        return self._json_call(
            method="GET",
            url=f"{GITHUB_REST_BASE}/orgs/{_segment(organization_login)}/memberships/{_segment(username)}",
            body=None,
            deadline=self._new_deadline(),
        )

    def get_team_membership(self, *, organization_id: int | str, team_id: int | str, username: str) -> ApiResult:
        """Read one user's membership of a team (Members read).

        Counts membership through a child team too. A ``404`` is UNKNOWN with
        status 404; ``team_client.is_direct_member`` says when it means absent.
        """
        organization, team = _numeric_id(organization_id), _numeric_id(team_id)
        if organization is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_organization_id")
        if team is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_team_id")
        if not _is_path_name(username):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_username")
        return self._json_call(
            method="GET",
            url=f"{GITHUB_REST_BASE}/organizations/{organization:d}/team/{team:d}/memberships/{_segment(username)}",
            body=None,
            deadline=self._new_deadline(),
        )

    def add_team_member(self, *, organization_id: int | str, team_id: int | str, username: str) -> ApiResult:
        """Add a user to a team as a member (Members write), attempted once.

        SUCCESS means only that GitHub answered: a user outside the
        organization is answered ``pending``. Read the answer with
        ``team_client.membership_state``.
        """
        organization, team = _numeric_id(organization_id), _numeric_id(team_id)
        if organization is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_organization_id")
        if team is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_team_id")
        if not _is_path_name(username):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_username")
        return self._json_call(
            method="PUT",
            url=f"{GITHUB_REST_BASE}/organizations/{organization:d}/team/{team:d}/memberships/{_segment(username)}",
            body=b'{"role":"member"}',
            deadline=self._new_deadline(),
        )

    def remove_team_member(self, *, organization_id: int | str, team_id: int | str, username: str) -> ApiResult:
        """Remove a user from a team (Members write), attempted once. A ``404``
        is UNKNOWN, never a confirmed removal."""
        organization, team = _numeric_id(organization_id), _numeric_id(team_id)
        if organization is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_organization_id")
        if team is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_team_id")
        if not _is_path_name(username):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_username")
        return self._json_call(
            method="DELETE",
            url=f"{GITHUB_REST_BASE}/organizations/{organization:d}/team/{team:d}/memberships/{_segment(username)}",
            body=None,
            deadline=self._new_deadline(),
        )

    def cancel_org_invitation(self, *, organization_login: str, invitation_id: int | str) -> ApiResult:
        """Cancel a pending organization invitation (Members write), attempted once."""
        if not _is_path_name(organization_login):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_organization_login")
        invitation = _numeric_id(invitation_id)
        if invitation is None:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="invalid_invitation_id")
        return self._json_call(
            method="DELETE",
            url=f"{GITHUB_REST_BASE}/orgs/{_segment(organization_login)}/invitations/{invitation:d}",
            body=None,
            deadline=self._new_deadline(),
        )

    def create_installation_access_token(
        self,
        *,
        installation_id: str,
        permissions: dict[str, str],
        repository_ids: Sequence[int] | None = None,
    ) -> ApiResult:
        """Mint an installation access token (TASK 13, the credential broker).

        THIS METHOD LIVES HERE, not in ``broker.py``, because this module's
        contract is that it is the ONLY code in the feature that talks to
        github.com. Riding ``_json_call`` means the mint inherits the pinned
        host, redirect suppression, the request/response byte caps, the
        one-attempt-only rule for a non-GET, and the whole redaction
        discipline -- four security properties a second urllib call site
        would have had to reimplement.

        The ``Authorization: Bearer`` header this client already sends is the
        correct header for an App JWT as well as for an installation token,
        so the broker constructs this client with the JWT as ``token``. The
        JWT itself is never logged (see ``_attempt``) and never appears in a
        ``repr`` (see ``__repr__``).

        Attempted at most ONCE, like every other non-GET here. A POST that
        timed out may still have minted a token remotely; retrying would burn
        the App's token-issuance budget -- which spec section 3 requires be
        reserved for cleanup -- on a call whose outcome is unknown.

        ``repository_ids`` is OMITTED from the body when None, which is the
        only way to ask for installation-wide scope; the sync lane needs
        that, and the two mutation lanes always pass exactly one id. This
        method does NOT verify that the response matches the request: GitHub
        silently downgrades permissions the App lacks and can widen the
        repository list, and deciding what to do about that is a policy
        question the broker owns (see ``broker._verify_token_scope``).
        """
        body: dict[str, Any] = {"permissions": dict(permissions)}
        if repository_ids is not None:
            body["repository_ids"] = [int(value) for value in repository_ids]
        return self._json_call(
            method="POST",
            url=f"{GITHUB_REST_BASE}/app/installations/{_segment(installation_id)}/access_tokens",
            body=json.dumps(body).encode("utf-8"),
            deadline=self._new_deadline(),
        )

    def list_paginated(self, *, path: str) -> PaginatedResult:
        """Walk a REST collection to completion.

        ``complete`` is True only when the walk ran out of ``next`` links
        within the caps and the budget. An off-host ``next`` link is refused
        (``untrusted_host``) and makes the walk incomplete rather than
        silently ending it -- an attacker-supplied ``Link`` header must not be
        able to turn a large catalog into a "complete" short one.
        """
        deadline = self._new_deadline()
        separator = "&" if "?" in path else "?"
        url: str | None = f"{GITHUB_REST_BASE}{path}{separator}per_page={_REST_PER_PAGE}"
        items: list[Any] = []
        started = self._monotonic()
        pages = 0
        max_page_bytes = 0

        def result(*args: Any, **kwargs: Any) -> PaginatedResult:
            return PaginatedResult(
                *args,
                **kwargs,
                pages=pages,
                max_page_bytes=max_page_bytes,
                elapsed_seconds=self._monotonic() - started,
            )

        for _page in range(MAX_REST_PAGES):
            if url is None:
                return result(CallOutcome.SUCCESS, complete=True, items=tuple(items))
            if not _require_trusted_url(url):
                return result(
                    _walk_outcome(CallOutcome.NOT_ATTEMPTED, requests_issued=_page > 0),
                    complete=False,
                    items=tuple(items),
                    reason="untrusted_host",
                )
            raw = self._attempt_with_safe_retries(method="GET", url=url, body=None, deadline=deadline)
            pages += 1
            max_page_bytes = max(max_page_bytes, len(raw.body or b""))
            if raw.outcome is not CallOutcome.SUCCESS:
                return result(
                    _walk_outcome(raw.outcome, requests_issued=_page > 0),
                    complete=False,
                    items=tuple(items),
                    reason=raw.reason,
                    status=raw.status,
                    retry_after_seconds=raw.signals.retry_after_seconds,
                    rate_limit_remaining=raw.signals.remaining,
                    rate_limit_reset=raw.signals.reset,
                )
            payload = self._decode_json(raw.body)
            if payload is _MALFORMED:
                return result(CallOutcome.UNKNOWN, complete=False, items=tuple(items), reason="malformed_response")
            if not isinstance(payload, list):
                return result(CallOutcome.UNKNOWN, complete=False, items=tuple(items), reason="malformed_response")
            items.extend(payload)
            url = _parse_next_link(raw.link_header)
            if url is None:
                return result(CallOutcome.SUCCESS, complete=True, items=tuple(items))

        return result(CallOutcome.UNKNOWN, complete=False, items=tuple(items), reason="pagination_cap_exceeded")

    def execute_graphql(self, *, query: str, variables: dict) -> ApiResult:
        """POST one GraphQL document.

        A response carrying a non-empty ``errors`` array is a PARTIAL
        response: ``data`` is DISCARDED and the outcome is ``UNKNOWN``. This
        is the "a GraphQL partial response is not a complete catalog" rule --
        returning the partial data would let a caller treat a truncated
        result as authoritative, which is the same defect class as reading a
        404 as absence. Task 1's probe reached the same conclusion; the
        ``graphql_errors`` reason string is shared with it deliberately.
        """
        deadline = self._new_deadline()
        # Structural refusal BEFORE a socket is opened, mirroring the Task 1
        # probe. Every GitHub mutation in this feature goes through the REST
        # collaborator endpoints, which are individually auditable; a GraphQL
        # mutation would be an unaudited second write path. A single document
        # can define several operations, so it is refused if ANY operation in
        # it is a mutation, even alongside an innocent query. The document is
        # NOT echoed in the reason.
        if _GRAPHQL_MUTATION_KEYWORD.search(query):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="mutation_document_refused")
        try:
            body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        except (TypeError, ValueError):
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="unserializable_request")
        if len(body) > MAX_REQUEST_BYTES:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="request_body_too_large")

        # Mutations were refused above, so what reaches here is a read and one
        # bounded retry on a timeout / transient 5xx is safe.
        raw = self._attempt_with_safe_retries(
            method="POST", url=GITHUB_GRAPHQL_URL, body=body, deadline=deadline, graphql_read_retry=True
        )
        if raw.outcome is not CallOutcome.SUCCESS:
            return self._result_from_raw(raw)
        payload = self._decode_json(raw.body)
        if payload is _MALFORMED or not isinstance(payload, dict):
            return ApiResult(CallOutcome.UNKNOWN, reason="malformed_response", status=raw.status)
        if payload.get("errors"):
            # Diagnostic detail added here is intentionally narrow (see
            # ``_summarize_graphql_errors``): ``type``/``path``/count are
            # schema structure, safe to log; ``message``/``extensions``/
            # ``locations`` are free text from GitHub that may quote the
            # query document or echo identity data, and are never read here.
            # ``data_present`` records whether this was GraphQL's partial-
            # response shape (status 200, non-empty errors, non-null data) --
            # informational only, it does NOT change the classification below:
            # the outcome stays UNKNOWN/graphql_errors and ``data`` is still
            # discarded, exactly as before this diagnostic was added.
            logger.warning(
                "github_jit_client: GraphQL response carried errors; treating as UNKNOWN %s data_present=%s",
                _summarize_graphql_errors(payload.get("errors")),
                payload.get("data") is not None,
            )
            return ApiResult(CallOutcome.UNKNOWN, reason="graphql_errors", status=raw.status)
        data = payload.get("data")
        if data is None:
            return ApiResult(CallOutcome.UNKNOWN, reason="graphql_no_data", status=raw.status)
        return ApiResult(CallOutcome.SUCCESS, status=raw.status, data=data, complete=True)

    def paginate_graphql(
        self,
        *,
        query: str,
        variables: dict,
        extract: Callable[[dict], GraphQLPage],
    ) -> PaginatedResult:
        """Walk a GraphQL cursor connection to completion.

        Like the REST walk: ``complete`` is True only when ``hasNextPage``
        reached False within the caps and the budget. A page that fails, a
        page carrying ``errors``, or a capped walk all yield
        ``complete=False`` -- design section 6 requires publishing only
        complete snapshots.
        """
        cursor: str | None = None
        nodes: list[Any] = []

        for _page in range(MAX_GRAPHQL_PAGES):
            page_variables = dict(variables)
            page_variables["after"] = cursor
            result = self.execute_graphql(query=query, variables=page_variables)
            if result.outcome is not CallOutcome.SUCCESS:
                # Log-only: WHICH page of the walk failed and how many nodes
                # had already been collected. ``execute_graphql`` already
                # logged the errors[] detail for a graphql_errors failure;
                # this adds the walk-level position, since "page 1 of 13
                # failed" and "page 9 of 13 failed" point at different causes
                # (a systemic rejection vs. a single bad node late in the
                # walk) and neither the returned ``PaginatedResult`` nor the
                # per-page warning carries page position today.
                logger.warning(
                    "github_jit_client: GraphQL paginated walk stopped page_index=%d nodes_so_far=%d reason=%s",
                    _page,
                    len(nodes),
                    result.reason,
                )
                return PaginatedResult(
                    _walk_outcome(result.outcome, requests_issued=_page > 0),
                    complete=False,
                    items=tuple(nodes),
                    reason=result.reason,
                    status=result.status,
                    retry_after_seconds=result.retry_after_seconds,
                    rate_limit_remaining=result.rate_limit_remaining,
                    rate_limit_reset=result.rate_limit_reset,
                )
            try:
                page = extract(result.data)
            except Exception as error:  # noqa: BLE001 -- an unexpected response shape must become UNKNOWN, never a partial "complete" snapshot
                logger.warning(
                    "github_jit_client: GraphQL page extraction failed (exception_class=%s)",
                    type(error).__name__,
                )
                return PaginatedResult(
                    CallOutcome.UNKNOWN, complete=False, items=tuple(nodes), reason="malformed_response"
                )
            nodes.extend(page.nodes)
            if not page.has_next_page:
                return PaginatedResult(CallOutcome.SUCCESS, complete=True, items=tuple(nodes))
            if not page.end_cursor:
                # hasNextPage true with no cursor: the walk cannot continue,
                # and what we hold is therefore not a complete catalog.
                return PaginatedResult(CallOutcome.UNKNOWN, complete=False, items=tuple(nodes), reason="cursor_missing")
            cursor = page.end_cursor

        return PaginatedResult(
            CallOutcome.UNKNOWN, complete=False, items=tuple(nodes), reason="pagination_cap_exceeded"
        )

    # -- internals ----------------------------------------------------------

    def remaining_budget(self) -> float:
        """Seconds left of the worker budget."""
        return self._remaining(self._budget_deadline)

    def _new_deadline(self) -> float:
        """The absolute budget every call on this client shares, anchored at
        construction from the configured worker timeout -- never a literal
        here, and never re-anchored per call (see ``__init__``)."""
        return self._budget_deadline

    def _remaining(self, deadline: float) -> float:
        return deadline - self._monotonic()

    def _json_call(self, *, method: str, url: str, body: bytes | None, deadline: float) -> ApiResult:
        if body is not None and len(body) > MAX_REQUEST_BYTES:
            return ApiResult(CallOutcome.NOT_ATTEMPTED, reason="request_body_too_large")
        raw = self._attempt_with_safe_retries(method=method, url=url, body=body, deadline=deadline)
        if raw.outcome is not CallOutcome.SUCCESS:
            return self._result_from_raw(raw)
        # TASK 13 FIX. Every return below now carries the rate-limit signals.
        # They previously appeared ONLY on the failure path
        # (``_result_from_raw``), so a SUCCESSFUL call reported
        # rate_limit_remaining=None -- which made this module's own §9 handoff
        # claim ("surfaced on every result so Tasks 19/20 can reserve budget
        # for expiry") false for exactly the 2xx responses that carry the
        # freshest numbers. Task 13's revocation reserve observes the header
        # on a SUCCESSFUL mint, so the gap was load-bearing: the floor could
        # never be reached, and the reserve was silently inert.
        signals = raw.signals
        if not raw.body:
            if raw.status in _NO_CONTENT_STATUSES:
                return ApiResult(
                    CallOutcome.SUCCESS,
                    status=raw.status,
                    data=None,
                    complete=True,
                    retry_after_seconds=signals.retry_after_seconds,
                    rate_limit_remaining=signals.remaining,
                    rate_limit_reset=signals.reset,
                )
            # A 200 promising a representation and delivering nothing is
            # malformed. Reporting data=None/complete=True would say "here is
            # the whole answer: nothing" -- unknown-as-absent at body level.
            return ApiResult(
                CallOutcome.UNKNOWN,
                reason="empty_response_body",
                status=raw.status,
                retry_after_seconds=signals.retry_after_seconds,
                rate_limit_remaining=signals.remaining,
                rate_limit_reset=signals.reset,
            )
        payload = self._decode_json(raw.body)
        if payload is _MALFORMED:
            # Even a 2xx whose body will not parse is UNKNOWN: we cannot
            # confirm what the server did.
            return ApiResult(
                CallOutcome.UNKNOWN,
                reason="malformed_response",
                status=raw.status,
                retry_after_seconds=signals.retry_after_seconds,
                rate_limit_remaining=signals.remaining,
                rate_limit_reset=signals.reset,
            )
        return ApiResult(
            CallOutcome.SUCCESS,
            status=raw.status,
            data=payload,
            complete=True,
            retry_after_seconds=signals.retry_after_seconds,
            rate_limit_remaining=signals.remaining,
            rate_limit_reset=signals.reset,
        )

    def _attempt_with_safe_retries(
        self,
        *,
        method: str,
        url: str,
        body: bytes | None,
        deadline: float,
        graphql_read_retry: bool = False,
    ) -> _RawResponse:
        """Run one attempt, retrying ONLY safe reads and only within budget.

        GETs are retried up to ``MAX_GET_ATTEMPTS``. Every other method -- PUT,
        DELETE, the token mint POST -- gets exactly one attempt. The single
        exception is ``execute_graphql``'s POST, which opts in with
        ``graphql_read_retry`` AFTER its mutation refusal: it gets ONE retry
        (``MAX_GRAPHQL_READ_ATTEMPTS``), and ``_RETRYABLE_REASONS`` limits that
        to a timeout / transport failure, a 5xx or a throttle that names a
        ``Retry-After`` fitting the remaining budget, still bounded by it.

        Side effect: the retry is client-wide, so the grant worker's reads
        (``resolve_identity_fresh``, the baseline collaborator walk) retry too
        and share one budget with the mutation that follows; a mutation left
        with no budget becomes ``NOT_ATTEMPTED``, which is safe.
        """
        retryable_method = method == "GET"
        if retryable_method:
            max_attempts = MAX_GET_ATTEMPTS
        elif graphql_read_retry:
            max_attempts = MAX_GRAPHQL_READ_ATTEMPTS
        else:
            max_attempts = 1

        raw = _RawResponse(CallOutcome.UNKNOWN, "deadline_exhausted", None, None, _EMPTY_SIGNALS)
        for attempt in range(max_attempts):
            remaining = self._remaining(deadline)
            if remaining <= 0:
                if attempt == 0:
                    # Never called the opener -- a purely local refusal.
                    return _RawResponse(CallOutcome.NOT_ATTEMPTED, "deadline_exhausted", None, None, _EMPTY_SIGNALS)
                return raw
            timeout = min(float(self._config.github_http_timeout_seconds), remaining)
            raw = self._attempt(method=method, url=url, body=body, timeout=timeout)
            if raw.reason not in _RETRYABLE_REASONS or attempt == max_attempts - 1:
                return raw
            if graphql_read_retry and not retryable_method and raw.reason == "rate_limited":
                # GitHub's guidance is to wait before retrying a throttle. Retry
                # a GraphQL throttle only when it NAMES a wait that fits the
                # remaining budget; a header-less throttle (secondary limit,
                # primary exhaustion) would only be repeated into the limit.
                wait = raw.signals.retry_after_seconds
                if wait is None or float(wait) >= self._remaining(deadline):
                    return raw
            if not self._backoff(raw, deadline, attempt):
                return raw
        return raw

    def _backoff(self, raw: _RawResponse, deadline: float, attempt: int) -> bool:
        """Sleep before a GET retry. Honours GitHub's own ``Retry-After``
        guidance, but never sleeps past the remaining budget -- expiry work
        must keep its reserve. Returns False when no budget remains."""
        remaining = self._remaining(deadline)
        if remaining <= 0:
            return False
        guidance = raw.signals.retry_after_seconds
        wanted = float(guidance) if guidance is not None else _BASE_BACKOFF_SECONDS * (2**attempt)
        delay = min(wanted, remaining)
        if delay <= 0:
            return False
        self._sleep(delay)
        return self._remaining(deadline) > 0

    def _attempt(self, *, method: str, url: str, body: bytes | None, timeout: float) -> _RawResponse:
        """One HTTP attempt, classified. No log line here interpolates the
        URL, the body, or ``str(exc)``."""
        request = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {self.__token}",
                "Accept": _ACCEPT,
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
                "Content-Type": "application/json",
                "User-Agent": "cloud-access-bot-github-jit",
            },
            method=method,
        )
        try:
            response = self._opener(request, timeout)
        except urllib.error.HTTPError as error:
            return self._classify_http_error(error)
        except Exception as error:  # noqa: BLE001 -- any transport failure shape must become UNKNOWN, never a guess
            # Exception CLASS only. str(error) can embed the URL (and for an
            # HTTPError, request detail); the token is never interpolated.
            logger.warning(
                "github_jit_client: transport failure (method=%s, exception_class=%s)",
                method,
                type(error).__name__,
            )
            return _RawResponse(CallOutcome.UNKNOWN, "transport_failure", None, None, _EMPTY_SIGNALS)

        try:
            with response:
                status = int(getattr(response, "status", 0) or 0)
                headers = getattr(response, "headers", None)
                signals = _rate_limit_signals(headers)
                body_bytes = response.read(MAX_RESPONSE_BYTES + 1)
        except Exception as error:  # noqa: BLE001 -- a truncated/failed read is UNKNOWN, not a partial success
            logger.warning("github_jit_client: response read failure (exception_class=%s)", type(error).__name__)
            return _RawResponse(CallOutcome.UNKNOWN, "transport_failure", None, None, _EMPTY_SIGNALS)

        if len(body_bytes) > MAX_RESPONSE_BYTES:
            # Capped on bytes actually read, so an understated Content-Length
            # cannot defeat the limit.
            return _RawResponse(CallOutcome.UNKNOWN, "response_too_large", status, None, signals)

        outcome, reason, status = self._classify_status(status, signals)
        link_header = None
        if headers is not None:
            try:
                link_header = headers.get("Link")
            except Exception:  # noqa: BLE001 -- a hostile header mapping must not break classification
                link_header = None
        return _RawResponse(outcome, reason, status, body_bytes, signals, link_header)

    @staticmethod
    def _classify_status(status: int, signals: _RateLimitSignals) -> tuple[CallOutcome, str | None, int]:
        if 200 <= status < 300:
            return (CallOutcome.SUCCESS, None, status)
        if 300 <= status < 400:
            # Reaching here means a redirect surfaced rather than being
            # followed -- which is the intent. It is UNKNOWN because the
            # request was not served.
            return (CallOutcome.UNKNOWN, "unexpected_redirect", status)
        if status in (403, 429) and signals.indicates_throttling:
            return (CallOutcome.UNKNOWN, "rate_limited", status)
        if status == 429:
            return (CallOutcome.UNKNOWN, "rate_limited", status)
        if status == 404:
            # NEVER "absent": 404 covers both "no such assignment" and "this
            # installation cannot see the repository" (spec section 7).
            return (CallOutcome.UNKNOWN, "not_found_or_inaccessible", status)
        if status in _DEFINITE_REJECTION_REASONS:
            return (CallOutcome.REJECTED, _DEFINITE_REJECTION_REASONS[status], status)
        if status >= 500:
            return (CallOutcome.UNKNOWN, "server_error", status)
        return (CallOutcome.UNKNOWN, "unexpected_status", status)

    def _classify_http_error(self, error: urllib.error.HTTPError) -> _RawResponse:
        status = int(getattr(error, "code", 0) or 0)
        signals = _rate_limit_signals(getattr(error, "headers", None))
        try:
            # Capped: an error body is attacker-influenced too.
            body = error.read(MAX_RESPONSE_BYTES + 1)
        except Exception:  # noqa: BLE001 -- an unreadable error body only costs us detail, never classification
            body = b""
        if len(body) > MAX_RESPONSE_BYTES:
            body = b""
        outcome, reason, status = self._classify_status(status, signals)
        if status == 403 and outcome is CallOutcome.REJECTED and _looks_like_secondary_rate_limit(body):
            # A header-less secondary-rate-limit 403: retryable, not terminal.
            outcome, reason = CallOutcome.UNKNOWN, "rate_limited"
        # str(error) embeds the request URL -- never logged.
        logger.warning("github_jit_client: HTTP %s classified as %s/%s", status, outcome.value, reason)
        return _RawResponse(outcome, reason, status, body, signals, None)

    @staticmethod
    def _result_from_raw(raw: _RawResponse) -> ApiResult:
        return ApiResult(
            raw.outcome,
            reason=raw.reason,
            status=raw.status,
            retry_after_seconds=raw.signals.retry_after_seconds,
            rate_limit_remaining=raw.signals.remaining,
            rate_limit_reset=raw.signals.reset,
        )

    @staticmethod
    def _decode_json(body: bytes | None) -> Any:
        if not body:
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            # The body itself is NEVER logged: it can echo caller data.
            return _MALFORMED

    @staticmethod
    def _classify_put_collaborator(result: ApiResult) -> ApiResult:
        """Detect the unexpected-invitation response.

        Spec section 7: "A grant returning an invitation is an unexpected
        outcome for this scope: do not mark active; reconcile and cancel the
        created invitation under the same durable intent." GitHub returns
        ``201`` with a repository-invitation body when the target is not yet
        a collaborator it can add directly. That is NOT a grant: the user
        holds no role until they accept. Task 17 branches on
        ``CallOutcome.INVITATION`` and cancels ``invitation_id``.

        The decision is made on the STATUS, which is what this endpoint uses
        to signal the outcome: ``201`` = invitation created (no role held),
        ``204`` = existing collaborator updated in place (plain SUCCESS). The
        body is consulted only to extract ``invitation_id``; a ``201`` whose
        body is empty, a list, or lacks ``invitee`` is STILL an invitation,
        just one that cannot be cancelled automatically.
        """
        # The 201 test comes FIRST, and deliberately does not require
        # outcome is SUCCESS. A 201 with an empty body is classified
        # UNKNOWN/empty_response_body by the generic JSON path -- correct for
        # a read, wrong here, because for THIS endpoint the status alone is a
        # complete signal that an invitation was created. The endpoint
        # contract outranks the generic body rule; returning UNKNOWN would
        # lose the invitation reason and any chance to reconcile it.
        if result.status != _HTTP_CREATED:
            return result
        # STATUS decides; the body only refines the id. Gating on body shape
        # instead let 201s with {}, no body, a list, or an id-without-invitee
        # reach the caller as OBSERVED_SUCCESS -- "grant active" for a user who
        # holds no role until they accept, with the invitation left
        # uncancellable because invitation_id was None.
        data = result.data
        invitation_id = None
        if isinstance(data, dict):
            raw_id = data.get("id")
            if isinstance(raw_id, int) and not isinstance(raw_id, bool):
                invitation_id = raw_id
        return dataclasses.replace(
            result,
            outcome=CallOutcome.INVITATION,
            reason="unexpected_invitation",
            invitation_id=invitation_id,
            # An invitation is not a complete answer to "grant this role":
            # the role is not held until the invitee accepts.
            complete=False,
        )


class _Malformed:
    """Sentinel distinguishing "body did not parse" from a legitimate JSON
    ``null``. A bare ``None`` would conflate the two."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<malformed>"


_MALFORMED = _Malformed()
