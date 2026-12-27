"""Submission entry points for the access-request lifecycle.

This module owns the *entry* half of the lifecycle -- turning a validated
payload into a durable provisional record, resuming that record's delivery, and
routing it to the approval path -- while ``src.core.approvals`` owns the
resolution half. Everything here is built OVER the durable machinery in
``src.services.submission_delivery`` and ``src.services.dynamo``; this module
adds no persistence of its own.

Two things are load-bearing and easy to break:

**Idempotency identities are frozen per source.** The Slack modal path derives
its request ID with ``submission_delivery.derive_submission_identity`` and the
re-request path with its own ``re_request:...`` string. Both are byte-frozen --
request IDs built from them already exist in DynamoDB, so re-deriving them
through :func:`build_idempotency_identity` would silently orphan live records.
:func:`build_idempotency_identity` therefore serves ONLY the newer
``api``/``web``/``mcp`` sources, and ``_IDEMPOTENCY_PREFIXES`` deliberately has
no ``slack`` entry.

**The Slack ack budget is three seconds.** :func:`begin_submission` runs before
``ack()`` on the modal path, so it performs exactly one DynamoDB call on the
happy path, plus one keyed read when a duration was requested (the Slack
adapter's pre-ack over-ask check against the role catalog). Do not add a
read-back "for safety" -- ``create_or_get_submission_request`` already
reconciles ambiguous puts internally.

Collaborators are resolved through private keyword-only injection points
(``_persist``, ``_auto_approve``, ``_send_approval_request``). Slack adapters
pass their own module-level names so that their patches stay load-bearing;
every default resolves through the owning module at call time.
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone

from src.core import approvals as core_approvals
from src.core import audit
from src.core.errors import IdempotencyConflict, PolicyViolation
from src.core.flags import is_enabled
from src.core.github_requests import refuse_github_provider
from src.core.request_replacement import replacement_permitted
from src.core.sandbox_gate import require_sandbox_access_allowed
from src.core.provider_gate import OP_REQUEST, require_provider_enabled
from src.core.policies import check_eligibility
from src.core.slack_identity import resolve_slack_user_id
from src.core.sources import SOURCES  # noqa: F401 -- re-exported, see below
from src.core.sources import validate_source
from src.models.request import AccessRequest
from src.services import dynamo as dynamo_service
from src.services import notifications as notifications_service
from src.services import submission_delivery as submission_delivery_service
from src.services.dynamo import (
    get_access_request,
    get_account,
    query_requests_by_status,
    query_requests_by_status_created_after,
)
from src.services.revocation import validate_requested_duration, validate_role_policy

logger = logging.getLogger(__name__)

# SOURCES now lives in src.core.sources (the neutral shared home, since
# src.core.grants needs the same vocabulary and importing this module from
# grants would be the more awkward direction -- requests already imports
# approvals, which grants must stay free of). Re-imported above under its own
# name so existing callers of ``core_requests.SOURCES`` keep working.

# Per-source namespaces for idempotency tokens supplied by NON-Slack callers.
#
# There is intentionally no "slack" entry: the Slack modal path and the
# re-request path keep their own frozen derivations (see the module docstring).
# Adding one here would not merely be redundant -- routing those paths through
# this helper would change their request IDs and break idempotency against
# records already in the table.
_IDEMPOTENCY_PREFIXES = {
    "api": "cloud-access-api-request:",
    "web": "cloud-access-web-request:",
    "mcp": "cloud-access-mcp-request:",
}

_IMMUTABLE_PAYLOAD_MISMATCH = "existing request does not match immutable submission payload"

#: How many ``pending`` pages the duplicate guard will walk. Pending rows are
#: few by nature (each is an unanswered approval), so this is a safety stop
#: against an unbounded walk, not an expected limit. Exhausting it LOGS rather
#: than silently truncating, so a genuinely huge pending backlog is visible
#: instead of quietly disabling the guard.
_DUPLICATE_SCAN_MAX_PAGES = 10

#: Rows per page of the duplicate scan.
_DUPLICATE_SCAN_PAGE_SIZE = 100

DUPLICATE_BLOCKING_STATUSES = ("pending", "processing", "grant_pending")


def row_blocks_new_request(candidate: AccessRequest) -> bool:
    """The guard's per-row blocking rule, status only (identity is the walk's job).

    Shared with core.request_replacement, which classifies the row that beat a
    lost replacement write: the two MUST agree, or a lost race could let a new
    request through past a row this guard would have refused on.
    """
    status = getattr(candidate, "status", None)
    if status not in DUPLICATE_BLOCKING_STATUSES:
        return False
    if status == "processing" and not core_approvals.processing_lease_is_live(candidate):
        return False
    # An alerted or manual-review grant_pending row is owned by an operator:
    # reconciliation no longer re-drives it and deny only accepts
    # pending/failed, so blocking on it would lock the requester out of the
    # account with nothing that ever clears it.
    if status == "grant_pending" and (candidate.reconciliation_alerted_at or candidate.reconciliation_manual_review_at):
        return False
    return True


def pending_request_for_account(
    requester_email,
    account_id,
    *,
    exclude_request_id=None,
    also_exclude=(),
) -> AccessRequest | None:
    """This requester's open or in-flight request for this account, if any.

    PURE decision input: it reads, and writes and audits nothing. Called from
    BOTH enforcement sites -- :func:`create_request` (api/web/mcp) and
    ``submission_delivery._resolve_submission_snapshot`` (the Slack path,
    which is where an email first exists at all, since ``build_provisional``
    hardcodes ``user_email=""`` and ``initialize_submission_request`` is what
    writes the resolved one). One site is not enough: ``create_request`` alone
    lets every Slack request through. This mirrors exactly how
    ``check_eligibility`` handles the same split.

    Blocks on ``DUPLICATE_BLOCKING_STATUSES`` only (pending, a processing row
    whose lease is still live, grant_pending that reconciliation still owns --
    a row with ``reconciliation_alerted_at`` or ``reconciliation_manual_review_at``
    is an operator's and does NOT block, or the requester would be locked out
    indefinitely). ``approved`` is terminal success
    and ``granted`` is intermediate -- neither blocks -- and a live grant
    deliberately does not block, because re-requesting inside the expiry window
    is a supported flow (``RequestAgainButton``).

    ``exclude_request_id`` skips one row INSIDE the walk, which is where the
    exclusion has to happen rather than in the caller. The index returns
    NEWEST FIRST (``ScanIndexForward=False``), and at the Slack seam this
    request is already persisted as ``pending`` and is therefore the newest
    matching row -- so a caller comparing the returned id against its own
    would see only itself, find nothing else, and skip the guard entirely.

    ``also_exclude`` skips further ids inside the same walk. It exists for the
    replace path's "is there any OTHER blocker" walk.

    Queried on the ``by_status`` GSI and post-filtered here, never a Scan:
    ``services/dynamo.py`` documents that a ``user_email``-keyed GSI would
    reject EVERY submission (``build_provisional`` writes ``""``, and DynamoDB
    rejects a PutItem whose GSI key attribute is the empty string).
    """
    # casefold(), matching api/routers/requests.py and api/mcp_tools.py's
    # _normalize_email -- NOT lower(). A blank on either side returns None:
    # build_provisional writes user_email="" for every source, and treating
    # two blanks as a match would refuse an unrelated requester's first ask.
    email = requester_email.strip().casefold() if isinstance(requester_email, str) else ""
    account = account_id.strip() if isinstance(account_id, str) else ""
    if not email or not account:
        return None

    excluded = frozenset(i for i in (exclude_request_id, *also_exclude) if i)
    for status in DUPLICATE_BLOCKING_STATUSES:
        found = _first_blocking_row(status, email, account, excluded)
        if found is not None:
            return found
    return None


def _first_blocking_row(status, email, account, excluded) -> AccessRequest | None:
    start_key = None
    for _ in range(_DUPLICATE_SCAN_MAX_PAGES):
        page, start_key = query_requests_by_status(
            status,
            limit=_DUPLICATE_SCAN_PAGE_SIZE,
            start_key=start_key,
        )
        for candidate in page:
            if candidate.request_id in excluded:
                continue
            # Re-asserted on the ROW, not only the query key, so a future
            # caller or a mis-keyed page cannot widen the guard to approved.
            if candidate.status != status or not row_blocks_new_request(candidate):
                continue
            candidate_email = (candidate.user_email or "").strip().casefold()
            if not candidate_email:
                continue
            if candidate_email == email and (candidate.account_id or "").strip() == account:
                return candidate
        if start_key is None:
            return None
    logger.warning(
        "Duplicate-request guard stopped after %d pages of %s requests",
        _DUPLICATE_SCAN_MAX_PAGES,
        status,
    )
    return None


#: Rollout flag for the recent-identical-grant rule below.
RECENT_IDENTICAL_FLAG = "requests.refuse_recent_identical_grant"

#: A new request identical to one filed this recently is a double submit, not
#: an extension. Prod data (30 days, 1165 grants): 63 identical overlapping
#: pairs. 8 were < 60 s apart (max 57 s) and all were double submissions; 3
#: were 60 s to 10 min apart (intent unknown); 52 were >= 10 min apart
#: (extensions). 120 s covers the double submits with margin and an extension
#: that early gains nothing, so refusing it costs nothing.
RECENT_IDENTICAL_WINDOW_SECONDS = 120

#: Statuses of an earlier identical request that make a new one a double
#: submit: the grant exists or is being made. Walked on by_status bounded by
#: created_at, so each walk reads only rows from the last two minutes.
#: Decision D2 (approved/granted do not block in general) is untouched: this
#: rule is time-bounded.
#: processing and grant_pending are normally refused first by the per-account
#: guard at both sites, but not always: at the Slack seam that guard returns
#: only the NEWEST blocker and skips it when it is newer than the request being
#: redriven, so an older in-flight identical row behind it is reachable here.
RECENT_IDENTICAL_STATUSES = ("approved", "granted", "finalizing", "processing", "grant_pending")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_created_at(value) -> datetime | None:
    """A request's ISO-8601 created_at as an aware datetime, or None if unparseable.

    The recent-identical window is anchored on the request's OWN creation time,
    so a redrive minutes later measures the same window as the first attempt.
    None makes the helper fall back to wall-clock now (today's behavior of the
    window, never a refusal and never a crash); the existing duplicate guard
    only compares created_at as strings and has no parse to fail.
    """
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        logger.warning("Unparseable created_at for the recent-identical window; using wall-clock now")
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _recent_identical_match(
    candidate, status, email, account, cloud_provider, permission, exclude_request_id, before_created_at
) -> bool:
    if candidate.request_id == exclude_request_id or candidate.status != status:
        return False
    if before_created_at is not None and not candidate.created_at < before_created_at:
        return False
    if status in DUPLICATE_BLOCKING_STATUSES and not row_blocks_new_request(candidate):
        return False
    return (
        (candidate.user_email or "").strip().casefold() == email
        and (candidate.account_id or "").strip() == account
        and candidate.cloud_provider == cloud_provider
        and candidate.permission == permission
    )


def recent_identical_request(
    requester_email,
    cloud_provider,
    account_id,
    permission,
    *,
    exclude_request_id=None,
    before_created_at=None,
    now=None,
) -> AccessRequest | None:
    """This requester's identical grant request filed within the last two minutes, if any.

    PURE decision input, like :func:`pending_request_for_account`, and called
    from the same two enforcement sites (create_request and the Slack seam) so
    they cannot disagree. Flag off or killed returns None before any read.

    Identical means the same requester (casefolded email, blank never
    matches), cloud provider, account and permission exactly as stored.
    Processing and grant_pending rows are judged by :func:`row_blocks_new_request`
    (a dead lease, or an operator-owned row, does not block).
    ``before_created_at`` keeps the Slack seam's redrive rule: a request only
    loses to an OLDER one. ``now`` anchors the window; the Slack seam passes the
    request's own created_at (a redrive is minutes later), create_request leaves
    it at wall-clock because the request is created moments after this call.

    A hit on the (eventually consistent) GSI is re-read with a consistent get
    and judged again before it refuses, per query_requests_by_status_created_after.
    """
    if not is_enabled(RECENT_IDENTICAL_FLAG):
        return None
    email = requester_email.strip().casefold() if isinstance(requester_email, str) else ""
    account = account_id.strip() if isinstance(account_id, str) else ""
    if not email or not account or not permission or not cloud_provider:
        return None

    cutoff = ((now or _utc_now()) - timedelta(seconds=RECENT_IDENTICAL_WINDOW_SECONDS)).isoformat()
    for status in RECENT_IDENTICAL_STATUSES:
        start_key = None
        for _ in range(_DUPLICATE_SCAN_MAX_PAGES):
            page, start_key = query_requests_by_status_created_after(
                status,
                cutoff,
                limit=_DUPLICATE_SCAN_PAGE_SIZE,
                start_key=start_key,
            )
            for candidate in page:
                if not _recent_identical_match(
                    candidate, status, email, account, cloud_provider, permission, exclude_request_id, before_created_at
                ):
                    continue
                confirmed = get_access_request(candidate.request_id, consistent=True)
                if confirmed is not None and _recent_identical_match(
                    confirmed, status, email, account, cloud_provider, permission, exclude_request_id, before_created_at
                ):
                    return confirmed
                logger.info(
                    "recent_identical.candidate_contradicted candidate_request_id=%s",
                    candidate.request_id,
                )
            if start_key is None:
                break
        else:
            logger.warning(
                "Recent-identical-grant guard stopped after %d pages of %s requests",
                _DUPLICATE_SCAN_MAX_PAGES,
                status,
            )
    return None


def recent_identical_refusal_message(earlier: AccessRequest) -> str:
    expiry = f", expires {earlier.expires_at}" if earlier.expires_at else ""
    return (
        f"You already requested {earlier.permission} on account {earlier.account_id} a moment ago "
        f"(request {earlier.request_id}, status {earlier.status}{expiry}). It was not submitted twice."
    )


def _duplicate_refusal_message(duplicate: AccessRequest, account_id: str) -> str:
    head = (
        f"You already have an open request for account {account_id} "
        f"(request {duplicate.request_id}, submitted {duplicate.created_at}). "
    )
    if duplicate.status == "pending":
        return head + "Wait for it to be approved or denied before asking again."
    return head + "It is being granted right now; you will get a message when access is ready. Do not submit it again."


#: src.api.principal.OAUTH_ACTOR_TYPE -- the actor_type every OAuth principal
#: (console or DCR) carries. A literal because core may not import src.api;
#: pinned equal by tests/core/test_create_request_replace_classification.py.
#: NOT "user": c28b0d6 required "user", which no console request carries, so
#: its web replacement path never fired.
_OAUTH_ACTOR_TYPE = "oauth_user"


def submitted_by_requester(actor, actor_type, requester_email) -> bool:
    """Positive proof that the calling principal IS the requester (threat model M4).

    An admin may name another user's email (api.routers.write_requests._resolve_requester);
    that request must not be able to replace the other user's pending row.
    Absent/blank/other actor types are NOT proof.
    """
    if actor_type != _OAUTH_ACTOR_TYPE:
        return False
    if not isinstance(actor, str) or not actor.strip():
        return False
    if not isinstance(requester_email, str) or not requester_email.strip():
        return False
    return actor.strip().casefold() == requester_email.strip().casefold()


def _validate_source(source) -> str:
    """Reject anything that is not a known source, INCLUDING absent/None.

    Every call site in this module (``begin_submission``, ``create_request``,
    ``build_idempotency_identity``) requires a concrete source -- none of them
    have a legacy-absent case to preserve -- so this stays stricter than
    :func:`src.core.sources.validate_source`, which lets ``None``/blank
    through for ``core.grants.revoke``'s looser, audit-log-only contract.
    """
    if source is None or (isinstance(source, str) and not source.strip()):
        raise ValueError(f"unknown submission source: {source!r}")
    return validate_source(source)


def build_idempotency_identity(source: str, token: str) -> tuple[str, str]:
    """Return ``(request_id, submission_identity)`` for a non-Slack caller.

    Only ``api``, ``web`` and ``mcp`` are derivable here. ``slack`` is rejected
    on purpose: that path's identity is frozen in
    ``submission_delivery.derive_submission_identity``.
    """
    _validate_source(source)
    prefix = _IDEMPOTENCY_PREFIXES.get(source)
    if prefix is None:
        raise ValueError(f"source {source!r} has no derivable idempotency identity")
    if not isinstance(token, str) or not token.strip():
        raise ValueError("idempotency_token must be a non-empty string")
    identity = f"{prefix}{token.strip()}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, identity)), identity


def build_provisional(
    *,
    request_id: str,
    submission_identity: str,
    slack_user_id: str,
    provider: str,
    account_id: str,
    role: str,
    justification: str,
    source: str = None,
    requested_duration_hours: int = None,
    origin_source: str = None,
    self_submitted: bool = None,
) -> AccessRequest:
    """Build the in-memory provisional record; performs no I/O.

    ``source`` is stored as-is (including ``None``) on the built record.
    ``from_item`` preserves the same None-means-legacy distinction, so a
    caller that omits ``source`` produces a record indistinguishable from one
    hydrated from a pre-Task-7 DynamoDB item; readers coerce that to
    ``"slack"`` at their own call sites (``request.source or "slack"``).

    ``requested_duration_hours`` is likewise stored as-is and, like ``source``,
    is intentionally NOT part of ``src.services.dynamo._SUBMISSION_IMMUTABLE_FIELDS``:
    every record already in the live table predates this field, so folding it
    into that comparison would make every reconciliation of a live record
    mismatch.

    ``origin_source`` records the ancestor's submission surface on a
    re-request (see ``src.handlers.re_request``) and is audit-only -- it is
    stored as-is, is likewise NOT an immutable-payload field, and no decision
    path may read it. ``source`` remains the single answer to "which surface
    submitted THIS request".

    ``self_submitted`` is stored only when it is exactly ``True`` (proof the
    submitter was the requester); anything else is dropped so absence always
    means "not proven". Like ``source`` it is NOT an immutable-payload field.
    """
    request = AccessRequest.create(
        user_email="",
        slack_user_id=slack_user_id,
        account_id=account_id,
        cloud_provider=provider,
        permission=role,
        justification=justification,
        request_id=request_id,
        source=source,
        requested_duration_hours=requested_duration_hours,
        origin_source=origin_source,
        self_submitted=True if self_submitted is True else None,
    )
    request.submission_identity = submission_identity
    request.submission_delivery_status = "initializing"
    request.submission_delivered_destinations = []
    return request


def begin_submission(
    *,
    request_id: str,
    submission_identity: str,
    slack_user_id: str,
    provider: str,
    account_id: str,
    role: str,
    justification: str,
    source: str = "slack",
    requested_duration_hours: int = None,
    origin_source: str = None,
    self_submitted: bool = None,
    _persist=None,
    _gate_dynamodb_resource=None,
) -> AccessRequest:
    """Durably create-or-reconcile the provisional submission.

    Exactly one DynamoDB call on the happy path -- the Slack modal path calls
    this before ``ack()`` and Slack's budget is three seconds. EXCEPT for
    provider ``aws``: the sandbox gate adds one consistent catalog read first.
    The Slack modal passes its ack-bounded resource as ``_gate_dynamodb_resource``
    (default None = the default resource) and re-checks its deadline inside
    ``_persist``, so the gate read plus the write stay inside the ack window.

    ``source`` is validated against :data:`SOURCES` and persisted on the
    provisional record. It is intentionally NOT part of the immutable
    submission payload compared by ``create_or_get_submission_request``
    (``src.services.dynamo._SUBMISSION_IMMUTABLE_FIELDS``): records already in
    the table predate this field and have no ``source``, so folding it into
    that comparison would make every reconciliation of a live record mismatch.

    ``origin_source`` is the ancestor's surface on a re-request. It is
    validated by the same vocabulary but is AUDIT-ONLY: the approval ladder
    reads ``source`` and never this. Keeping them separate is the point --
    see the class comment on ``AccessRequest.origin_source``.
    """
    _validate_source(source)
    require_provider_enabled(provider, OP_REQUEST)
    # Before the row is persisted: a pool account is refused with nothing written.
    require_sandbox_access_allowed(provider, account_id, dynamodb_resource=_gate_dynamodb_resource)
    # The LOOSE validator: unlike ``source``, ``origin_source`` has a genuine
    # absent case -- a re-request whose ancestor predates the source field,
    # and every non-re-request submission, which has no ancestor at all.
    validate_source(origin_source)
    provisional = build_provisional(
        request_id=request_id,
        submission_identity=submission_identity,
        slack_user_id=slack_user_id,
        provider=provider,
        account_id=account_id,
        role=role,
        justification=justification,
        source=source,
        requested_duration_hours=requested_duration_hours,
        origin_source=origin_source,
        self_submitted=self_submitted,
    )
    persist = _persist or dynamo_service.create_or_get_submission_request

    try:
        result = persist(provisional)
    except ValueError as error:
        # The one ValueError this call raises for a *payload* disagreement is a
        # true idempotency conflict: same token, different immutable fields.
        # Everything else (transport failures, RuntimeError) propagates as-is so
        # the caller does not ack a submission that was never stored.
        if _IMMUTABLE_PAYLOAD_MISMATCH in str(error):
            raise IdempotencyConflict(_IMMUTABLE_PAYLOAD_MISMATCH) from error
        raise

    stored = _stored_from_persist_result(result)
    return stored if stored is not None else provisional


def _stored_from_persist_result(result) -> AccessRequest | None:
    """Extract the stored record from a ``(request, created)`` pair.

    Test doubles and older callers may return something other than the pair;
    treat anything unrecognized as "no stored record to prefer". That is safe
    because ``create_or_get_submission_request`` only returns a stored record
    whose immutable payload already matches the provisional.
    """
    if isinstance(result, AccessRequest):
        return result
    if isinstance(result, tuple) and len(result) == 2:
        stored = result[0]
        if isinstance(stored, AccessRequest):
            return stored
    return None


def resume_submission(
    client,
    request_id: str,
    *,
    expected: AccessRequest = None,
    owner_id: str = None,
    actor: str = None,
    actor_type: str = None,
    _process=None,
) -> AccessRequest | None:
    """Resume the durable outbox for ``request_id``.

    A thin delegation to ``submission_delivery.process_submission_request``,
    signature-compatible with the redrive path. Transient initialization
    failures propagate untouched and unconverted: the request stays
    ``initializing`` and Lambda's retry / the redrive path re-attempts it.
    Catching them here would convert a recoverable blip into a lost request.

    ``actor``/``actor_type`` identify who is credited with ``request.created``
    on the emitted audit row. Both are keyword-only and default to ``None`` so
    every existing caller (the Slack modal path, the re-request path) is
    unaffected: when omitted, the actor defaults to ``request.user_email or
    request.slack_user_id`` and the actor_type defaults to ``"user"`` --
    byte-identical to this function's behavior before these parameters
    existed. Callers that DO know their principal (``create_request``, for
    non-Slack sources) pass both explicitly so the audit row carries the real
    actor_type (``"user"`` / ``"api_key"``) instead of a hardcoded one.
    """
    process = _process or submission_delivery_service.process_submission_request
    request = process(
        client,
        request_id,
        expected=expected,
        owner_id=owner_id,
    )
    if request is not None:
        # Emitted here, not in begin_submission: begin_submission is fenced to
        # exactly one DynamoDB call by the Slack 3s ack budget (see the module
        # docstring), and user_email is only populated on this lazy side.
        #
        # This is the ONLY place that emits request.created for ANY source
        # (Slack, api, web) -- callers (e.g. the write API router) must NOT
        # emit their own request.created, or the same request_id ends up with
        # two rows under different actor_types (see the phase-4 defect fix).
        resolved_actor = actor or (request.user_email or request.slack_user_id)
        resolved_actor_type = actor_type or "user"
        try:
            audit.emit(
                "request.created",
                resolved_actor,
                resolved_actor_type,
                provider=request.cloud_provider,
                request_id=request.request_id,
                details={
                    "account_id": request.account_id,
                    "role": request.permission,
                    "source": request.source or "slack",
                },
            )
        except Exception:  # pragma: no cover - emit already swallows
            logger.warning("Audit emission raised unexpectedly for request.created")
    return request


def post_manual_approval_fallback(
    client,
    request: AccessRequest,
    *,
    engine_incomplete: str | None = None,
    _send_approval_request=None,
) -> None:
    """Post the normal Approve/Deny message when auto-approve did not grant access.

    ``engine_incomplete`` marks the case where auto-approve WAS authorized and
    ran but could not finish the grant; the message then says so."""
    send = _send_approval_request or notifications_service.send_approval_request
    account_name = request.submission_account_name
    channel = request.submission_approval_channel
    admin_user_ids = request.submission_admin_user_ids or []
    if not isinstance(account_name, str) or not account_name.strip():
        logger.error(
            "Cannot post manual approval fallback: missing account name for %s",
            request.request_id,
        )
        return
    if not isinstance(channel, str) or not channel.strip():
        logger.error(
            "Cannot post manual approval fallback: missing approval channel for %s",
            request.request_id,
        )
        return
    refs = request.approval_message_refs if isinstance(request.approval_message_refs, list) else []
    notice = next(
        (
            r
            for r in refs
            if isinstance(r, dict)
            and r.get("kind") == "auto_approved"
            and r.get("channel") == channel.strip()
            and isinstance(r.get("ts"), str)
            and r["ts"]
        ),
        None,
    )
    # Only pass notice_ts when a notice exists: tests/test_modals.py pins the
    # exact positional call shape for the no-notice case.
    extra = {"notice_ts": notice["ts"]} if notice else {}
    if engine_incomplete:
        extra["engine_incomplete"] = engine_incomplete
    try:
        posted = send(
            client,
            request,
            account_name,
            channel,
            admin_user_ids,
            request.account_id,
            **extra,
        )
    except Exception:
        logger.error(
            "Manual approval fallback delivery failed for request %s",
            request.request_id,
            exc_info=True,
        )
        return
    _persist_fallback_refs(request.request_id, posted, channel.strip())


def _persist_fallback_refs(request_id: str, posted, channel: str) -> None:
    """Best-effort display metadata: the messages already exist."""
    if not isinstance(posted, list):
        return
    refs = [
        {"channel": r["channel"], "ts": r["ts"], "kind": "approval"}
        for r in posted
        if isinstance(r, dict) and isinstance(r.get("channel"), str) and isinstance(r.get("ts"), str)
    ]
    if not refs:
        return
    try:
        dynamo_service.append_approval_message_refs(request_id, refs)
        if refs[0]["channel"] == channel:
            dynamo_service.update_approval_message_coordinates(
                request_id, channel_id=refs[0]["channel"], message_ts=refs[0]["ts"]
            )
    except Exception as error:
        logger.warning("Could not record the fallback message refs (exception_class=%s)", type(error).__name__)


def route_approval(
    client,
    request: AccessRequest,
    *,
    _auto_approve=None,
    _post_fallback=None,
) -> AccessRequest:
    """Route a delivered submission down the auto-approve or manual path.

    When the global auto-approve toggle is on, the durable delivery already
    posted a buttonless audit notice instead of the Approve/Deny message, so the
    grant runs here. ``_auto_approve`` returns True once the engine (or its
    reconciliation loop) owns the outcome -- see
    ``core_approvals.AUTO_APPROVE_EFFECTIVE_STATUSES``; only on False does this
    fall back to the normal manual approval message.

    The manual-fallback notification failure path never raises -- the submission
    itself is already durable, and a failed courtesy message must not trigger a
    retry that would re-deliver it (see ``post_manual_approval_fallback``).

    ``_auto_approve`` itself is NOT guarded here: the default,
    ``core_approvals.auto_approve``, already wraps its own body so it never
    raises, but this is an injection point, and a future collaborator plugged
    in through it must have its exceptions -- including ``Transient`` -- reach
    the caller rather than being downgraded to a silent manual fallback. This
    is the one lazy listener whose Lambda retry is the durability mechanism
    (see ``resume_submission``); swallowing here would defeat that for
    anything raised through this seam.
    """
    if request.submission_message_kind != "auto_approved":
        return request

    auto = _auto_approve or core_approvals.auto_approve
    fallback = _post_fallback or post_manual_approval_fallback
    # Whatever callable was injected ends up in core_approvals.auto_approve,
    # which leaves its verdict here; clear before and always consume after so a
    # warm container never carries one run's marker into the next.
    core_approvals.take_engine_incomplete(request.request_id)
    try:
        granted = auto(client, request.request_id)
    finally:
        state = core_approvals.take_engine_incomplete(request.request_id)
    if not granted:
        if state:
            fallback(client, request, engine_incomplete=state)
        else:
            fallback(client, request)
    return request


def create_request(
    *,
    requester_email: str,
    provider: str,
    account_id: str,
    role: str,
    justification: str,
    source: str,
    idempotency_token: str,
    slack_user_id: str = None,
    client=None,
    actor: str = None,
    actor_type: str = None,
    requested_duration_hours: int = None,
) -> AccessRequest:
    """Create and deliver a request in one phase, for non-Slack callers.

    Slack's two-phase modal flow (ack, then lazy resume) calls
    :func:`begin_submission` / :func:`resume_submission` / :func:`route_approval`
    directly instead; this composition exists for callers with no ack budget.

    ``slack_user_id`` is resolved from ``requester_email`` via the
    ``src.core.slack_identity.resolve_slack_user_id`` seam when absent:
    delivery, approval and the requester DM are all still addressed by Slack
    ID, so a request without one could be stored but never delivered. The
    Slack modal path passes an explicit ``slack_user_id`` and so never spends
    a lookup here.

    This resolution MUST happen before ``begin_submission`` -- do not move it.
    ``slack_user_id`` is one of the ``_SUBMISSION_IMMUTABLE_FIELDS`` and
    ``_delivery_destinations`` asserts ``requester_target == slack_user_id``,
    so resolving late would write a record whose identity could not then be
    corrected. Resolving first also means an unresolvable requester
    (``PolicyViolation``) performs zero durable writes, leaving the caller's
    ``Idempotency-Key`` reusable once that person has a Slack account.

    It does NOT need to precede ``build_idempotency_identity``, which now runs
    EARLIER than this resolution (above the duplicate guard, which needs the
    derived ``request_id`` to exclude this request's own row -- see that
    guard's comment). An older version of this paragraph forbade that move;
    the prohibition was over-broad. The derivation is a pure ``uuid5`` over
    ``(source, token)`` and never reads ``slack_user_id``, so hoisting it
    changes no identity -- which matters, because request IDs derived from it
    already exist in DynamoDB. The real constraint was always about the
    durable write, not the derivation.

    One behavioural consequence of that hoist is deliberate: because
    ``build_idempotency_identity`` validates its inputs (it raises
    ``ValueError`` on a blank token or a non-derivable source), a caller who
    sends BOTH a blank ``Idempotency-Key`` and some other invalid field now
    hears about the blank key first, where previously the other error
    surfaced. A malformed idempotency key is a malformed request, so failing
    fast on it is the intended precedence; it is pinned by
    ``TestMalformedIdempotencyTokenPrecedence``.

    **Group eligibility is checked before BOTH the Slack lookup and any
    durable write**, for exactly that reason: a refusal then costs zero
    round-trips and zero writes, and the caller's ``Idempotency-Key`` stays
    reusable once an admin has widened the policy. This is one of the two
    enforcement call sites for ``core.policies.check_eligibility`` (the other
    is ``submission_delivery._resolve_submission_snapshot``, which is where
    the Slack path -- whose provisional record hardcodes ``user_email=""`` --
    first HAS an email to check). This site exists because api/web/mcp know
    the requester's email up front, so they can be refused before spending
    anything. The two sites together mean "enforced in core once" is ONE
    FUNCTION, not one call site; ``check_eligibility`` itself is pure, so the
    duplicate call these paths make on the allow path (here, then again in the
    snapshot) writes and audits nothing twice.

    ``requester_email`` is accepted but reserved as far as the *stored
    record* goes -- it is not wired into ``build_provisional``, which
    hardcodes ``user_email=""`` for every source. That keeps an api-vs-slack
    record identical apart from identity-derived fields; that structural
    parity is itself covered by ``TestSourceParityContract``. Here,
    ``requester_email`` is used only as the resolver's lookup key.

    ``client`` is required despite the ``=None`` default (kept only so the
    keyword-only signature reads naturally at call sites): a ``None`` client
    would otherwise reach ``resume_submission`` -> ``process_submission_request``
    and fail deep inside the delivery machinery instead of at this boundary.
    It is also required to resolve ``slack_user_id`` when one was not
    supplied.

    ``actor``/``actor_type`` are forwarded to :func:`resume_submission`,
    which is the ONLY place ``request.created`` is emitted -- this function
    never emits its own audit row. Callers (the write API router) MUST pass
    the calling principal's real identity and ``actor_type`` (``"oauth_user"``
    for a console OAuth principal / ``"api_key"``) here instead of emitting a second, redundant
    ``request.created`` row of their own; see the module docstring's note on
    ``resume_submission`` for why a second emit would corrupt attribution.
    """
    _validate_source(source)
    # THE GITHUB BOUNDARY, and the FIRST door -- ahead of eligibility, ahead
    # of the idempotency derivation, ahead of every read. GitHub requests are
    # owned end to end by the GitHub authority (src/github_jit/authority.py),
    # which creates its own immutable snapshot from authenticated submission
    # evidence; a row created here would be one this path can neither execute
    # nor revoke, and design section 4 is explicit that an existing request
    # row is not authorization. Placed first for the same reason the three
    # doors below it are placed where they are: a refusal costs zero reads,
    # zero writes, and leaves the caller's Idempotency-Key reusable.
    #
    # This is a SECOND line of defence, not the only one: the write router
    # refuses a github body before core is reached at all. It is here anyway
    # because create_request is also reachable from the Slack handlers and
    # from any future adapter, and a guard applied to one of two doors is
    # exactly the shape of the Task 20 defect.
    refuse_github_provider(provider, detail=f"(source={source})")
    require_provider_enabled(provider, OP_REQUEST)
    # Ahead of eligibility so a pool account is refused as "not leased" rather
    # than as an eligibility question, and before any write (the caller's
    # Idempotency-Key stays reusable).
    require_sandbox_access_allowed(provider, account_id)
    # The eligibility boundary for api/web/mcp. MUST run before the Slack
    # lookup and before begin_submission -- see the docstring above. The audit
    # row is emitted HERE and not inside check_eligibility, which is
    # deliberately pure because picker filtering calls it once per candidate
    # permission on every dropdown open.
    try:
        check_eligibility(requester_email, provider, account_id, role)
    except PolicyViolation:
        audit.emit(
            "request.eligibility_denied",
            requester_email,
            "user",
            provider=provider,
            details={"account_id": account_id, "role": role, "source": source},
        )
        raise

    # The third pre-write door, placed with the other two for the same reason
    # their comments give: a refusal costs zero writes and leaves the caller's
    # Idempotency-Key reusable. It runs AFTER eligibility so an ineligible
    # requester is told they are ineligible rather than that they have a
    # duplicate.
    #
    # Names the blocking request -- its id and when it was filed -- so the
    # requester can go find it rather than just being told "no".
    #
    # THE SELF-EXCLUSION IS LOAD-BEARING HERE TOO, for a reason the refusal
    # direction alone does not reveal. build_provisional -> AccessRequest.create
    # writes status="pending", so a SUCCESSFUL first attempt leaves exactly the
    # row this guard looks for. A client that timed out and retried with the
    # SAME Idempotency-Key would then be refused with "you already have an open
    # request" instead of replaying to the same result -- silently converting
    # the idempotency contract (create_or_get_submission_request, which exists
    # precisely to make a repeat an idempotent success) into a 4xx.
    #
    # build_idempotency_identity is hoisted above the guard to make that
    # exclusion possible. It is PURE -- a deterministic derivation, no writes,
    # no reads -- so moving it earlier costs nothing and changes no identity.
    # A genuinely different key still gets refused: the exclusion is scoped to
    # this request's own deterministic id, not a blanket bypass.
    #
    # The hoist DOES move one error boundary, deliberately: this call validates
    # its inputs (ValueError on a blank token / non-derivable source), so a
    # blank Idempotency-Key now surfaces ahead of the duration-ceiling and
    # duplicate errors below. A malformed idempotency key is a malformed
    # request; failing fast on it is the intended precedence, pinned by
    # tests/core/test_requests_duplicate_guard.py::TestMalformedIdempotencyTokenPrecedence.
    request_id, submission_identity = build_idempotency_identity(source, idempotency_token)
    # The self proof is STORED on the row (self_submitted) because the snapshot
    # seam, where the replacement write happens, has no actor identity --
    # and a blocker can appear between this check and the seam. Only a
    # first-party console caller can be stamped: source "web" is exactly
    # oauth_user + first_party (api.routers.write_requests.source_for).
    self_submitted = source == "web" and submitted_by_requester(actor, actor_type, requester_email)
    duplicate = pending_request_for_account(
        requester_email,
        account_id,
        exclude_request_id=request_id,
    )
    # CLASSIFY ONLY (threat model M1): a replaceable pending mcp/api blocker
    # falls through to begin_submission; the write is the final act of
    # submission_delivery._resolve_submission_snapshot. A write here would be
    # pre-empted by the seam's own copy of this guard. Any OTHER blocker
    # (one more bounded walk, excluding the target) still refuses here.
    if duplicate is not None and replacement_permitted(duplicate, new_source=source, new_self_submitted=self_submitted):
        duplicate = pending_request_for_account(
            requester_email,
            account_id,
            exclude_request_id=request_id,
            also_exclude=(duplicate.request_id,),
        )
    if duplicate is not None:
        audit.emit(
            "request.duplicate_refused",
            requester_email,
            "user",
            provider=provider,
            details={
                "account_id": account_id,
                "role": role,
                "source": source,
                "blocking_request_id": duplicate.request_id,
            },
        )
        raise PolicyViolation(_duplicate_refusal_message(duplicate, account_id))

    # Independent of the walk above: a replaceable pending row never excuses a
    # request that doubles a grant filed moments ago.
    recent = recent_identical_request(
        requester_email,
        provider,
        account_id,
        role,
        exclude_request_id=request_id,
    )
    if recent is not None:
        audit.emit(
            "request.duplicate_refused",
            requester_email,
            "user",
            provider=provider,
            details={
                "account_id": account_id,
                "role": role,
                "source": source,
                "blocking_request_id": recent.request_id,
                "reason": "recent_identical_grant",
            },
        )
        raise PolicyViolation(recent_identical_refusal_message(recent))

    # The duration ceiling, checked BEFORE any durable write so an over-ask
    # costs nothing and the caller's Idempotency-Key stays reusable -- the same
    # reasoning the eligibility check above is placed here for. The Slack modal
    # runs the identical check pre-ack; this is the equivalent door for
    # api/web/mcp, and without it an over-ask would be stored, then rejected
    # later at _resolve_submission_snapshot, surfacing as a rejected request
    # rather than a 4xx here.
    #
    # This DOES add a DynamoDB read to create_request's happy path when a
    # duration was requested -- acceptable because it only runs in that case,
    # and create_request is the non-Slack path with no three-second ack
    # budget (unlike the modal's pre-ack _over_ask_error, which is a
    # convenience check only).
    #
    # Caught as ValueError, not just RoleCatalogValidationError: validate_role_policy
    # itself raises a bare ValueError ("account must contain exactly one
    # matching role policy") when the account's catalog does not offer this
    # role at all -- a case check_eligibility above does not catch (it is a
    # group/policy decision, not a catalog lookup). RoleCatalogValidationError
    # subclasses ValueError, so this one clause covers both without widening
    # past ValueError: a genuine read failure (a botocore ClientError /
    # NoCredentialsError from get_account) is a different exception type and
    # propagates rather than being swallowed here -- unlike the modal's
    # pre-ack convenience check, this IS the boundary for these doors, and
    # falling through would store an unvalidated duration.
    if requested_duration_hours is not None:
        try:
            account = get_account(account_id)
            role_entry = validate_role_policy(account, provider, role)
            validate_requested_duration(role_entry, requested_duration_hours)
        except ValueError as error:
            raise PolicyViolation(str(error)) from error

    # The email -> Slack-ID seam. MUST run before begin_submission -- see the
    # docstring above. (build_idempotency_identity now runs earlier, above the
    # duplicate guard, which needs the derived request_id to exclude this
    # request's own row. That reordering is safe because the derivation is a
    # pure uuid5 over (source, token) and does not read slack_user_id, so the
    # identity it produces is byte-identical either way -- and identities
    # already in DynamoDB must not change.)
    if not isinstance(slack_user_id, str) or not slack_user_id.strip():
        if client is None:
            raise ValueError("client is required to resolve requester_email to a Slack ID")
        slack_user_id = resolve_slack_user_id(requester_email, client=client)
    if client is None:
        raise ValueError("client is required: submission delivery needs it")

    provisional = begin_submission(
        request_id=request_id,
        submission_identity=submission_identity,
        slack_user_id=slack_user_id,
        provider=provider,
        account_id=account_id,
        role=role,
        justification=justification,
        source=source,
        requested_duration_hours=requested_duration_hours,
        self_submitted=True if self_submitted else None,
    )
    # Pass the record begin_submission just committed/reconciled through as
    # `expected=` so resume_submission verifies the resumed row against it
    # (see process_submission_request's `expected` handling), instead of
    # discarding it and resuming blind.
    processed = resume_submission(
        client,
        request_id,
        expected=provisional,
        actor=actor,
        actor_type=actor_type,
    )
    if processed is None:
        raise RuntimeError("provisional submission is missing")
    return route_approval(client, processed)
