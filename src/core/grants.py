"""The tail end of a grant's lifecycle: queries, notification, and revocation.

``emit_access_ended`` was moved verbatim from ``src.app_revoke``. The rest of
this module is the manual-revocation engine: the read-side queries a caller
needs to find live grants, and :func:`revoke`, which ends one on demand.

Two entries, deliberately: :func:`revoke` is the SURFACE entry (API, SCIM offboarding, the finalize recheck's
callers) and :func:`revoke_now` is the in-group EXECUTOR (provider first, then the row). For an AWS grant on a
sandbox pool account the surface entry queues ``sandbox_retire_request`` on the account's message group instead
of deleting, because the queue is what serialises every removal on a pool account (spec G3). The executor is
what the queue consumer, ``retire_request`` and the closed-mode sweep call, so they never re-enqueue (P8).

The engine is bodyless -- it never sees a Slack payload, only a ``client`` to
notify through, so a Slack shortcut, an API call, and an operator script all
drive the same path.

``src.core`` must never import ``src.handlers`` (enforced by
``tests/core/test_layering.py``).
"""

import logging
import os
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from src.core import audit, sandbox_gate
from src.core.errors import InvalidState, NotFound, Transient
from src.core.github_requests import refuse_github_request
from src.core.lanes import is_lane_provider, lane_alert_names, lane_display_name
from src.core.sandbox import work_hook
from src.core.sandbox.ownership import SETTLED
from src.core.sources import REVOKE_ONLY_SOURCES, validate_source
from src.services.dynamo import (
    latest_agent_credential_expiry,
    REVOCATION_CLEARED_ATTRIBUTES,
    expire_request_for_matching_schedule,
    get_access_request,
    get_account,
    list_requests_by_status_newest_first,
    claim_row_alert,
    release_row_alert,
    revoke_request_for_actor,
    transition_request_status,
)
from src.services import lane_cleanup, lane_request_store
from src.services.deprovision_identity import DEPROVISION_ACTOR, DEPROVISION_ACTOR_TYPE, DEPROVISION_SOURCE
from src.services.grant_execution import execute_revoke_role
from src.services.notifications import (
    build_access_ended_blocks,
    format_actor_for_slack,
    format_account_label,
    resolve_account_name,
)
from src.services.ops_notify import notify_operators as notify_reconciliation_operators
from src.services.providers import get_provider
from src.services.scheduler import cancel_revocation_schedule
from src.services.tombstones import tombstone_grant

logger = logging.getLogger(__name__)

#: Statuses in which a grant may still confer live cloud access. Anything
#: outside this set is already finished (``expired``, ``denied``, ``revoked``)
#: or never started, so revoking it is a no-op the engine refuses.
ACTIVE_GRANT_STATUSES = ("approved", "granted", "finalizing", "grant_pending")


def revocable_statuses(request) -> tuple[str, ...]:
    """The statuses an explicit revoke may act on for ``request``.

    A lane provider's ``processing`` row may already have an add in flight at the lane, so it is revocable too.
    ``ACTIVE_GRANT_STATUSES`` itself stays as it is: it also feeds the console listing.
    """
    if is_lane_provider(request.cloud_provider):
        return ACTIVE_GRANT_STATUSES + ("processing",)
    return ACTIVE_GRANT_STATUSES


def emit_access_ended(
    client,
    request,
    *,
    role_name,
    account_id,
    cloud_provider,
    reason,
    revoked_by=None,
) -> None:
    """Send the "your access has ended" Slack DM. Non-fatal on any failure.

    ``reason`` is used in two shapes: interpolated into the plain-text
    fallback with an em dash and trailing period, and passed bare (no dash,
    no period) to :func:`build_access_ended_blocks`. Both shapes must match
    the caller-visible copy exactly -- this is a straight port of
    ``src.app_revoke``'s inline notify block.

    A revoke passes the revoker separately as ``revoked_by`` with ``reason``
    holding only the optional free text, so the block can mention a Slack id
    while escaping everything else.
    """
    try:
        if request:
            account = get_account(account_id)
            account_name = resolve_account_name(account, account_id)
            account_label = format_account_label(account_name, account_id, cloud_provider)
            phrase = reason
            if revoked_by is not None:
                phrase = f"revoked by {format_actor_for_slack(revoked_by)}"
                if reason:
                    phrase = f"{phrase}: {reason}"
            client.chat_postMessage(
                channel=request.slack_user_id,
                text=f"Your {role_name} access to {account_label} has ended — {phrase}.",
                blocks=build_access_ended_blocks(
                    request.request_id,
                    role_name,
                    account_label,
                    reason,
                    revoked_by,
                ),
            )
    except Exception as error:
        logger.warning(
            "Failed to send expiry notification (exception_class=%s)",
            type(error).__name__,
        )


_REMOVAL_ALERT = "offboarded_removal"

#: What :func:`end_offboarded_grant` achieved.
ACCESS_REMOVED = "removed"
REMOVAL_QUEUED = "queued"
NOT_REMOVED = "failed"


def end_offboarded_grant(request_id: str, *, client, alert_once: bool = False) -> str:
    """Remove the access of a request whose approval was refused because its requester was offboarded.

    Uses the ordinary revoke path. ``REMOVAL_QUEUED`` means a queue consumer has yet to remove it (sandbox pool
    accounts). ``NOT_REMOVED``, with operators alerted, means the access may still be live. A caller which keeps
    retrying passes ``alert_once``.
    """
    try:
        current = get_grant(request_id)
        if current.status == "processing":
            # The provider call has happened; make the row revocable before removing the access.
            transition_request_status(request_id, expected_statuses=("processing",), status="granted")
        ended = revoke(
            request_id,
            DEPROVISION_ACTOR,
            DEPROVISION_SOURCE,
            client=client,
            reason="access de-provisioned in the identity provider during approval",
            actor_type=DEPROVISION_ACTOR_TYPE,
        )
        # A queued revocation returns the request with its status unchanged.
        return ACCESS_REMOVED if ended.status in ("revoked", "expired") else REMOVAL_QUEUED
    except Exception as error:
        if isinstance(error, InvalidState) and error.current_status in ("revoked", "expired"):
            return ACCESS_REMOVED
        logger.error(
            "Could not remove the access of an offboarded requester (request_id=%s, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        _alert_offboarded_removal(client, request_id, once=alert_once)
        return NOT_REMOVED


def _alert_offboarded_removal(client, request_id: str, *, once: bool) -> None:
    """Never raises. With ``once``, one delivered alert per request."""
    claimed_at = datetime.now(timezone.utc)
    claimed = False
    if once:
        try:
            claimed = claim_row_alert(request_id, kind=_REMOVAL_ALERT, now=claimed_at, window=None)
            if not claimed:
                return
        except Exception as error:
            logger.error("Could not claim the removal alert (exception_class=%s)", type(error).__name__)
    try:
        delivered = notify_reconciliation_operators(client, reason="scim_deprovision_failed")
        if claimed and not delivered:
            release_row_alert(request_id, kind=_REMOVAL_ALERT, claimed_at=claimed_at)
    except Exception as error:
        logger.error("Could not alert operators (exception_class=%s)", type(error).__name__)


def list_active_grants(
    *,
    requester_scope: str | None = None,
    requester_filter: str | None = None,
    provider: str | None = None,
    account_id: str | None = None,
    limit: int = 100,
    start_key: dict | None = None,
    statuses: tuple[str, ...] = ACTIVE_GRANT_STATUSES,
) -> tuple[list, dict | None]:
    """Return one page of grants that may still confer live cloud access.

    ``ACTIVE_GRANT_STATUSES`` spans four GSI partitions, so this walks them in
    order and returns a cursor naming *which* status it stopped inside --
    ``{"status": ..., "key": ...}`` -- because a bare ``LastEvaluatedKey``
    could not say which partition to resume.

    Read newest-first within each status partition: this queries
    :func:`src.services.dynamo.list_requests_by_status_newest_first`, the
    ``by_status`` GSI (``created_at`` range key, ``ScanIndexForward=False``),
    not the plain ``status-index`` reader ``list_requests_by_status`` --
    that one stays wired to ``grant_reconciliation`` and is deliberately left
    alone. **ACCEPTED LIMITATION:** ordering is per-status-partition only, not
    global -- every ``approved`` row precedes every ``granted`` row
    regardless of actual recency, because the four statuses are queried and
    concatenated in ``ACTIVE_GRANT_STATUSES`` order, never merged. This is
    acceptable because the non-``approved`` states (``granted``,
    ``finalizing``, ``grant_pending``) are transient, lasting only ~40-60s
    before a grant settles into ``approved`` or expires -- so almost every
    row is in the ``approved`` partition, which IS fully newest-first. A
    k-way merge across partitions was deliberately rejected: it would change
    the cursor shape (``{"status", "key"}``) this function and
    ``TestGrantsCursorShape`` both pin.

    ``requester_scope``, ``requester_filter``, ``provider``, and
    ``account_id`` are **post-filters**: they are not index keys, so they are
    applied after the query returns. ``limit`` therefore bounds how much is
    *read* per status, not how many results come back -- callers must not
    treat a short page as proof the listing is exhausted; only a ``None``
    cursor means that.

    **SECURITY INVARIANT -- READ BEFORE TOUCHING EITHER REQUESTER PARAMETER.**
    ``requester_scope`` and ``requester_filter`` are two DIFFERENT parameters
    on purpose and must never be collapsed into one:

    * ``requester_scope`` is an EXACT match (case-insensitive via
      ``.lower()``, never substring) against ``request.user_email``. It is
      the AUTHORIZATION boundary a non-admin caller is pinned to
      (``routers/grants.py``'s ``effective_requester``). Because it gates
      *authorization*, it must never become a substring test: substring
      matching would let ``alice@corp.com`` see grants belonging to
      ``malice@corp.com`` (a literal substring match), silently widening one
      user's visibility into another's live grants. A blank/``None`` value
      means "no scope restriction" -- callers must never pass a falsy value
      when they mean "restrict to nobody" (the router returns an empty page
      itself in that case rather than calling this function at all).
    * ``requester_filter`` is a case-insensitive SUBSTRING match (mirroring
      ``account_id``/:func:`account_matches_filter`), available ONLY to an
      admin caller narrowing an already-open (unscoped) listing. It carries
      no authorization weight of its own.

    Both may be supplied together (an admin's own ``?requester=`` narrowing
    a scope that happens to also be set) -- each is applied independently, as
    an AND. See :func:`normalize_requester_filter` and
    :func:`requester_matches_filter`.

    ``account_id`` matches as a case-insensitive SUBSTRING, not by equality --
    it is fed straight from what a user types into the console's Account box,
    where an exact match returned an empty page for every partial id. This
    mirrors the name/id substring semantics ``dynamo.get_accounts_by_provider``
    already applies to the pickers. A full id is still a substring of itself,
    so callers passing a complete account id are unaffected; it is trimmed,
    and a whitespace-only value means "no filter" (see
    :func:`normalize_account_filter`).
    """
    wanted_scope = requester_scope.lower() if requester_scope else None
    wanted_filter = normalize_requester_filter(requester_filter)
    wanted_account = normalize_account_filter(account_id)

    statuses = list(statuses)
    resume_key = None
    if start_key is not None:
        resume_status = start_key.get("status")
        resume_key = start_key.get("key")
        if resume_status not in statuses:
            raise ValueError("start_key names an unknown grant status")
        statuses = statuses[statuses.index(resume_status) :]

    grants = []
    for index, status in enumerate(statuses):
        page_key = resume_key if index == 0 else None
        requests, next_key = list_requests_by_status_newest_first(
            status,
            limit=limit,
            start_key=page_key,
        )
        for request in requests:
            # agent_session rows never vend a real cloud credential in this
            # phase (vending_generation="none") -- this listing feeds the
            # human "what's currently granted" surfaces (console, revoke
            # pickers), and an agent_session row showing up there as a live
            # grant would be misleading at best and, via the revoke flow,
            # would route into core.grants.revoke's agent_session branch
            # (no provider call) rather than the human role-revocation path
            # those surfaces assume. Task 12/18 own whatever the eventual
            # agent-grant-listing surface looks like.
            if request.grant_kind == "agent_session":
                continue
            if wanted_scope and request.user_email.lower() != wanted_scope:
                continue
            if not requester_matches_filter(request.user_email, wanted_filter):
                continue
            if provider and request.cloud_provider != provider:
                continue
            if not account_matches_filter(request.account_id, wanted_account):
                continue
            grants.append(request)
        if next_key is not None:
            return grants, {"status": status, "key": next_key}
    return grants, None


def normalize_account_filter(account_id: str | None) -> str | None:
    """The account post-filter needle, or ``None`` for "do not filter".

    Trimmed because this value is fed straight from a text box the user types
    (and pastes) into: a copy-pasted ``" 111111111111 "`` must match the same
    account the picker matched, and a whitespace-only value is truthy in
    Python -- left untrimmed it filtered every row out, producing empty pages
    under a non-null cursor, which reads to a client as "you have reached the
    end". ``web/src/lib/accountSearch.ts`` trims on the client for the same
    reason; the two must agree or the same input behaves differently on either
    side of the wire.

    NO MINIMUM LENGTH, deliberately. A one-character needle matches nearly
    everything and still drives a full fan-out read, but the alternative --
    silently ignoring a filter the user can see themselves typing -- shows a
    list that contradicts the box above it. The debounce that bounds this is
    the client's (``DebouncedTextFilter``, 300ms); if fan-out cost ever needs
    a server-side bound, it belongs in the query budget, not in quietly
    dropping the predicate.
    """
    if not account_id:
        return None
    needle = account_id.strip().lower()
    return needle or None


def account_matches_filter(account_id: str | None, needle: str | None) -> bool:
    """Case-insensitive SUBSTRING match of ``needle`` against an account id.

    ``needle`` must already be normalized by :func:`normalize_account_filter`.
    ONE definition of the rule, shared by ``list_active_grants`` and
    ``routers/requests.py``'s ``_post_filter``: two copies of a matching rule
    drift, and the router is an adapter over core, never a second home for
    the logic (CLAUDE.md).
    """
    if needle is None:
        return True
    return needle in (account_id or "").lower()


def normalize_requester_filter(requester: str | None) -> str | None:
    """The requester post-filter needle, or ``None`` for "do not filter".

    Mirrors :func:`normalize_account_filter` exactly -- trim, then ``.lower()``
    (deliberately NOT ``.casefold()``: see the module-level security invariant
    in :func:`list_active_grants` and ``routers/grants.py``'s
    ``_scope_email``/``_filter_fingerprint``, which must normalize the SAME
    way or a trailing space between two pages of the same query 400s as
    ``invalid_next_token``). A whitespace-only value means "no filter", for
    the same reason as the account filter: left untrimmed it would filter
    every row out, producing an empty page under a non-null cursor that reads
    to a client as "you have reached the end".

    This function is used ONLY for :data:`requester_filter` -- the SUBSTRING
    filter open to admins and console ``requests`` viewers. It must never be used to normalize
    :data:`requester_scope`, the authorization parameter, which is compared
    with plain ``.lower()`` inline (see the security invariant above).
    """
    if not requester:
        return None
    needle = requester.strip().lower()
    return needle or None


def requester_matches_filter(user_email: str | None, needle: str | None) -> bool:
    """Case-insensitive SUBSTRING match of ``needle`` against a requester's email.

    ``needle`` must already be normalized by :func:`normalize_requester_filter`.
    Mirrors :func:`account_matches_filter` exactly. **NEVER use this for
    authorization** -- it is deliberately a substring test, which is exactly
    the property that makes it unsafe as a scope check (``alice@corp.com`` is
    a substring of ``malice@corp.com``). Authorization uses the separate,
    exact-match ``requester_scope`` comparison inline in
    :func:`list_active_grants`.
    """
    if needle is None:
        return True
    return needle in (user_email or "").lower()


def get_grant(request_id: str):
    """Strongly-consistent read of one request. Raises :class:`NotFound`."""
    request = get_access_request(request_id, consistent=True)
    if request is None:
        raise NotFound(f"No access request found for {request_id}")
    return request


def _provider_snapshot_kwargs(request) -> dict:
    """The provider-identifier snapshot recorded at grant time, if complete.

    Mirrors ``src.app_revoke._provider_snapshot_kwargs``' request-only half. A
    partial snapshot is dropped entirely -- the provider then resolves the
    principal itself rather than acting on half-stale identifiers.
    """
    principal_id = getattr(request, "provider_principal_id", None)
    permission_id = getattr(request, "provider_permission_id", None)
    if isinstance(principal_id, str) and principal_id and isinstance(permission_id, str) and permission_id:
        return {
            "provider_principal_id": principal_id,
            "provider_permission_id": permission_id,
        }
    return {}


_MARK_ATTEMPTS = 3
_MARK_RETRYABLE_CODES = frozenset({"TransactionConflictException", "ProvisionedThroughputExceededException"})


def _alert_lane(client, reason: str, request_id: str, what: str, provider_id: str) -> None:
    """One ops alert for a lane revoke; never raises (the revoke's own outcome matters more)."""
    try:
        notify_reconciliation_operators(
            client,
            reason=reason,
            detail=f"{lane_display_name(provider_id)} request {request_id}: {what}. Check the group membership.",
            lane_names=lane_alert_names(provider_id),
        )
    except Exception as error:
        logger.error("Could not send the %s ops alert (exception_class=%s)", reason, type(error).__name__)


def _parse_instant(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def _mark_and_schedule_lane_followup(request, client, *, followup_target_arn: str | None):
    """Write the end-intent mark, then schedule the follow-up remove when the mark's image needs one.

    ``lane_add_until`` is read only from the mark's returned image: the commit clears it. A mark write that hits a
    transaction conflict is retried and then surfaces as ``Transient``; it is never swallowed. A failed schedule
    alerts and the revoke carries on (the drift report is the backstop). Returns the mark's image.
    """
    marked = None
    for attempt in range(_MARK_ATTEMPTS):
        try:
            marked = lane_request_store.mark_lane_end_requested(
                request.request_id,
                requested_at=datetime.now(timezone.utc).isoformat(),
                expected_statuses=revocable_statuses(request),
            )
            break
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if code not in _MARK_RETRYABLE_CODES:
                raise
            logger.warning("lane_revoke.mark_conflict attempt=%d code=%s", attempt + 1, code)
    else:
        raise Transient(
            f"Could not record the end of {request.request_id}; try again",
            reason_code="lane_mark_failed",
        )
    if marked is None:
        raise InvalidState(f"Request {request.request_id} left its active state before revocation was recorded")
    add_until = _parse_instant(marked.lane_add_until)
    mark_at = _parse_instant(marked.lane_end_requested_at)
    if add_until is None or mark_at is None or add_until <= mark_at:
        return marked
    try:
        lane_cleanup.schedule_followup_remove(
            marked, target_arn=followup_target_arn or os.environ.get("REVOKE_LAMBDA_ARN", "")
        )
    except Exception as error:
        logger.error("lane_revoke.followup_schedule_failed exception_class=%s", type(error).__name__)
        _alert_lane(
            client,
            "lane_followup_failed",
            request.request_id,
            "the follow-up remove could not be scheduled",
            request.cloud_provider,
        )
    return marked


def _cancel_schedule_best_effort(client, scheduler_arn, when: str) -> None:
    """Cancel a closed row's one-shot revoke schedule. Never raises: the row is already terminal."""
    if not scheduler_arn:
        return
    try:
        cancel_revocation_schedule(scheduler_arn)
    except Exception as error:
        logger.error(
            "Could not cancel the revocation schedule %s (exception_class=%s)",
            when,
            type(error).__name__,
        )
        try:
            notify_reconciliation_operators(client, reason="cancel_failed")
        except Exception as notify_error:
            logger.error(
                "Could not notify operators about the uncancelled schedule (exception_class=%s)",
                type(notify_error).__name__,
            )


def revoke_now(
    request_id: str,
    actor: str,
    source: str,
    *,
    client,
    reason: str | None = None,
    actor_type: str | None = None,
    final_status: str = "revoked",
    followup_target_arn: str | None = None,
    in_revoke_worker: bool = False,
    deadline_ms: int | None = None,
):
    """Revoke a live grant on behalf of ``actor`` and tell the requester. The in-group executor.

    ``in_revoke_worker`` / ``deadline_ms`` are passed only by revoke-Lambda entry points; see
    :func:`src.services.grant_execution.execute_revoke_role`.

    Call this only where the caller already holds the right to act on the account: the queue consumer
    (``core.sandbox.retire``), the sweep, or an inline path while the work queue is disabled. Surfaces call
    :func:`revoke`.

    ``final_status="expired"`` is for a queued SCHEDULED EXPIRY (ruling R5-13): after the provider confirms,
    the row ends ``expired`` through the same schedule-fenced write the inline scheduled path uses, audited as
    ``grant.expired`` (not ``grant.revoked``) with the grantee DM carrying ``reason`` as is ("expired after 4
    hours"), exactly like the inline path. A row with no schedule to fence on cannot be expired that way and
    ends ``revoked`` instead.

    ``source`` records which surface asked (slack/web/api/mcp) for the audit
    trail. Authorization is the caller's job -- reaching here means the actor
    is already permitted.

    ``source`` is validated against the same :data:`src.core.sources.SOURCES`
    vocabulary ``core.requests`` enforces on its entry points, via
    :func:`src.core.sources.validate_source` -- an unknown value raises
    ``ValueError``. Unlike those entry points, a missing/``None`` (or blank)
    ``source`` is still accepted here and coerced to ``"slack"`` for the
    audit log below, preserving every record written before this field
    existed.

    **Fail-safe ordering.** The provider call happens *before* the durable
    write, and the write is skipped entirely if the provider does not confirm
    success. The failure modes are deliberately asymmetric: a write-first
    ordering that then failed at the provider would leave a record claiming
    access was revoked while the cloud grant is still live -- a security
    failure no reconciliation can detect. This ordering's failure mode is a
    record still marked active after access is gone, which reconciliation
    repairs. See ``src.app_revoke`` for the same ordering on the scheduled
    path.

    ``actor_type`` lets a non-Slack caller declare what kind of principal it
    is (``"api_key"`` for a machine token) so the ``grant.revoked`` row below
    records it. It is threaded in as an argument rather than emitted as a
    second audit row by the caller, because core owns emission (the phase-4
    duplicate-audit-row ruling). Absent -- every pre-phase-4 caller -- keeps
    the historical ``"user"``.

    Returns the request as persisted: ``status="revoked"``, ``revoked_by`` and
    ``revoked_at`` set, and every attribute in
    ``REVOCATION_CLEARED_ATTRIBUTES`` reset to ``None`` to match the row's
    REMOVEs. The returned object is therefore safe to hand to
    ``save_access_request`` (a whole-item ``put_item``); a snapshot that kept
    the cleared attributes would re-arm scheduling and reconciliation metadata
    on a terminal record.
    """
    # Validate first (unknown values are rejected before any read or write),
    # then coerce the legacy-absent case (None or blank) to "slack" once, so
    # every log line below can use %s directly instead of repeating
    # `source or "slack"` -- which does not catch a blank string, only None.
    # Revoke-only sources (the sandbox sweep) are valid here and nowhere that creates a request.
    if not (isinstance(source, str) and source in REVOKE_ONLY_SOURCES):
        source = validate_source(source)
    if source is None or not source.strip():
        source = "slack"
    request = get_grant(request_id)

    # THE GITHUB BOUNDARY on revocation. GitHub revocation is its own worker
    # (Task 18) reading authority-owned entitlement state; this path would
    # call get_provider("github") -- which raises -- only AFTER the status
    # gate and the agent-session branch, i.e. too late and in the wrong
    # shape to be a boundary.
    #
    # BEFORE the status gate deliberately: the refusal must not depend on
    # what state a stray github row happens to be in, and a caller must hear
    # "this is not the GitHub path" rather than "this grant is not active",
    # which would send them hunting for the wrong problem.
    refuse_github_request(request, detail=f"(request_id={request_id})")

    if request.status not in revocable_statuses(request):
        raise InvalidState(
            f"Request {request_id} is {request.status}, not an active grant",
            current_status=request.status,
        )

    # An agent_session grant has no role assignment at the provider to remove:
    # request.permission is a comma-joined scope list, not a role name. Revoking
    # it records the transition and writes a tombstone, which refuses further
    # credentials. Credentials already issued (src/core/vending.py) are not
    # recalled and work until their own expiry, at most one hour after issue;
    # the latest of those is reported to the caller and in the audit entry.
    if request.grant_kind == "agent_session":
        revoked_at = datetime.now(timezone.utc).isoformat()
        changed = revoke_request_for_actor(
            request_id,
            actor=actor,
            expected_statuses=ACTIVE_GRANT_STATUSES,
            revoked_at=revoked_at,
        )
        if not changed:
            raise InvalidState(f"Request {request_id} left its active state before revocation was recorded")
        logger.info(
            "Manually revoked an agent_session grant with no provider call (request_id=%s, actor=%s, source=%s)",
            request_id,
            actor,
            source,
        )
        # Tombstone straight AFTER the status transition succeeded, never before:
        # a transition that failed must not leave a tombstone behind for a grant
        # that (as far as the durable record is concerned) was never revoked.
        # Ordering here is transition -> tombstone -> ledger read -> audit.
        #
        # If the tombstone write fails, this must FAIL LOUDLY (raise) rather than
        # swallow like the audit emit below: an operator who gets a success
        # response must be able to trust the grant can no longer be vended. The
        # status transition has already committed, so a retry or the vending
        # path's own status check sees a dead grant; the exception means the
        # additional, existence-based tombstone defense (spec 3.9) is missing.
        # It is held until the revocation is in the audit log.
        tombstone_error = None
        try:
            tombstone_grant(request_id, reason=f"revoked by {actor}")
        except Exception as error:
            logger.exception(
                "Tombstone write failed after a successful agent_session revoke "
                "transition (request_id=%s, actor=%s) -- status is already "
                "revoked, but the existence-based tombstone defense is missing "
                "and needs operator attention",
                request_id,
                actor,
            )
            tombstone_error = error

        issued = {}
        try:
            expires_at = latest_agent_credential_expiry(request_id)
            if expires_at is not None:
                issued["issued_credentials_expire_at"] = expires_at
        except Exception as error:
            # Informational only: the revocation above stands either way.
            logger.error(
                "Could not read the issued credentials of a revoked agent session (request_id=%s, exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            issued["issued_credentials_unreadable"] = True
        try:
            audit.emit(
                "grant.revoked",
                actor,
                actor_type or "user",
                provider=request.cloud_provider,
                request_id=request_id,
                details={
                    "account_id": request.account_id,
                    "role": request.permission,
                    "requester": request.user_email,
                    "source": request.source or "slack",
                    "action_source": source,
                    "reason": reason,
                    "grant_kind": "agent_session",
                    **issued,
                },
            )
        except Exception:  # pragma: no cover - emit already swallows
            logger.warning("Audit emission raised unexpectedly for grant.revoked")

        if tombstone_error is not None:
            raise tombstone_error

        request.status = "revoked"
        request.revoked_by = actor
        request.revoked_at = revoked_at
        for attribute in REVOCATION_CLEARED_ATTRIBUTES:
            setattr(request, attribute, None)
        for name, value in issued.items():
            setattr(request, name, value)
        return request

    role_name = request.permission
    account_id = request.account_id
    cloud_provider = request.cloud_provider

    # Step 3a: a lane provider's end-intent mark goes first (provider-first revoke): once written, every later add
    # stamp is refused, and its returned image says whether an add already started that could still land.
    marked = None
    if is_lane_provider(cloud_provider):
        marked = _mark_and_schedule_lane_followup(request, client, followup_target_arn=followup_target_arn)

    # Step 3: provider FIRST. Nothing durable has been written yet, so an
    # exception or a declined result leaves the record untouched for redrive.
    result = execute_revoke_role(
        get_provider(cloud_provider),
        request,
        _provider_snapshot_kwargs(request),
        in_revoke_worker=in_revoke_worker,
        deadline_ms=deadline_ms,
        client=client,
    )
    if isinstance(result, dict) and result.get("error_code") == "identity_unresolved":
        # The row carries no snapshot ids and the identity could not be resolved: retrying cannot help, so this is
        # an alert, not an endless lane_unavailable.
        _alert_lane(client, "lane_revoke_identity_unresolved", request_id, "revoke identity unresolved", cloud_provider)
        raise Transient(
            f"Revocation for {request_id} could not resolve the user's identity",
            reason_code="lane_identity_unresolved",
        )
    if not isinstance(result, dict) or result.get("success") is not True:
        logger.error(
            "Manual revocation declined by provider (source=%s)",
            source,
        )
        raise Transient(
            f"Provider did not confirm revocation for {request_id}",
            reason_code="provider_revoke_failed",
        )

    # Step 4: only now is it true that access is gone.
    revoked_at = datetime.now(timezone.utc).isoformat()
    expired = final_status == "expired" and bool(request.scheduler_name) and bool(request.expires_at)
    if expired:
        changed = expire_request_for_matching_schedule(
            request_id,
            schedule_name=request.scheduler_name,
            expires_at=request.expires_at,
        )
    else:
        changed = revoke_request_for_actor(
            request_id,
            actor=actor,
            expected_statuses=revocable_statuses(request),
            revoked_at=revoked_at,
        )
    if not changed:
        # A concurrent expiry or revocation already closed the row. Access is
        # still correctly gone; only the authorship of the record differs, so
        # this is reported, not repaired, and the requester is not DM'd twice.
        # current_status is deliberately left unset: whatever won the race
        # moved the row off the status we read at step 1, and we would need
        # another strong read to say what it is now. Reporting the stale value
        # would be worse than reporting nothing.
        raise InvalidState(f"Request {request_id} left its active state before revocation was recorded")

    logger.info(
        "Manually revoked access (request_id=%s, actor=%s, source=%s)",
        request_id,
        actor,
        source,
    )

    # Deliberately NOT hung off emit_access_ended below: that emitter is shared
    # with both expiry paths, so an audit call inside it would label every
    # revocation an expiry. Emitted here, on the confirmed conditional write.
    # The payload reads the locals captured at step 2 rather than ``request``,
    # so the REVOCATION_CLEARED_ATTRIBUTES loop further down cannot affect it.
    try:
        if expired:
            audit.emit(
                "grant.expired",
                actor,
                actor_type or "system",
                provider=cloud_provider,
                request_id=request_id,
                details={
                    "account_id": account_id,
                    "role": role_name,
                    "source": request.source or "slack",
                    "action_source": source,
                    "reason": reason,
                    "trigger": "queued_expiry",
                    "provider_revoke": "confirmed",
                },
            )
        else:
            audit.emit(
                "grant.revoked",
                actor,
                actor_type or "user",
                provider=cloud_provider,
                request_id=request_id,
                details={
                    "account_id": account_id,
                    "role": role_name,
                    "requester": request.user_email,
                    # ``source`` is the REQUEST's origin on every audit action;
                    # the surface that drove this revoke is a separate fact under
                    # its own key. See _emit_denial_audit in core.approvals.
                    "source": request.source or "slack",
                    "action_source": source,
                    "reason": reason,
                },
            )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for %s", "grant.expired" if expired else "grant.revoked")

    # Step 5: best-effort schedule cleanup. The record is already terminal, so
    # nothing here may prevent the requester from being told.
    # A scheduled expiry fires the very schedule it would cancel: nothing to cancel.
    if not expired:
        _cancel_schedule_best_effort(client, request.scheduler_arn, "after manual revoke")

    # Make the in-memory object faithful to what was just persisted. The
    # conditional write REMOVEd these attributes; leaving them set here would
    # hand the caller a snapshot that disagrees with the row. That matters
    # because save_access_request is a whole-item put_item, not a merge -- a
    # caller doing `request = revoke(...)` then `save_access_request(request)`
    # would resurrect scheduling and reconciliation metadata onto a terminal
    # record and re-arm the machinery that just got torn down.
    request.status = "expired" if expired else "revoked"
    if not expired:
        request.revoked_by = actor
        request.revoked_at = revoked_at
    for attribute in REVOCATION_CLEARED_ATTRIBUTES:
        setattr(request, attribute, None)
    if marked is not None:
        # The mark stays on the terminal row as a record, and ``request`` was read before it was written.
        request.lane_end_requested_at = marked.lane_end_requested_at

    # Step 6: exactly one DM. The reason is a bare phrase -- emit_access_ended
    # supplies the em dash and trailing period for the text fallback and hands
    # the phrase through unchanged to the block builder.
    revoke_reason = (reason or "expired") if expired else (reason or None)
    emit_access_ended(
        client,
        request,
        role_name=role_name,
        account_id=account_id,
        cloud_provider=cloud_provider,
        reason=revoke_reason,
        revoked_by=None if expired else actor,
    )
    return request


def _normalized_source(source) -> str:
    # Revoke-only sources (the sandbox sweep) are valid here and nowhere that creates a request.
    if not (isinstance(source, str) and source in REVOKE_ONLY_SOURCES):
        source = validate_source(source)
    if source is None or not source.strip():
        source = "slack"
    return source


def revoke(
    request_id: str,
    actor: str,
    source: str,
    *,
    client,
    reason: str | None = None,
    actor_type: str | None = None,
    followup_target_arn: str | None = None,
    in_revoke_worker: bool = False,
    deadline_ms: int | None = None,
):
    """Revoke a live grant: the SURFACE entry (see the module docstring). Same contract as :func:`revoke_now`.

    An AWS grant on a sandbox pool account is queued instead: ``sandbox_retire_request`` goes onto the
    account's message group and the request is returned UNCHANGED (status still active), so a caller can tell
    "queued" from "revoked" by the returned status. While the work queue is disabled this is exactly
    :func:`revoke_now`, Plan 1's inline behaviour, and nothing extra is read. With the queue enabled a failed
    pool check or enqueue (``Transient``) propagates and so does an unregistered hook (``RuntimeError``):
    neither may fall back to an inline delete, which would be a second writer on the account.

    GitHub and the status gate refuse here exactly as in :func:`revoke_now`, before anything is queued.
    ``agent_session`` rows keep their own provider-free branch and are never queued.
    """
    source = _normalized_source(source)
    request = get_grant(request_id)
    refuse_github_request(request, detail=f"(request_id={request_id})")
    if request.status not in revocable_statuses(request):
        raise InvalidState(
            f"Request {request_id} is {request.status}, not an active grant",
            current_status=request.status,
        )

    if (
        request.grant_kind != "agent_session"
        and request.cloud_provider == "aws"
        # Ask the queue switch FIRST: with the queue disabled this is Plan 1 byte for byte and the accounts
        # table is not read, so a throttle there cannot fail a normal-account revoke (R5-18). With the queue
        # enabled a failed pool read fails the revoke retryably (Transient): pool safety wins.
        and work_hook.queue_enabled()
        and sandbox_gate.is_sandbox_pool_account(request.account_id)
        # The message carries who asked and why (ruling R5-13), so the consumer attributes the audit row
        # and the grantee's DM exactly like the inline path.
        and work_hook.enqueue_retire_request(
            request_id,
            request.account_id,
            actor=actor,
            actor_type=actor_type or "user",
            source=source,
            reason=reason,
            final_status="revoked",
        )
    ):
        logger.info(
            "Queued the revocation of a sandbox pool grant (request_id=%s, actor=%s, actor_type=%s, source=%s, reason=%s)",
            request_id,
            actor,
            actor_type or "user",
            source,
            reason,
        )
        return request
    return revoke_now(
        request_id,
        actor,
        source,
        client=client,
        reason=reason,
        actor_type=actor_type,
        followup_target_arn=followup_target_arn,
        in_revoke_worker=in_revoke_worker,
        deadline_ms=deadline_ms,
    )


def retire_without_provider(
    request_id: str,
    *,
    actor: str = "sandbox-sweep",
    source: str = "sandbox",
    client,
    reason: str,
    actor_type: str = "system",
    final_status: str = "revoked",
):
    """End a pool row WITHOUT touching the provider: a current-lease row owns the same assignment.

    Moves the row from a SETTLED status to ``revoked`` (``expired`` for ``final_status="expired"``, as in
    :func:`revoke_now`; a lost condition raises ``InvalidState``), cancels
    its schedule best effort, audits ``sandbox.grant_retired_local`` and sends the grantee one "access ended"
    DM. It makes NO provider call: the shared assignment must survive for the row that still needs it (G3).
    Runs only in the account's group (``core.sandbox.retire``).
    """
    source = _normalized_source(source)
    request = get_grant(request_id)
    if request.status not in SETTLED:
        raise InvalidState(
            f"Request {request_id} is {request.status}, not a settled grant",
            current_status=request.status,
        )

    role_name = request.permission
    account_id = request.account_id
    cloud_provider = request.cloud_provider
    scheduler_arn = request.scheduler_arn

    revoked_at = datetime.now(timezone.utc).isoformat()
    expired = final_status == "expired" and bool(request.scheduler_name) and bool(request.expires_at)
    if expired:
        changed = expire_request_for_matching_schedule(
            request_id, schedule_name=request.scheduler_name, expires_at=request.expires_at
        )
    else:
        changed = revoke_request_for_actor(
            request_id,
            actor=actor,
            expected_statuses=tuple(sorted(SETTLED)),
            revoked_at=revoked_at,
        )
    if not changed:
        raise InvalidState(f"Request {request_id} left its settled state before retirement was recorded")

    logger.info(
        "Retired a sandbox pool grant locally; a current-lease grant owns the assignment (request_id=%s, actor=%s)",
        request_id,
        actor,
    )
    try:
        audit.emit(
            "sandbox.grant_retired_local",
            actor,
            actor_type,
            provider=cloud_provider,
            request_id=request_id,
            details={
                "account_id": account_id,
                "role": role_name,
                "requester": request.user_email,
                "source": request.source or "slack",
                "action_source": source,
                "reason": reason,
                "final_status": "expired" if expired else "revoked",
            },
        )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for sandbox.grant_retired_local")

    if not expired:
        _cancel_schedule_best_effort(client, scheduler_arn, "after a local retirement")

    request.status = "expired" if expired else "revoked"
    if not expired:
        request.revoked_by = actor
        request.revoked_at = revoked_at
    for attribute in REVOCATION_CLEARED_ATTRIBUTES:
        setattr(request, attribute, None)

    dm_reason = reason if expired else (reason or None)
    emit_access_ended(
        client,
        request,
        role_name=role_name,
        account_id=account_id,
        cloud_provider=cloud_provider,
        reason=dm_reason,
        revoked_by=None if expired else actor,
    )
    return request
