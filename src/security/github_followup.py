"""F, the follow-up composer (plan Task 15; design sections 4-6).

F is the one place that turns durable, already-committed state into what a
human sees: it derives a status from stored evidence (never from a caller's
claim about what happened), re-renders the two protected Slack surfaces
idempotently, and sends at most one informational notification per
``(intent, status, surface)`` -- a crash between the marker write and the
send loses that one notification BY DESIGN (design section 5.4): the
re-rendered message is the durable source of truth, the DM is a courtesy.

SECURITY: every entry point here takes only an ``intent_id`` (or an already
read ``FollowupState``) and re-derives everything else from the authority's
own tables. Nothing here trusts a payload's claim about status, decision, or
identity -- see ``read_snapshot``.

WHY THIS MODULE, NOT ``decision_status.py``, DOES THE READING.
``decision_status.py`` is deliberately pure (no I/O, no boto3) so its
classification logic can be unit-tested and reasoned about without any
storage shape leaking in. Every read this module needs -- intent, decision,
cancellation, the correlated entitlement operation -- happens HERE, and the
already-read rows are handed to ``derive_status`` as a ``DecisionSnapshot``.

TASK 9 CARRY (ordering obligation): the overdue-approval expiry step
(``expire_if_due``, Task 17) MUST run BEFORE the snapshot that feeds
``derive_status`` is (re-)read for rendering -- an expiry that lands and is
then not reflected in what gets rendered would show an approver's stale
"awaiting approval" after the request already closed. ``run_followup``
below calls the (currently no-op) hook and then RE-READS unconditionally,
regardless of what the hook or the authority invoke did, so Task 17 slots in
by replacing the hook body only -- the ordering is already structural here.

PF3 (spec flaw, the A<->F loop): if F invoked the grant authority (A) on
every pass regardless of whether A had already run and left the row waiting
on a external condition (e.g. an uninstalled/misconfigured GitHub App), A
would refuse for the same reason again, nudge F again, and F would invoke A
again -- burning one of the row's limited dispatch attempts per pass until
``dispatch_exhausted`` in seconds. ``should_invoke_authority`` is the guard:
invoke only when nothing has ever been sent, or the row's own due time has
actually arrived.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from botocore.exceptions import BotoCoreError, ClientError
from slack_sdk.errors import SlackClientError
from src.github_jit import pending as pending_mod
from src.github_jit.authority_store import IntentConflict, IntentNotFound, UnsupportedTargetKind
from src.github_jit.decision_status import (
    DecisionSnapshot,
    Status,
    TeamDecisionSnapshot,
    derive_status,
    derive_team_status,
    operation_belongs_to_intent,
)
from src.github_jit.models import OperationLifecycleState
from src.github_jit.requester_ids import email_of
from src.github_jit.target_kinds import TEAM
from src.github_jit.team_models import TEMPORARY, TeamIntent, team_grant_id
from src.security.slack_channels import valid_approval_channel
from src.security.slack_gateway import ApprovalPostFailed, GatewayError
from src.security.slack_rendering import (
    DM_TEXT,
    REASON_TEXT,
    RenderContext,
    escape_mrkdwn,
    render_github_outcome_reply,
)
from src.security import slack_rendering
from src.security.store import ClaimInProgress, ClaimLost, CoCommitConflict, CoCommitRejected

if TYPE_CHECKING:
    from src.github_jit.entitlement_store import StoredOperation
    from src.github_jit.models import GrantIntent
    from src.github_jit.team_entitlement_store import TeamGrant

logger = logging.getLogger(__name__)

# What the requester-DM lookup can raise without it being a bug: Slack/transport errors (timeouts and
# resets are OSError), the gateway's own failure, a store read/write failing, a vanished intent.
_DM_LOOKUP_ERRORS = (SlackClientError, GatewayError, OSError, IntentNotFound, BotoCoreError, ClientError)

#: The approver identity an auto-approve decision is recorded under
#: (``src.github_jit.authority``'s auto-approve path). No human clicked
#: anything, so there is no ``<@actor_id>`` to mention and no "approved"
#: courtesy DM to send -- the requester's ONLY notice of an auto route is
#: the re-rendered confirm DM plus (Q6) the channel audit notice.
AUTO_APPROVER_ID = "authority:auto"

#: Statuses that get a requester DM (design section 5.4's notification
#: table). ``awaiting_submit``/``awaiting_approval``/``approved_dispatching``*
#: are the only members of ``decision_status.DispatchStatus`` excluded --
#: *``approved_dispatching`` DOES get a DM, except on the auto route (P10).
DM_STATUSES = frozenset(
    {
        "approved_dispatching",
        "granted",
        "no_change",
        "not_granted",
        "unconfirmed",
        "denied",
        "expired",
        "access_ended",
    }
)

#: Statuses that are TERMINAL for the auto route's channel thread reply
#: (design section 3.2 step 3: "an ordinary post ... for the terminal
#: outcome"). Excludes ``approved_dispatching`` (a grant call is still in
#: flight, not an outcome) AND ``unconfirmed`` (Task 9/``decision_status.py``:
#: an ambiguous/in-flight grant outcome handed to reconcile -- explicitly
#: "never rendered as a failure", i.e. never final; reconcile may yet resolve
#: it to granted/not_granted, which gets its OWN later thread reply once that
#: happens).
_TERMINAL_STATUSES = DM_STATUSES - {"approved_dispatching", "unconfirmed"}

_CANCELLATION_EVIDENCE_ID = "cancellation"
_DECISION_EVIDENCE_ID = "decision"
_SUBMISSION_EVIDENCE_ID = "submission"
_AUTHORIZATION_EVIDENCE_ID = "authorization"
_SLACK_CONFIRMATION_EVIDENCE_ID = "slack_confirmation"
_SLACK_APPROVAL_EVIDENCE_ID = "slack_approval"
_SLACK_AUDIT_NOTICE_EVIDENCE_ID = "slack_audit_notice"
#: The Slack user id a web/MCP requester's email resolved to, saved so a later
#: pass sends the DM without another ``users.lookupByEmail``. Payload: ``{"user_id": str}``.
REQUESTER_SLACK_USER_EVIDENCE_ID = "requester_slack_user"
#: M2 (final wave, group B; spec 5.5): the same evidence id
#: ``src.github_jit.authority.EVALUATION_EVIDENCE_ID`` writes at
#: create_request time -- not re-imported from there (that module pulls in
#: policy/signing/authority_store, exactly the heavy chain this module's own
#: docstring says F must not need), spelled out as the same literal instead.
_EVALUATION_EVIDENCE_ID = "evaluation"


@dataclasses.dataclass(frozen=True)
class FollowupDeps:
    """Everything ``run_followup`` and its steps need, injected so tests can
    substitute fakes and production can wire real stores.

    ``read_operation(entitlement_key)`` and ``repository_name(repository_id, *, organization_id)``
    are plain callables rather than a store handed in wholesale: F needs only
    these two narrow reads from the entitlement store and the catalog, and
    naming them narrows what a test double must implement to exactly that.
    """

    authority_store: Any
    replay_store: Any
    gateway: Any
    read_operation: Any
    read_config: Any
    repository_name: Any
    invoke_authority: Any
    now: datetime
    #: ``OrganizationConfig`` or ``None``. With more than one organization configured the
    #: approver sees the login beside the id; absent or one, the line is unchanged.
    organizations: Any = None
    #: Zero-argument factory for the gateway that ONLY does the requester email lookup (a client
    #: with no retry handlers and a bounded timeout). ``None`` falls back to ``gateway``.
    lookup_gateway: Any = None
    #: ``(entitlement_key, grant_id) -> TeamGrant | None``. Without it a team
    #: request is not followed up.
    read_team_grant: Any = None
    #: ``(team_id) -> str | None``.
    team_name: Any = None


@dataclasses.dataclass(frozen=True)
class FollowupState:
    """Everything ``read_snapshot`` read, plus the status derived from it.

    Every field is already-read data -- nothing here does I/O. ``status`` is
    ``derive_status``'s ``(name, reason)`` pair (Task 9); the individual
    evidence dicts are handed to the renderers/notifier directly rather than
    re-read by them, so one read produces one consistent view.
    """

    intent_id: str
    stored_intent: Any  # AuthorityStore.StoredIntent
    decision: dict | None
    cancellation: dict | None
    submission: dict | None
    authorization: dict | None
    evaluation: dict | None
    slack_confirmation: dict | None
    slack_approval: dict | None
    slack_audit_notice: dict | None
    pending: dict | None
    operation: "StoredOperation | None"
    status: Status
    access_ended_at: datetime | None
    requester_slack_user: dict | None = None
    team_grant: "TeamGrant | None" = None

    @property
    def intent(self) -> "GrantIntent":
        return self.stored_intent.intent


def read_snapshot(intent_id: str, deps: FollowupDeps) -> FollowupState:
    """One consistent read of every row this intent's follow-up depends on.

    SECURITY: ``intent_id`` is the only caller-supplied input. Every other
    fact -- decision, cancellation, the correlated entitlement operation --
    comes from the authority's own tables, never from a payload. A missing
    intent raises ``IntentNotFound``: F is only ever invoked for an intent
    that reached SUBMIT, so an absent row is a routing bug, not a normal
    "nothing yet" state, and must fail loudly rather than render a status
    for an id nobody created.

    The entitlement operation is kept ONLY when it belongs to this intent's
    current authorization (``operation_belongs_to_intent``, Task 9): the
    operation row is keyed per entitlement, not per intent, so an operation
    left over from an earlier or later intent for the same (repo, user,
    role) must never be read as this intent's own success or failure.
    """
    authority = deps.authority_store
    stored_intent = authority.read_intent_for_action(intent_id)
    if stored_intent is None:
        raise IntentNotFound(f"read_snapshot: no intent stored for {intent_id!r}")

    decision = authority.read_evidence(intent_id, _DECISION_EVIDENCE_ID)
    cancellation = authority.read_evidence(intent_id, _CANCELLATION_EVIDENCE_ID)
    submission = authority.read_evidence(intent_id, _SUBMISSION_EVIDENCE_ID)
    authorization = authority.read_evidence(intent_id, _AUTHORIZATION_EVIDENCE_ID)
    evaluation = authority.read_evidence(intent_id, _EVALUATION_EVIDENCE_ID)
    slack_confirmation = authority.read_evidence(intent_id, _SLACK_CONFIRMATION_EVIDENCE_ID)
    slack_approval = authority.read_evidence(intent_id, _SLACK_APPROVAL_EVIDENCE_ID)
    slack_audit_notice = authority.read_evidence(intent_id, _SLACK_AUDIT_NOTICE_EVIDENCE_ID)
    pending = authority.read_pending(intent_id)
    requester_slack_user = authority.read_evidence(intent_id, REQUESTER_SLACK_USER_EVIDENCE_ID)

    intent = stored_intent.intent
    access_ended_at = None
    operation = None
    team_grant = None
    if isinstance(intent, TeamIntent):
        if deps.read_team_grant is None:
            # Never read as "no grant yet".
            raise UnsupportedTargetKind(intent_id, TEAM)
        # The row is keyed by this intent, so it cannot be another request's.
        team_grant = deps.read_team_grant(intent.entitlement_key(), team_grant_id(intent_id))
        status = derive_team_status(TeamDecisionSnapshot(submission is not None, decision, cancellation, team_grant))
        if team_grant is not None and status[0] == "access_ended":
            access_ended_at = team_grant.updated_at
    else:
        authorization_nonce = (authorization or {}).get("nonce")
        raw_operation = deps.read_operation(intent.entitlement_key())
        if raw_operation is not None and operation_belongs_to_intent(raw_operation.nonce, authorization_nonce):
            operation = raw_operation

        operation_tuple = None
        if operation is not None:
            operation_tuple = (operation.state, operation.outcome, operation.resolution_reason)
            if operation.state in (OperationLifecycleState.EXPIRED, OperationLifecycleState.REVOKED):
                access_ended_at = operation.updated_at

        snapshot = DecisionSnapshot(
            submitted=submission is not None,
            decision=decision,
            cancellation=cancellation,
            operation=operation_tuple,
            now=deps.now,
        )
        status = derive_status(snapshot)

    return FollowupState(
        intent_id=intent_id,
        stored_intent=stored_intent,
        decision=decision,
        cancellation=cancellation,
        submission=submission,
        authorization=authorization,
        evaluation=evaluation,
        slack_confirmation=slack_confirmation,
        slack_approval=slack_approval,
        slack_audit_notice=slack_audit_notice,
        pending=pending,
        operation=operation,
        status=status,
        access_ended_at=access_ended_at,
        requester_slack_user=requester_slack_user,
        team_grant=team_grant,
    )


def _approved_duration_hours(state: FollowupState) -> int | None:
    """M2 (final wave, group B; spec 5.5): the policy ceiling for the
    approval prompt's "up to M h by policy" line, read from
    ``EVIDENCE#evaluation.approved_duration_hours`` -- the value the request
    policy actually computed at create_request time, never invented or
    recomputed here. ``None`` (rendered without the "up to" clause) only
    when no evaluation evidence is recorded at all, which should not happen
    for any intent that reached SUBMIT (every writer of the intent also
    writes its evaluation); an absent field is reported honestly rather than
    guessed.

    DynamoDB round-trips a stored int as ``Decimal`` -- coerced here so
    ``RenderContext.approved_duration_hours`` (typed ``int | None``) and its
    ``int(approved)`` formatting in ``slack_rendering._bound_section`` never
    see a ``Decimal``.
    """
    evaluation = state.evaluation or {}
    raw = evaluation.get("approved_duration_hours")
    if raw is None:
        return None
    return int(raw)


def _render_context(state: FollowupState, deps: FollowupDeps) -> RenderContext:
    intent = state.intent
    organizations = getattr(deps, "organizations", None)
    organization_login = (
        organizations.login_for(intent.organization_id)
        if organizations is not None and len(organizations) > 1
        else None
    )
    if isinstance(intent, TeamIntent):
        from src.security.team_rendering import team_policy_hours

        return RenderContext(
            repository_name=None,
            approved_duration_hours=team_policy_hours(intent.requested_duration_hours, state.evaluation or {}),
            organization_login=organization_login,
            team_name=_team_name(intent, deps),
        )
    return RenderContext(
        repository_name=deps.repository_name(intent.repository_id, organization_id=intent.organization_id),
        approved_duration_hours=_approved_duration_hours(state),
        approval_channel=None,
        requires_human=None,
        organization_login=organization_login,
    )


def _team_name(intent: TeamIntent, deps: FollowupDeps) -> str | None:
    """Never raises: the lookup runs after a claim or a marker is written, where
    an error would lose the card or the message for good. The id stands in.
    """
    if deps.team_name is None:
        return None
    try:
        return deps.team_name(intent.team_id)
    except Exception as error:  # noqa: BLE001 -- see the docstring
        logger.warning(
            "github_jit.followup.team_name_failed intent_id=%s exception_class=%s",
            intent.intent_id,
            type(error).__name__,
        )
        return None


def _until(state: FollowupState) -> datetime | None:
    """For a team, the grant row's own end: ``grant_deadline`` only bounds
    when the add may start.

    Otherwise, the grant's expiry, when known, for the "Granted until HH:MM UTC"
    status line -- read from the durable authorization row's own
    ``grant_deadline`` (``src.github_jit.authority``'s
    ``record_authorization``), never recomputed here. ``None`` (rendered
    without an "until" clause) when no authorization has been recorded, or
    it carries no deadline yet.
    """
    if isinstance(state.intent, TeamIntent):
        grant = state.team_grant
        return grant.expires_at if grant is not None and grant.grant_mode == TEMPORARY else None
    authorization = state.authorization or {}
    raw = authorization.get("grant_deadline")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


#: (kind, status) pairs whose recorded coordinate is ALREADY the buttoned
#: message that status implies -- ``render_github_approval`` posted the
#: live Approve/Deny prompt while the status is still `awaiting_approval`;
#: ``render_github_confirmation`` posted the live Submit-request DM while
#: the status is still `awaiting_submit` (M1: reachable pre-Submit on the
#: auto route, where a decision is recorded before the requester has
#: clicked). CRITICAL FIX (final wave, group A, whole-branch Opus review):
#: `rerender_all` used to call the buttonless `render_github_status` on
#: BOTH of these unconditionally, on every pass -- the very first nudge
#: after F posted the prompt would immediately `chat.update` it away,
#: stripping the only way a human could ever decide the request. Skipping
#: is chosen over teaching `render_github_status` to grow buttons: the
#: buttoned renderers are what actually posted these messages, so
#: re-deriving an equivalent button set here would be a second, divergent
#: place that decides what a clickable surface looks like.
#:
#: LEGACY (submit-on-create): the ``("confirmation", "awaiting_submit")`` pair
#: is reachable only by click-path intents and orphans -- a new submission
#: commits before its buttonless receipt is posted, so it is never
#: `awaiting_submit`. Delete the pair in the contract release.
_ALREADY_BUTTONED = frozenset({("approval", "awaiting_approval"), ("confirmation", "awaiting_submit")})


def rerender_all(state: FollowupState, deps: FollowupDeps) -> None:
    """Re-render every protected surface this intent has to its CURRENT
    status. Idempotent: the same status always produces the same blocks
    (except for the ``_ALREADY_BUTTONED`` pairs below, which are skipped
    rather than re-rendered), so calling this twice in a row (e.g. two
    concurrent follow-ups) is safe -- the gateway's own coordinate check is
    what makes a THIRD, unauthorised surface impossible to reach from here.

    A coordinate whose (kind, status) is in ``_ALREADY_BUTTONED`` is
    skipped entirely: that message is still the live, buttoned original
    (the approval prompt while awaiting a decision, or the confirm DM
    while awaiting Submit), and re-rendering it with the buttonless status
    renderer would strip the only way a human can act on it. Every other
    (kind, status) combination is re-rendered exactly as before.

    Each surface is rendered independently and a failure on one must not
    stop the other -- a requester's confirm DM re-rendering must not be
    lost because the approval message (already gone, or the click already
    consumed it) failed its coordinate check.
    """
    intent = state.intent
    status_name, reason = state.status
    context = _render_context(state, deps)
    until = _until(state) if status_name == "granted" else None

    decision = state.decision or {}
    approver_id = decision.get("approver_id")
    # No human to @-mention on the auto route -- "authority:auto" is not a
    # Slack user id and rendering it as one would show garbage.
    actor_id = approver_id if approver_id and approver_id != AUTO_APPROVER_ID else None

    surfaces = []
    if state.slack_confirmation is not None:
        surfaces.append(("confirmation", state.slack_confirmation))
    if state.slack_approval is not None:
        surfaces.append(("approval", state.slack_approval))

    for kind, coordinate in surfaces:
        if (kind, status_name) in _ALREADY_BUTTONED:
            logger.debug(
                "github_jit.followup.rerender_skipped_already_buttoned intent_id=%s kind=%s status=%s",
                state.intent_id,
                kind,
                status_name,
            )
            continue
        channel = coordinate.get("channel")
        ts = coordinate.get("ts")
        if not channel or not ts:
            continue
        try:
            deps.gateway.render_github_status(
                channel=channel,
                ts=ts,
                intent=intent,
                context=context,
                status=status_name,
                reason=reason,
                actor_id=actor_id,
                until=until,
                expected_kind=kind,
            )
        except Exception as error:  # noqa: BLE001 -- one surface's failure must not stop the other
            logger.warning(
                "github_jit.followup.rerender_failed intent_id=%s kind=%s exception_class=%s",
                state.intent_id,
                kind,
                type(error).__name__,
            )


def _dm_text(status_name: str, reason: str | None, state: FollowupState, deps: FollowupDeps) -> str:
    """Render the requester DM, from the SAME ``_until``/reason-lookup rules
    ``_status_line_text`` (``slack_rendering.py``) applies to the re-rendered
    status line -- a UTC-converted "until" and a reason looked up in
    ``REASON_TEXT`` (never the raw, caller-influenced string interpolated
    directly). ``"an unspecified time"``/``"unresolved"`` are reachable only
    when ``grant_deadline``/``reason`` is absent from a well-formed
    production row, which should not happen once Tasks 16-19's writers are in
    place; kept as an explicit, honest fallback rather than a KeyError.
    """
    intent = state.intent
    if isinstance(intent, TeamIntent):
        from src.security import team_rendering

        return team_rendering.dm_text(
            slack_rendering,
            intent,
            status=status_name,
            reason=reason,
            team_name=_team_name(intent, deps),
            expires_at=_until(state),
        )
    template = DM_TEXT[status_name]
    repo = deps.repository_name(intent.repository_id, organization_id=intent.organization_id) or intent.repository_id
    known_reason = REASON_TEXT.get(reason) if reason is not None else None
    until = _until(state)
    # TODO(PF10): "an unspecified time" / "unresolved" are literals outside
    # slack_rendering.py's pinned STATUS_TEXT/REASON_TEXT/DM_TEXT vocabulary.
    # slack_rendering.py is not in this task's Files list, so no vocabulary
    # constant was added there for these fallback-only strings; a later task
    # that touches slack_rendering.py should fold them in as named constants
    # instead of leaving them as literals here.
    return template.format(
        role=escape_mrkdwn(intent.role),
        repo=escape_mrkdwn(repo),
        until=(until.astimezone(UTC).strftime("%H:%M UTC") if until is not None else "an unspecified time"),
        reason=known_reason or "unresolved",
    )


def _mark_once(deps: FollowupDeps, intent_id: str, marker_id: str) -> bool:
    """Write the at-most-once marker BEFORE the send it guards.

    Returns ``True`` when the marker was newly written (the caller must
    send); ``False`` when it already existed (``IntentConflict`` -- someone
    already sent this, skip). Any OTHER exception propagates: a transport
    failure here must not be silently read as "already sent".
    """
    try:
        deps.authority_store.save_evidence(
            intent_id,
            evidence_id=marker_id,
            payload={"sent_at": deps.now.isoformat()},
            now=deps.now,
        )
    except IntentConflict:
        return False
    return True


def _saved_slack_user_id(row: dict | None) -> str | None:
    user_id = (row or {}).get("user_id")
    return user_id if isinstance(user_id, str) and user_id else None


def requester_dm_target(state: FollowupState, deps: FollowupDeps) -> str | None:
    """Where the requester's result DM goes, or ``None`` to skip it.

    A Slack requester's ``actor_id`` is already the Slack user id. A web/MCP
    requester has only an email: use the id saved on an earlier pass, else look
    the email up and save the answer. ``None`` means "no Slack account for this
    email" (logged, never an error: the request itself is unaffected). A
    transient lookup failure raises: ``notify`` catches it and skips without
    writing the marker, so a later pass retries.
    """
    actor_id = state.intent.actor_id
    try:
        email = email_of(actor_id)
    except ValueError:
        logger.warning("github_jit.followup.requester_id_unusable intent_id=%s", state.intent_id)
        return None
    if email is None:
        return actor_id
    saved = _saved_slack_user_id(state.requester_slack_user)
    if saved is not None:
        return saved
    lookup = deps.lookup_gateway() if deps.lookup_gateway is not None else deps.gateway
    if lookup is None:
        raise GatewayError("no lookup gateway available")
    user_id = lookup.lookup_user_by_email(email=email)
    if user_id is None:
        logger.info("github_jit.followup.requester_dm_unresolvable intent_id=%s", state.intent_id)
        return None
    try:
        deps.authority_store.save_evidence(
            state.intent_id,
            evidence_id=REQUESTER_SLACK_USER_EVIDENCE_ID,
            payload={"user_id": user_id},
            now=deps.now,
        )
    except IntentConflict:
        # A concurrent pass saved it first; its row is the one of record.
        stored = deps.authority_store.read_evidence(state.intent_id, REQUESTER_SLACK_USER_EVIDENCE_ID)
        return _saved_slack_user_id(stored) or user_id
    return user_id


def notify(state: FollowupState, deps: FollowupDeps) -> None:
    """Send at most one informational notification per (intent, status,
    surface), marker-guarded (design section 5.4).

    THE MARKER IS WRITTEN BEFORE THE SEND, always. A crash between the two
    loses that one notification -- by design: the re-rendered protected
    message (``rerender_all``, already run before this) is the durable
    surface a requester or approver can always go back and read; the DM/
    thread reply is a courtesy nudge, never the only place a status is
    visible. Retrying this function after a crash therefore correctly skips
    the send (the marker survived) without ever leaving the requester
    unable to see their own request's outcome.

    Operational alerts are NEVER sent from here (design section 8.1): they
    go through the reconcile sweep's reliable, non-marker-guarded path.
    """
    status_name, reason = state.status
    decision = state.decision or {}
    approver_id = decision.get("approver_id")
    is_auto_route = approver_id == AUTO_APPROVER_ID

    # -- requester DM ------------------------------------------------------
    # A superseded membership did not end, so there is nothing to tell them.
    if status_name in DM_STATUSES and reason != "superseded":
        skip_auto_dispatching_dm = status_name == "approved_dispatching" and is_auto_route
        if not skip_auto_dispatching_dm:
            # Resolved BEFORE the marker: a lookup that fails must not burn
            # the at-most-once marker, or the DM could never be sent later.
            try:
                target = requester_dm_target(state, deps)
            except _DM_LOOKUP_ERRORS as error:  # a DM is a courtesy; programming errors still propagate
                logger.warning(
                    "github_jit.followup.requester_dm_lookup_failed intent_id=%s exception_class=%s",
                    state.intent_id,
                    type(error).__name__,
                )
                target = None
            if target is not None:
                marker_id = f"notified#dm#{status_name}"
                if reason == "unclear":
                    # Someone told "being checked" has to be told this too.
                    marker_id += "#unclear"
                if _mark_once(deps, state.intent_id, marker_id):
                    text = _dm_text(status_name, reason, state, deps)
                    deps.gateway.post_requester_dm(user_id=target, text=text)

    # -- auto route: channel audit notice + terminal thread reply ----------
    if is_auto_route and state.submission is not None:
        _notify_auto_route(state, deps, status_name)


def _notify_auto_route(state: FollowupState, deps: FollowupDeps, status_name: str) -> None:
    channel = valid_approval_channel(deps.read_config("approval_channel"))
    if not channel:
        logger.warning("github_jit.followup.approval_channel_invalid")
        return

    audit_notice = state.slack_audit_notice
    if audit_notice is None:
        marker_id = "notified#channel#audit_notice"
        if _mark_once(deps, state.intent_id, marker_id):
            intent = state.intent
            context = _render_context(state, deps)
            response = deps.gateway.post_github_audit_notice(channel=channel, intent=intent, context=context)
            ts = response.get("ts")
            if ts:
                deps.authority_store.save_evidence(
                    state.intent_id,
                    evidence_id=_SLACK_AUDIT_NOTICE_EVIDENCE_ID,
                    payload={"channel": response.get("channel", channel), "ts": ts},
                    now=deps.now,
                )
                audit_notice = {"channel": response.get("channel", channel), "ts": ts}

    if audit_notice is None or status_name not in _TERMINAL_STATUSES:
        return

    marker_id = f"notified#channel#{status_name}"
    if _mark_once(deps, state.intent_id, marker_id):
        _, reason = state.status
        if isinstance(state.intent, TeamIntent):
            from src.security import team_rendering

            text = team_rendering.status_line(
                slack_rendering, state.intent, status=status_name, reason=reason, until=_until(state)
            )
        else:
            text = render_github_outcome_reply(status_name, reason)
        deps.gateway.post_github_thread_reply(channel=audit_notice["channel"], thread_ts=audit_notice["ts"], text=text)


def should_invoke_authority(row: dict | None, now: datetime) -> bool:
    """PF3: refuse to nudge the grant authority (A) for a dispatch row A has
    already touched and pushed a due time on, until that due time arrives.

    ``True`` only when the row is in the dispatch phase, no authorization
    generation has been sent yet, AND EITHER the authority has never run for
    this row (``last_reason`` absent) OR the row's own due time has already
    passed. A row A pushed forward for a reason it will retry on its own
    schedule (a configuration wait, ``already_sent``, ``not_sent``) must be
    left alone until that due time -- invoking again immediately would let
    A refuse for the same reason again, nudge F again, in a loop that burns
    one of the row's limited dispatch attempts every pass.
    """
    if row is None:
        return False
    if row.get("phase") != pending_mod.PHASE_DISPATCH:
        return False
    if "sent_generation" in row:
        return False
    if "last_reason" not in row:
        return True
    # A dispatch-phase row is written (approve/execute-route SUBMIT) with
    # `pending_due_at` always present (`pending.dispatch_put_on_approve`/
    # `dispatch_put_from_submit` both set it unconditionally) and it is
    # cleared only by `PendingStore.close` -- which also flips `phase` away
    # from "dispatch", already refused above. So a dispatch-phase row here
    # should never lack it; `.get` with "missing -> due" is a defensive
    # fallback (never silently "wait forever" on a row this invariant says
    # cannot occur), not evidence this key is expected to be absent.
    return row.get("pending_due_at", "") <= pending_mod.iso(now)


def approval_post_claim_key(intent_id: str) -> str:
    """The replay-store claim key ``resolve_approval_post`` claims under.

    Public: Task 25's operator tools and Task 22b's alert-condition reads
    need to address the same claim by key without re-deriving the format
    string themselves.
    """
    return f"APPROVAL_POST#{intent_id}"


def _approval_post_claimant() -> str:
    return f"followup:{uuid.uuid4().hex}"


def _search_approval_post(
    state: FollowupState, deps: FollowupDeps, *, channel: str, attempt_started_at_iso: str, first_attempt_iso: str
) -> str | None | Literal["missing_scope"]:
    """Search the gateway's fixed ``[t-5s, t+125s]`` window for every
    DISTINCT attempt-start value this claim has ever carried.

    ``find_approval_post`` derives BOTH bounds of its search window from one
    ``attempt_started_at`` (spec 4.5's window). Rule (d) requires searching
    from ``first_attempt_started_at`` (never a re-annotated value) so the
    lower bound cannot slide forward across takeovers -- but a LATER attempt
    (a re-annotated one, e.g. after an operator clears+releases a definite
    failure and a later run posts again) can land outside the FIRST attempt's
    125-second window entirely. Searching only `first` would then miss it and
    falsely report "unresolved" for a post that is really sitting there.
    Searching both (when they differ) covers both without needing the
    gateway's own window widened. Order is FIXED (``first_attempt_iso``
    before ``attempt_started_at_iso``, deduplicated) rather than a bare
    ``set`` -- a set's iteration order is an implementation detail this
    module must not depend on, and a caller (a test, or an operator tool
    replaying this search) needs a deterministic sequence of
    ``conversations.history`` calls to reason about.
    """
    attempts = (
        [first_attempt_iso]
        if first_attempt_iso == attempt_started_at_iso
        else [
            first_attempt_iso,
            attempt_started_at_iso,
        ]
    )
    for candidate in attempts:
        parsed = datetime.fromisoformat(candidate)
        result = deps.gateway.find_approval_post(channel=channel, intent_id=state.intent_id, attempt_started_at=parsed)
        if result == "missing_scope":
            return "missing_scope"
        if result is not None:
            return result
    return None


def _evidence_only_transact_item(state: FollowupState, deps: FollowupDeps, *, channel: str, ts: str) -> dict:
    return deps.authority_store.evidence_transact_item(
        state.intent_id,
        evidence_id=_SLACK_APPROVAL_EVIDENCE_ID,
        payload={"channel": channel, "ts": ts},
        now=deps.now,
    )


def _record_approval_post(
    state: FollowupState, deps: FollowupDeps, *, channel: str, ts: str, claim_key: str, claimant: str
) -> None:
    """Shared by the post path and the search-recovery path: record the
    protected coordinate, then complete the claim with the evidence and the
    re-pushed approval-phase due time co-committed -- the same shape Task 5's
    CARRY requires (``kind="approval"``) and the brief's post path spells
    out.

    ``read_pending`` here is NOT a consistent point-in-time read with the
    ``complete_claim`` transaction below -- a human can approve/deny in the
    window between this read and that commit (or even between THIS read and
    the gate's own earlier read, or during the ``chat.postMessage`` call
    itself), moving the row's ``phase`` from ``approval`` to ``dispatch`` or
    ``closed``. Two DISTINCT races follow from that, and this method must
    survive both:

    1. This ``read_pending`` ITSELF already sees the row past the approval
       phase (a deny that landed before this read, not merely before the
       commit) -- deny's own ``closed_put`` (``decision_dispatch.py``) Puts
       a ``phase=closed`` row with NO ``approval_deadline`` at all (a Put
       REPLACES the item; it does not carry the old row's fields forward
       the way an ``UpdateItem`` would). A row already out of the approval
       phase by the time this method ever looks at it is not a data
       invariant violation -- it is exactly the outcome a legitimate,
       concurrent deny produces, and must be handled the SAME way as race 2
       below: drop the repush (there is no valid due time to carry forward
       for a row no longer in the approval phase) and complete with the
       evidence item alone. FIX ROUND 2 (Opus re-review): round 1's fix
       treated "row present but phase != approval" only via the
       ``CoCommitRejected`` catch below, and separately raised
       ``GatewayError`` here whenever ``approval_deadline`` was absent --
       which fired on this exact deny race (post-then-record already ran;
       raising here left the evidence unrecorded and the claim stuck
       PENDING with a live-button prompt forever, invisible to the
       phase=approval-gated Task 22b alert). The corrected rule: a MISSING
       ``approval_deadline`` is only ever a genuine invariant violation on a
       row STILL in the approval phase; on any other phase (or a missing
       row) it is the routine, expected shape of "a decision already moved
       past this row" and must fall through to the evidence-only path, not
       raise.
    2. This read sees the row still in the approval phase, but a decision
       commits between HERE and ``complete_claim`` below -- caught as
       ``CoCommitRejected`` further down, unchanged from round 1.
    """
    deps.gateway.record_protected(channel, ts, state.intent_id, kind="approval")
    row = deps.authority_store.read_pending(state.intent_id)
    still_approval_phase = row is not None and row.get("phase") == pending_mod.PHASE_APPROVAL
    if still_approval_phase:
        deadline_raw = row.get("approval_deadline")
        if not deadline_raw:
            # Every approval-phase PENDING row carries `approval_deadline`
            # unconditionally (`pending.approval_put`/`dispatch_put_on_approve`
            # both set it) -- a row STILL IN THE APPROVAL PHASE reaching
            # here without one is a genuine data invariant violation, not
            # the routine "a decision already moved past this row" shape
            # race 1 above describes. Fail loudly rather than silently
            # completing the claim with no repush and no visibility into
            # why an approval-phase row lacks its deadline.
            raise GatewayError(
                f"_record_approval_post: approval-phase PENDING row for intent_id={state.intent_id!r} "
                "has no approval_deadline"
            )
    evidence_item = _evidence_only_transact_item(state, deps, channel=channel, ts=ts)
    extra = [evidence_item]
    if still_approval_phase:
        extra.append(
            pending_mod.repush_approval_due(
                deps.authority_store.table_name,
                state.intent_id,
                row=row,
                due_at=datetime.fromisoformat(row["approval_deadline"]),
            )
        )

    try:
        deps.replay_store.complete_claim(
            claim_key,
            claimant=claimant,
            result={"channel": channel, "ts": ts},
            now=deps.now,
            extra_transact_items=extra,
        )
    except CoCommitRejected:
        # A decision transaction (approve/deny) landed between the
        # `read_pending` above and this commit and moved the row's `phase`
        # off `approval` -- `repush_approval_due`'s own condition failed,
        # not the claim's. Re-read the CURRENT row: if it is no longer in
        # the approval phase, the repush was never valid to begin with (the
        # row this intent's approval-phase due time lived on is gone), so
        # complete with ONLY the evidence item -- the claim still completes,
        # `slack_approval` still gets recorded, and nothing here re-pushes a
        # due time onto a row a decision has already moved past.
        current_row = deps.authority_store.read_pending(state.intent_id)
        if current_row is not None and current_row.get("phase") == pending_mod.PHASE_APPROVAL:
            # The row is SOMEHOW still in the approval phase after all --
            # not the race this catch exists for. Propagate rather than
            # silently drop the repush a caller may be relying on; this
            # claim is still ours (CoCommitRejected implies index 0 held),
            # so the next ordinary nudge will retry cleanly.
            raise
        try:
            deps.replay_store.complete_claim(
                claim_key,
                claimant=claimant,
                result={"channel": channel, "ts": ts},
                now=deps.now,
                extra_transact_items=[evidence_item],
            )
        except CoCommitRejected:
            # FIX ROUND 2, item 3. The evidence-only retry co-commits
            # exactly ONE extra item now (`evidence_item`, conditioned
            # `attribute_not_exists(pk) AND attribute_not_exists(sk)`), so a
            # SECOND `CoCommitRejected` here can only mean THAT condition
            # failed -- a concurrent writer (the replayed-path backfill, or
            # another recovering holder of a takeover chain) already wrote
            # `slack_approval` evidence for this intent between our own
            # first attempt and this retry. The claim's own condition
            # (index 0) still held (that is what `CoCommitRejected`, as
            # opposed to a plain `ClaimLost`, means), so the claim is still
            # ours to complete -- but the evidence is ALREADY RECORDED by
            # someone else who agrees with this exact (channel, ts), so
            # this is success-already-recorded, not a failure to propagate.
            # One more retry, this time with NO extra items at all, closes
            # the claim out.
            deps.replay_store.complete_claim(
                claim_key,
                claimant=claimant,
                result={"channel": channel, "ts": ts},
                now=deps.now,
                extra_transact_items=[],
            )


def resolve_approval_post(state: FollowupState, deps: FollowupDeps) -> str:
    """Task 16: post the GitHub approval prompt, at most one automatic
    attempt, recovering an ambiguous outcome by searching Slack history
    (binding ruling T6-R3; spec section 4.5).

    Needed only when the intent is in the approval phase, on the approval
    route, no ``slack_approval`` evidence has been recorded yet, AND the
    row's own ``approval_deadline`` has not already passed -- everything
    else (dispatch-phase rows, already-prompted rows, the auto-approve/
    execute route, an overdue row) returns ``not_needed`` without touching
    the claim store at all.

    TASK 17 (final wave, group B): THE DEADLINE CHECK. ``run_followup``
    calls this BEFORE ``expire_if_due`` (Task 9's ordering carry is about
    the RENDER read, not this one -- see that function's own docstring), so
    without this check an already-overdue, never-prompted request would get
    a fresh, clickable approval prompt posted here and THEN be expired in
    the same run: a live "Approve"/"Deny" message for a request the very
    same pass just cancelled. Reading ``approval_deadline`` off
    ``state.pending`` -- the SAME already-read row Task 9's carry uses,
    never a fresh read -- also correctly refuses when a CONCURRENT sweep
    already won the expiry race out from under this call: ``state`` is
    stale either way (the row moved to ``phase=closed`` before this call
    ever ran ``expire_if_due`` itself), and the deadline having passed is
    true regardless of who the eventual winner is.

    A row STILL in the approval phase with NO ``approval_deadline`` at all
    is NOT treated as "not yet due" here -- every approval-phase writer sets
    it unconditionally (``_record_approval_post``'s own docstring), so its
    total absence on a row this gate still considers in-phase is the same
    genuine data invariant violation ``_record_approval_post`` fails loudly
    on, not a routine "overdue" shape this gate should silently swallow as
    ``not_needed``. Only a deadline that is PRESENT and has passed short-
    circuits here; a missing one falls through unchanged, exactly as before
    this task, so that invariant violation still surfaces downstream.
    """
    pending = state.pending
    submission = state.submission or {}
    deadline_raw = (pending or {}).get("approval_deadline")
    overdue = bool(deadline_raw) and deadline_raw <= pending_mod.iso(deps.now)
    if (
        pending is None
        or pending.get("phase") != pending_mod.PHASE_APPROVAL
        or submission.get("route") != "approval"
        or state.slack_approval is not None
        or overdue
    ):
        return "not_needed"

    channel = valid_approval_channel(deps.read_config("approval_channel"))
    if not channel:
        logger.warning("github_jit.followup.approval_channel_invalid")
        return "no_channel"

    claim_key = approval_post_claim_key(state.intent_id)
    claimant = _approval_post_claimant()

    # -- pre-claim read: distinguish an operator's unresolved row from an
    # ordinary live/expired lease BEFORE begin_claim, because mark_unresolved
    # pushes the lease 3650 days out -- begin_claim on such a row would raise
    # ClaimInProgress and this caller could never tell "an operator is
    # already on this" apart from "someone else is mid-attempt right now".
    existing = deps.replay_store.read_claim(claim_key)
    if existing is not None and existing.get("state") == "pending" and existing.get("unresolved"):
        return "unresolved"

    try:
        outcome = deps.replay_store.begin_claim(claim_key, claimant=claimant, now=deps.now)
    except ClaimInProgress:
        return "in_progress"

    if outcome.replayed:
        # `state.slack_approval` is UNCONDITIONALLY `None` on every path that
        # reaches here: the function's own opening gate (above) already
        # returns `not_needed` whenever `state.slack_approval is not None`,
        # before `begin_claim` is ever called. FIX ROUND 2 (item 4): a prior
        # version of this branch re-checked `state.slack_approval is None`
        # here too, which was dead -- always true, unreachable otherwise --
        # and its own test could never actually exercise the "already
        # populated" case without calling `resolve_approval_post` in a way no
        # real caller can (past its own opening gate). Removed.
        result = outcome.result or {}
        channel_result = result.get("channel")
        ts_result = result.get("ts")
        if channel_result and ts_result:
            try:
                deps.authority_store.save_evidence(
                    state.intent_id,
                    evidence_id=_SLACK_APPROVAL_EVIDENCE_ID,
                    payload={"channel": channel_result, "ts": ts_result},
                    now=deps.now,
                )
            except IntentConflict:
                # A concurrent run already backfilled it between this
                # caller's read_snapshot and this claim read -- the row is
                # recorded either way, so the second writer's own
                # IntentConflict is not a failure, just a lost race for a
                # write whose outcome it already agrees with.
                pass
        return "not_needed"

    previous = outcome.previous or {}
    attempt_started_at = previous.get("attempt_started_at")
    # T6-R3(a), per T16-R1 (a controller correction after review found this
    # task's first draft unsafe): ANY `attempt_started_at` on the claim ->
    # search first, regardless of `released_reason`. `released_reason`
    # describes only the RELEASING holder's own step, never the attempt
    # `attempt_started_at` actually names. Adversarial chain a
    # "released_reason present -> post directly" rule would reopen: holder
    # A annotates t1 and posts AMBIGUOUSLY (the message really lands) and
    # crashes before completing; holder B takes the abandoned claim over and
    # fails DEFINITELY before ever searching or posting (e.g. a token fetch
    # error) and calls `release_claim(reason="definite_failure")` --
    # `released_reason` is now set, but `attempt_started_at` is STILL A's
    # t1 (`release_claim` never touches it). Holder C would then see that
    # `released_reason` and post a SECOND message without ever searching
    # for A's landed one. Only the COMPLETE ABSENCE of `attempt_started_at`
    # (never annotated by any holder) means posting is safe outright.

    # Rule (d): the search window's lower bound must NOT come from the
    # latest annotation. ``_take_over``'s own ``previous`` only ever carries
    # ``released_reason``/``attempt_started_at``/``unresolved`` (store.py is
    # out of this task's Files list, so that shape cannot be widened) --
    # ``first_attempt_started_at`` is never in it. Under this caller's own
    # FRESH lease nobody else can annotate this row, so a plain
    # ``read_claim`` right after a non-replayed ``begin_claim`` is an
    # authoritative read of whatever a PRIOR holder actually wrote.
    claim_row = deps.replay_store.read_claim(claim_key) or {}
    first_attempt_started_at = claim_row.get("first_attempt_started_at")

    if attempt_started_at:
        # T6-R3(b): distinguish a search that COMPLETED and found nothing
        # (falls through below -- authorizes exactly one post) from one
        # that could not complete at all (a pagination-guard/transport
        # `GatewayError`, or Slack's own `"missing_scope"` refusal) --
        # EITHER of which must go to an operator and never fall through to
        # a post. Only `_search_approval_post` returning `None` -- a
        # genuinely finished search -- may authorize posting; catching
        # `GatewayError` into a local sentinel keeps that case from ever
        # being mistaken for a completed miss.
        first_attempt = first_attempt_started_at or attempt_started_at
        try:
            found = _search_approval_post(
                state,
                deps,
                channel=channel,
                attempt_started_at_iso=attempt_started_at,
                first_attempt_iso=first_attempt,
            )
        except GatewayError:
            deps.replay_store.mark_unresolved(claim_key, claimant=claimant, now=deps.now)
            logger.warning("github_jit.followup.approval_post_unresolved")
            return "unresolved"

        if found == "missing_scope":
            deps.replay_store.mark_unresolved(claim_key, claimant=claimant, now=deps.now)
            logger.warning("github_jit.followup.approval_post_unresolved")
            return "unresolved"

        if found is not None:
            _record_approval_post(state, deps, channel=channel, ts=found, claim_key=claim_key, claimant=claimant)
            return "recovered"

        # found is None: the search COMPLETED and matched nothing.
        # T6-R3(b) ("a COMPLETED search miss authorizes a post -- prevents
        # livelock") is the recovery path for a DEFINITE prior failure that
        # `released_reason` records: the spec's own model (§4.5's binding
        # row) is "definite failure -> release -> the NEXT run may post;
        # ambiguous -> never re-post", and (a)'s search is defense-in-depth
        # on TOP of that, not a replacement for it. Without
        # `released_reason` on the row, this claim's `attempt_started_at`
        # names an AMBIGUOUS attempt (or a live one this run's own takeover
        # inherited) that Slack never definitively told us didn't land --
        # the brief's own R7 tests (`test_an_ambiguous_outcome_is_never_
        # re_posted`, `test_an_expired_claim_searches_before_posting`) and
        # the §4.5 binding row both require an empty search there to end at
        # `unresolved`, not fall through to a second automatic attempt.
        if "released_reason" not in previous:
            deps.replay_store.mark_unresolved(claim_key, claimant=claimant, now=deps.now)
            logger.warning("github_jit.followup.approval_post_unresolved")
            return "unresolved"

        # Fall through to the post path below with a FRESH attempt_started_at
        # (T6-R3(c)); first_attempt_started_at is left untouched (already
        # read above, and a prior attempt_started_at existing means a first
        # value was written when that attempt was originally annotated, so
        # the "write if absent" branch below is a no-op here, not a second
        # write).

    # Posting is safe here in either of two cases:
    # * no attempt_started_at has ever been written for this claim (a
    #   brand-new claim, or a takeover of a row that crashed between
    #   begin_claim and annotate_claim, before any post could have
    #   happened) -- Ruling PF6.
    # * attempt_started_at WAS present, `released_reason` was ALSO present
    #   (a definite prior failure), and the search above completed and
    #   found nothing -- T6-R3(b): a completed miss authorizes exactly one
    #   post, so a claim that keeps crashing right after a definite
    #   failure's release does not livelock forever unresolved.
    now_iso = deps.now.isoformat()
    annotate_fields = {"attempt_started_at": now_iso}
    if first_attempt_started_at is None:
        annotate_fields["first_attempt_started_at"] = now_iso
    deps.replay_store.annotate_claim(claim_key, claimant=claimant, fields=annotate_fields)

    context = _render_context(state, deps)
    try:
        response = deps.gateway.post_github_approval(
            channel=channel, intent=state.intent, context=context, attempt_started_at=now_iso
        )
    except ApprovalPostFailed as error:
        if error.definite:
            deps.replay_store.release_claim(claim_key, claimant=claimant, now=deps.now, reason="definite_failure")
            return "definite_failure"
        return "ambiguous"

    ts = response.get("ts")
    if not ts:
        # An ``ok: true`` response with no ``ts`` is not a shape
        # ``post_github_approval`` is supposed to produce, but recording a
        # ``None`` coordinate (an unconditional ``put_item``) before
        # ``complete_claim`` raises on the malformed result would leave the
        # claim mid-post with no way back. Leave it exactly where an
        # ambiguous outcome leaves it -- annotated, not released, not
        # completed -- so the next run's search path is what resolves it.
        raise GatewayError(f"post_github_approval returned no ts: {response!r}")
    channel_posted = response.get("channel", channel)
    _record_approval_post(state, deps, channel=channel_posted, ts=ts, claim_key=claim_key, claimant=claimant)
    return "posted"


def _unresolved_claim_row(deps: FollowupDeps, claim_key: str) -> dict | None:
    """The stored claim row, ONLY if it is a live, ``unresolved`` claim --
    the shared precondition both Task 25 operator actions gate on. ``None``
    for a missing row, a COMPLETE row, or a row that is pending but was
    never marked ``unresolved`` (still automatic-circulation territory, not
    an operator's to touch).
    """
    row = deps.replay_store.read_claim(claim_key)
    if row is None or row.get("state") != "pending" or not row.get("unresolved"):
        return None
    return row


def _is_unsupported_kind(intent_id: str, deps: FollowupDeps) -> bool:
    """Whether these ``deps`` cannot follow this request up. The operator tools
    ask before they touch the claim.
    """
    try:
        stored = deps.authority_store.read_intent_for_action(intent_id)
    except UnsupportedTargetKind:
        unsupported = True
    else:
        unsupported = stored is not None and isinstance(stored.intent, TeamIntent) and deps.read_team_grant is None
    if unsupported:
        logger.warning("github_jit.followup.kind_unsupported intent_id=%s", intent_id)
    return unsupported


def resolve_unresolved_by_ts(intent_id: str, ts: str, deps: FollowupDeps) -> str:
    """Task 25, operator tool 1: an operator has FOUND the approval message
    Slack's own UI (a human looking at the channel) and names its exact
    ``ts``. Records it as this intent's approval post ONLY if it passes the
    SAME matcher the automatic recovery search uses
    (``gateway.fetch_approval_post_by_ts`` -> ``_is_our_approval``, Task 5) --
    so the caller cannot smuggle in a coordinate the bot never posted for
    this intent; naming an arbitrary ``ts`` is not a forgery primitive.

    Acts AS THE STORED CLAIMANT (``read_claim`` first, per the store's own
    fencing -- every write below is conditioned on that exact claimant, never
    a fresh one this call invents), so the completed claim's provenance
    still traces back to whichever automatic/earlier attempt actually owns
    this row.

    Returns:
    * ``"not_unresolved"`` -- no live ``unresolved`` claim exists for this
      intent; nothing read or written beyond the one ``read_claim``.
    * ``"unsupported"`` -- the request's kind cannot be followed up here; the
      claim is untouched.
    * ``"no_channel"`` -- the approval channel config is unset/malformed;
      nothing else attempted.
    * ``"not_our_approval_post"`` -- the named ``ts`` does not resolve to a
      message this matcher accepts (wrong bot, wrong intent, or no message
      at all at that ts). No side effect: the claim stays exactly as it was.
    * ``"missing_scope"`` -- Slack itself refused the read; the claim stays
      unresolved, unchanged, for another attempt.
    * ``"resolved"`` -- the coordinate was recorded and the claim completed.
    * ``"retry"`` -- ``_record_approval_post`` raised ``CoCommitRejected``:
      this call STILL HOLDS THE CLAIM (index 0 of its transaction's own
      condition held -- that is precisely what distinguishes
      ``CoCommitRejected`` from a plain ``ClaimLost``), but a CO-COMMITTED
      item -- the approval-due repush -- lost its own race: the PENDING
      row's ``pending_due_at`` changed underneath this call between its own
      reads and its commit, while the row itself never left the approval
      phase. TASK 25 RUNBOOK CORRECTION (final wave, group E): the real
      cause here is the AUTHORITY's own ``pending_store.push_due`` (``src/
      app_github_authority.py`` -- e.g. its error-backoff, refusal or
      dispatch-sent paths), whose ``ConditionExpression`` is
      ``attribute_exists(pk)`` ONLY, with NO ``phase`` guard at all -- it
      can update ``pending_due_at`` on a row still genuinely in the
      approval phase. A CONCURRENT F RUN'S OWN REPUSH
      (``repush_approval_due``, used only from this method above) is NOT
      the cause: that write is itself conditioned on ``phase = :approval
      AND pending_due_at = :old``, so two F runs racing each other lose
      through the SAME transaction's own condition (a plain ``ClaimLost``
      on the claim, not this ``CoCommitRejected`` shape) rather than
      silently overwriting one another's due time. Nothing here was undone
      or released; a caller may simply call this function again with the same
      arguments and it will retry cleanly from a fresh read.
    * ``"busy"`` -- either a ``CoCommitConflict`` (DynamoDB never adjudicated
      a condition at all -- two writers collided on the SAME item in the
      SAME instant and one was arbitrarily cancelled; this claim MAY STILL
      BE OURS, a re-read may show either writer's state or neither yet) or
      a plain ``ClaimLost`` (index 0 of THIS call's own condition was
      evaluated and found false -- a concurrent writer genuinely took this
      claim over). Either way the caller re-reads the claim (e.g. the
      runbook's §0) to see who won, exactly as the automatic path's own
      races are handled.
    """
    claim_key = approval_post_claim_key(intent_id)
    row = _unresolved_claim_row(deps, claim_key)
    if row is None:
        return "not_unresolved"
    claimant = row["claimant"]
    if _is_unsupported_kind(intent_id, deps):
        return "unsupported"

    channel = valid_approval_channel(deps.read_config("approval_channel"))
    if not channel:
        logger.warning("github_jit.followup.approval_channel_invalid")
        return "no_channel"

    found = deps.gateway.fetch_approval_post_by_ts(channel=channel, ts=ts, intent_id=intent_id)
    if found == "missing_scope":
        return "missing_scope"
    if found is None:
        return "not_our_approval_post"

    state = read_snapshot(intent_id, deps)
    try:
        _record_approval_post(state, deps, channel=channel, ts=found, claim_key=claim_key, claimant=claimant)
    except CoCommitRejected:
        # CoCommitRejected IS a ClaimLost subclass -- must be caught FIRST.
        # `_record_approval_post`'s own docstring: this claim is STILL OURS
        # (its condition, index 0, held); only a co-committed item lost its
        # own race. FIX ROUND 2 (Opus re-review, Minor 2): the earlier
        # comment here said "a concurrent decision" -- wrong. An approve
        # moves the row's phase to `dispatch`; a deny moves it to `closed`;
        # NEITHER leaves it `still in the approval phase`, which is the
        # ONLY case `_record_approval_post` re-raises a raw
        # `CoCommitRejected` for (its own docstring: "the row is SOMEHOW
        # still in the approval phase after all"). What actually causes
        # THAT shape is `repush_approval_due`'s own condition failing on
        # the row's CURRENT `pending_due_at` -- a concurrent F run's own
        # repush already moved it out from under this one. Reporting this
        # as "busy" would tell the caller someone else took the claim over,
        # which is false -- nothing here was released, and simply calling
        # this function again (not a fresh read_claim, just a retry) is the
        # correct next step.
        return "retry"
    except CoCommitConflict:
        # DynamoDB never adjudicated a condition here: two writers collided
        # on the same item in the same instant and one was arbitrarily
        # cancelled (store.py's own docstring on this exception) -- the
        # claim may still be ours. Same "busy" string as a plain ClaimLost
        # below; the operator action is the same either way: re-check the
        # claim (runbook §0) and re-run.
        return "busy"
    except ClaimLost:
        # A plain ClaimLost (not one of the two subclasses above): index 0
        # of THIS call's own condition failed, evaluated and found false --
        # a concurrent writer (another operator racing the same row) has
        # genuinely taken this claim over. record_protected is an
        # unconditional Put (harmless if it already ran); nothing here
        # releases a claim that is no longer this call's to release.
        return "busy"
    return "resolved"


def authorize_repost(intent_id: str, deps: FollowupDeps) -> "dict | str":
    """Task 25, operator tool 2: an operator has confirmed no copy of the
    approval post exists and authorizes exactly one more automatic attempt.

    Acts AS THE STORED CLAIMANT: ``clear_unresolved`` (reverses
    ``mark_unresolved``'s far-future lease so the row can be taken over
    again) then ``release_claim(reason="operator_authorized_repost")`` --
    both conditioned on that claimant, per the store's own fencing. Then
    ``run_followup`` takes the row over fresh and runs its ordinary Task 16
    T6-R3(a) rule: because ``attempt_started_at`` still names the original
    (ambiguous) attempt, the takeover SEARCHES FIRST -- so the worst a
    forged or mistimed call can do is one duplicate prompt (spec §4.5), and
    the common case (the search finds the original) posts nothing new at
    all, which is exactly the runbook's "re-post only after confirming no
    copy exists" enforced in code rather than left to operator discipline.

    Returns ``"not_unresolved"`` (as a bare string, matching
    ``resolve_unresolved_by_ts``'s vocabulary) when no live ``unresolved``
    claim exists -- nothing is cleared, released, or re-driven. Returns
    ``"busy"`` if a concurrent writer (another operator, racing the same
    claimant) already moved this claim between the precondition read and
    either ``clear_unresolved`` or ``release_claim`` -- ``clear_unresolved``
    RAISES ``ClaimLost`` on that race (unlike ``release_claim``, which
    reports it as a bool), so both are handled the same way here rather than
    letting one of the two propagate an unhandled exception for what is, to
    a caller, the identical "someone else already acted on this" outcome.
    ``"unsupported"``, with the claim untouched, for a request whose kind cannot
    be followed up here. Otherwise returns ``run_followup``'s own result dict
    unchanged.
    """
    claim_key = approval_post_claim_key(intent_id)
    row = _unresolved_claim_row(deps, claim_key)
    if row is None:
        return "not_unresolved"
    claimant = row["claimant"]
    if _is_unsupported_kind(intent_id, deps):
        return "unsupported"

    try:
        deps.replay_store.clear_unresolved(claim_key, claimant=claimant, now=deps.now)
    except ClaimLost:
        return "busy"

    released = deps.replay_store.release_claim(
        claim_key, claimant=claimant, now=deps.now, reason="operator_authorized_repost"
    )
    if not released:
        return "busy"

    return run_followup(intent_id, deps)


#: The approver identity an expiry sweep's cancellation is recorded under --
#: distinct from ``AUTO_APPROVER_ID`` (no human decided anything either way)
#: and from any real Slack user id, so an audit reader can always tell F's
#: own sweep apart from a human deny.
_EXPIRY_ACTOR_ID = "authority:expiry"


def _is_all_conditional_or_none(error) -> bool:
    """Whether every reason on a ``TransactionCanceledException`` is either
    a condition DynamoDB evaluated and found false, or the sentinel
    ``"None"``/``None`` DynamoDB uses for an item whose condition it never
    needed to report as failed (the OTHER co-committed item, when the first
    one is what actually lost).

    A ``"TransactionConflict"`` reason anywhere means DynamoDB never
    adjudicated a condition at all -- a genuinely concurrent writer, not an
    expiry that lost a fair fight -- and must propagate rather than be read
    as a clean, adjudicated loss (``expire_if_due``'s docstring: "any other
    error raises").
    """
    reasons = error.response.get("CancellationReasons") or []
    if not reasons:
        return False
    return all(reason.get("Code") in ("ConditionalCheckFailed", "None", None) for reason in reasons)


def expire_if_due(state: FollowupState, deps: FollowupDeps) -> Literal["expired", "not_due", "lost"]:
    """The §6.4a approval-expiry transaction: close an overdue PENDING row
    with an ``approval_expired`` cancellation, in ONE ``TransactWriteItems``
    that contends on the SAME row an approve/deny decision's own co-commit
    contends on (``dispatch_put_on_approve``/``closed_put`` in
    ``decision_dispatch.py``).

    T15 CARRY (binding): reads ``state.pending`` -- the row ``read_snapshot``
    ALREADY READ -- never a fresh read of its own, and branches on THAT row's
    own ``phase``/``approval_deadline``, never on ``state.status`` (derived
    from decision/cancellation evidence, not the PENDING row, and therefore
    stale-by-construction relative to a concurrent decision that has not yet
    been reflected in a re-read snapshot). A caller that wants an up-to-date
    answer must pass a freshly ``read_snapshot``'d state, exactly as
    ``run_followup`` does.

    Returns:
    * ``"not_due"`` -- the row is not a candidate at all (missing, not in the
      approval phase, or its own ``approval_deadline`` has not yet passed).
      The transaction is never attempted, so a concurrent decision cannot be
      disturbed by a call that had no business touching this row yet.
    * ``"expired"`` -- this call's transaction committed: F's sweep won.
    * ``"lost"`` -- the transaction's OWN condition (``phase = :approval AND
      approval_deadline <= :now`` on the PENDING put, ``attribute_not_exists(pk)``
      on the cancellation evidence put) failed. A concurrent decision (or a
      concurrent expiry attempt) already moved the row; the caller re-reads to
      learn who actually won, exactly as an approve/deny decision does on its
      own lost race (``decision_dispatch.py``'s ``_refuse_after_lost_race``).

    Any OTHER error -- a genuine ``TransactionConflict`` (DynamoDB refusing to
    adjudicate two simultaneous writers, never itself a condition failure), a
    transport failure, a throttle -- propagates. Folding those into ``"lost"``
    would tell a caller its sweep cleanly lost an adjudicated race when
    DynamoDB adjudicated nothing at all.
    """
    from botocore.exceptions import ClientError

    row = state.pending
    if row is None or row.get("phase") != pending_mod.PHASE_APPROVAL:
        return "not_due"
    if row.get("approval_deadline", "") > pending_mod.iso(deps.now):
        return "not_due"

    from src.github_jit.authority import cancellation_payload

    cancellation_item = deps.authority_store.evidence_transact_item(
        state.intent_id,
        evidence_id=_CANCELLATION_EVIDENCE_ID,
        payload=cancellation_payload("approval_expired", actor_id=_EXPIRY_ACTOR_ID),
        now=deps.now,
    )
    closed_item = pending_mod.closed_put(
        deps.authority_store.table_name,
        state.intent_id,
        now=deps.now,
        closed_reason="approval_expired",
        condition="expiry",
        # A full-item write: a team row has to keep saying that it is one.
        **({"target_kind": TEAM} if isinstance(state.intent, TeamIntent) else {}),
    )

    try:
        deps.authority_store.transact_write([cancellation_item, closed_item])
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code != "TransactionCanceledException" or not _is_all_conditional_or_none(error):
            raise
        logger.info("github_jit.followup.expiry_lost intent_id=%s", state.intent_id)
        return "lost"

    return "expired"


def run_followup(intent_id: str, deps: FollowupDeps) -> dict:
    """F's entry point: read, resolve the approval post, expire if due,
    invoke the grant authority if warranted, re-read, re-render, notify.

    THE RE-READ AFTER THE HOOKS IS UNCONDITIONAL, not only on an authority
    invocation. This is what satisfies the Task 9 carried obligation that
    the overdue-approval expiry step (``expire_if_due``, Task 17) runs
    BEFORE the status that gets rendered and notified is derived -- an
    expiry that commits and is then rendered from a stale, pre-expiry read
    would show a decided/expired request as still awaiting one.

    ``resolve_approval_post`` STILL RUNS BEFORE ``expire_if_due`` (their
    relative order here is unchanged) -- what final-wave group B (Task 17)
    changed is ``resolve_approval_post``'s OWN opening gate, which now
    refuses to post once the same already-read ``state.pending``'s
    ``approval_deadline`` has passed. That is sufficient on its own: an
    overdue row never gets a fresh prompt regardless of which of these two
    calls runs first, and it means the Task 9 re-read obligation above did
    not have to be disturbed to fix it.
    """
    try:
        state = read_snapshot(intent_id, deps)
    except UnsupportedTargetKind:
        logger.warning("github_jit.followup.kind_unsupported intent_id=%s", intent_id)
        return {"status": "unsupported_kind"}

    resolve_approval_post(state, deps)
    expire_if_due(state, deps)

    row = deps.authority_store.read_pending(intent_id)
    if should_invoke_authority(row, deps.now):
        deps.invoke_authority(intent_id)

    state = read_snapshot(intent_id, deps)

    rerender_all(state, deps)
    notify(state, deps)

    status_name, reason = state.status
    logger.info("github_jit.followup.done status=%s", status_name)
    return {"intent_id": intent_id, "status": status_name, "reason": reason}
