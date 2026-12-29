"""The requester's SUBMIT click: every check, before any claim (plan Task 13).

``decision_dispatch.py`` (Task 12) proved the order that keeps a rejected
approve/deny click from locking out a later genuine one: read the intent,
verify the click's coordinate, bind it against the stored snapshot, check
eligibility, THEN claim. SUBMIT is a different action on the same intent and
needs its own dispatcher (a SUBMIT must never be able to consume the
``DECISION#`` claim key -- see ``decision_dispatch.py``'s own step 0), but the
reason for the ordering is identical (``decision_dispatch.py:16-22``): every
check here is a plain read, so a malformed or forged SUBMIT click leaves no
``SUBMIT#`` claim behind, and the requester's own genuine retry is never told
"another worker holds this" because of an attacker's or a stale click's
failed attempt first.

PART (b) (Task 14): THE CLAIM, THE COMMIT, AND REPLAY. Once every check above
has either passed or 5b has determined the click is a replay, this module
mirrors ``decision_dispatch.py``'s own claim/co-commit shape (steps 5-7
there): the deadline floor is checked BEFORE ``begin_claim`` (never after --
a claim taken and then refused for budget reasons would strand a legitimate
click behind a claim nobody completes); ``begin_claim(submit_replay_key(id))``
either returns the ORIGINAL result (a genuine replay -- including PF4's
short-circuit, which reaches this exact call with nothing else left to do)
or grants this caller the right to commit; and the commit itself co-writes
THREE things in one transaction -- ``complete_claim``'s own claim row, the
``EVIDENCE#submission`` row, and the PENDING row the route implies (an
``approval`` row via ``pending.approval_put``, or a ``dispatch`` row via
``pending.dispatch_put_from_submit`` for the auto-approve/execute route) --
so "this submission is recorded" and "the PENDING row reflects it" cannot
come apart, for the same reason Task 12's decision commit cannot let its own
two writes come apart.

``CoCommitRejected`` (a co-committed item's condition held false while this
claim's own condition held) is UNREACHABLE through every existing writer of
this intent's PENDING row today -- ``approval_put`` and
``dispatch_put_from_submit`` are BOTH conditioned on
``attribute_not_exists(pk)``, i.e. this is the FIRST write to ever create the
row, and nothing else races to create it first except a genuinely concurrent
SUBMIT claim on the SAME intent, which ``begin_claim``'s own condition
already serializes. Logged at ERROR, not silently swallowed, because
reaching it at all means some future PENDING writer broke that invariant.

STEP 0 gates on ``evidence.action`` exactly as ``decision_dispatch.py``'s own
step 0 gates on APPROVE/DENY -- ``not_a_submission`` for anything else, no
write, before any read at all. Without it a boundary bug that routed an
APPROVE/DENY/REVOKE evidence object here would pass every check below (the
actor/coordinate/binding checks are action-agnostic) and be treated as a
submission.

THE ORDER, and why steps 6-8 do not always run (PF4, a spec flaw the
controller's pre-flight scan caught): after confirming the clicker IS the
intent's own requester, this dispatcher must decide whether the click is a
BRAND NEW submission or a RETRY of one that already committed. A retry can
arrive hours later -- the request may by then be sitting in its 48h approval
window, or even in dispatch -- and none of the "is this submission still
valid" checks below (the 24h confirm window, the request-policy re-check,
the routing-tightened guard) have any business running against an intent
that isn't being submitted anymore. Running them anyway means a retry click
that lands after the 24h confirm window would cancel a request that is
ALREADY LIVE further down the pipeline, purely because nobody informed the
retry it was too late to matter. So 5b comes first, and it is a "read but do
not act" step: if a submission was already recorded (evidence, or a claim
that is COMPLETE, or a PENDING claim whose lease is still live), the
cancelling checks (6-8) are skipped entirely and the function falls straight
through to the single hand-off point at the end, where Task 14's claim/commit
machinery replays the original result rather than re-deriving a fresh one
from checks that no longer apply. Only a PENDING claim with an EXPIRED lease
(a worker crashed before it could commit -- no submission evidence exists) is
treated as a fresh click and runs steps 6-8 normally.

WHY THE COORDINATE CHECK USES ``expected_kind="confirmation"``. The requester
confirms in a DM, a different message KIND from the approval prompt an
administrator later clicks. Reusing the approval kind here would let a
CONFIRMATION coordinate authorize an approval click and vice versa -- the
same cross-kind confusion ``decision_dispatch.py`` closes for approve/deny.

WHY THE ACTOR CHECK IS AGAINST THE INTENT, NEVER THE PROTECTED-MESSAGE ROW.
``verify_click_coordinate`` proves the click came from a real confirmation
message this authority posted for THIS intent; it says nothing about WHO is
allowed to click it. Only the intent's own ``actor_id`` -- read from the
authority's own snapshot, never from the evidence's claimed identity -- may
submit it. A web actor (``web:<email>``) can never equal a Slack user id, so
this same check is what makes a web-originated identity unable to submit a
Slack-side confirmation regardless of anything else about the click.

IMPORTS ARE LAZY, matching ``decision_dispatch.py``'s cold-start discipline
(``decision_dispatch.py:70-80``): this module sits on the same 3-second
Slack-ack path, and every module it drags in eagerly is cold-start cost paid
whether or not that path is actually exercised.

LOGGING CONTRACT, IDENTICAL TO ``decision_dispatch.py``'s: ``GatewayDenied``
and ``EvidenceRejected``/``CanonicalizationError`` are logged by ``.reason``
only, never ``str(exc)``, ``logger.exception``, or ``exc_info=True`` -- all
three format ``__cause__``, which on this path can still carry the raw signed
body.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Callable, Literal

if TYPE_CHECKING:
    from src.github_jit.authority_store import StoredIntent
    from src.security.deadline import Deadline

logger = logging.getLogger(__name__)

#: The replay/claim key prefix for a SUBMIT. Distinct from ``DECISION#``
#: (``decision_dispatch.py``) because SUBMIT and an approve/deny are
#: different actions on the same intent and must never share one claim slot.
SUBMIT_KEY_PREFIX = "SUBMIT#"

#: The fixed evidence id a committed submission is recorded at (Task 14).
#: Read here (5b) without being written here: this file only ever checks
#: whether it already exists.
SUBMISSION_EVIDENCE_ID = "submission"

#: How long a requester has to confirm after requesting, before the click is
#: refused and the request cancelled. Spec §3.4/§4.3 step 6.
CONFIRM_WINDOW = timedelta(hours=24)

#: The one "please retry" message every busy-shaped refusal on this path uses
#: for a DEADLINE-floor refusal specifically, matching
#: ``decision_dispatch.py``'s ``_BUSY_MESSAGE`` constant so the two
#: dispatchers cannot drift in wording for the same user-facing situation.
#: NOT reused for ``submission_in_progress`` -- spec §3.4 gives that its own
#: ephemeral text ("Already submitting…"), a different situation (another
#: worker's live claim, not this handler declining to start).
_BUSY_MESSAGE = "Busy, please click again."

#: Spec §3.4's fixed text for the two refusals this module writes without a
#: per-reason message: an in-flight duplicate, and a configuration problem
#: (I1) that must never look like the requester's fault.
_SUBMISSION_IN_PROGRESS_MESSAGE = "Already submitting…"
_CONFIG_BLOCKED_MESSAGE = "Can't be submitted right now; operators alerted."


class SubmissionRefused(Exception):
    """The SUBMIT click was not honoured and nothing new was committed.

    ``reason`` is a stable machine code, matching ``DecisionRefused``'s
    contract. ``cancelled`` is True only when this refusal ALSO wrote an
    immutable cancellation intent (a terminal policy refusal, an expired
    confirmation window, or routing that tightened since an auto-decision).
    ``config_blocked`` is True only for a CONFIGURATION refusal (I1): the
    button must stay live and nothing is written, because an operator's
    mistake is not the requester's fault. ``rerender`` is True only for
    ``intent_cancelled``, telling the caller the clicked message itself is
    stale and should be re-rendered rather than merely told "no".
    ``outcome_unknown`` is True only for ``commit_submission``'s transport-error
    arm: the commit transaction may or may not have landed.
    """

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        cancelled: bool = False,
        config_blocked: bool = False,
        rerender: bool = False,
        outcome_unknown: bool = False,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.cancelled = cancelled
        self.config_blocked = config_blocked
        self.rerender = rerender
        self.outcome_unknown = outcome_unknown


@dataclasses.dataclass(frozen=True)
class SubmissionOutcome:
    """What ``dispatch_submission`` actually did.

    ``route`` names which half of the pipeline this submission entered:
    ``"approval"`` when a human must decide, ``"execute"`` when the stored
    decision already approves it. ``replayed`` and ``stored_intent`` mirror
    ``DecisionOutcome``'s fields for the same reason: a caller rendering the
    click's outcome needs to know which happened and against which snapshot,
    without a second, possibly-divergent read.
    """

    route: Literal["approval", "execute"]
    replayed: bool
    stored_intent: "StoredIntent"
    result: dict


def submit_replay_key(intent_id: str) -> str:
    return f"{SUBMIT_KEY_PREFIX}{intent_id}"


def _lease_is_live(lease_expires_at: Any, *, now: datetime) -> bool:
    """Whether a PENDING claim's lease has not yet expired.

    Parses BOTH sides as real ``datetime`` values via ``store._parse_datetime``
    (the SAME parser ``EvidenceReplayStore`` uses on its own stored rows,
    including its naive-datetime guard) rather than comparing the stored ISO
    string lexicographically: ``store.py``'s own ``_isoformat`` drops the
    fractional-second component when it is exactly zero, so two otherwise-
    equal instants can serialize to strings of different widths that a plain
    string comparison would order incorrectly.
    """
    if not lease_expires_at:
        return False
    from src.security.store import _parse_datetime

    return _parse_datetime(lease_expires_at) > now


def _cancel(authority_store, intent_id: str, *, reason: str, actor_id: str, now: datetime) -> None:
    """Write the one cancellation row this refusal implies.

    Tolerates ``IntentConflict``: a cancellation already exists (an earlier
    reason, or a genuinely concurrent one), and the FIRST one stands --
    exactly ``cancellation_payload``'s and ``AuthorityStore.save_evidence``'s
    own idempotency contract. Routed through ``cancellation_payload`` (Task 1
    CARRY), never a hand-built dict, so the one place that checks membership
    in ``CANCELLATION_REASONS`` cannot be bypassed by a variable-reason
    writer -- an unrecognised reason raises ``AuthorityRefused`` and
    propagates, exactly as ``decision_dispatch.py`` lets it: a reason falling
    out of the vocabulary is a programming/configuration error, not an
    illegitimate click.
    """
    from src.github_jit.authority import cancellation_payload
    from src.github_jit.authority_store import IntentConflict

    try:
        authority_store.save_evidence(
            intent_id,
            evidence_id="cancellation",
            payload=cancellation_payload(reason, actor_id=actor_id),
            now=now,
        )
    except IntentConflict:
        # Already cancelled -- the first reason stands. Not this function's
        # problem to reconcile; the caller's refusal reason is still correct
        # for what THIS click observed.
        pass


def route_from_stored(*, intent_id: str, decision: dict | None, evaluation: dict) -> Literal["approval", "execute"]:
    """ROUTE from the stored evaluation/decision -- an APPROVE decision
    already recorded (auto-approval, or an unusually fast human click that
    raced ahead of this submission) sends the submission straight to
    execution; no decision at all with ``requires_human`` sends it to the
    ordinary approval queue. Anything else is a state this dispatcher does
    not understand and must not guess at."""
    if decision is not None and decision.get("decision") == "approve":
        return "execute"
    if decision is None and evaluation.get("requires_human") is True:
        return "approval"
    logger.error(
        "github_jit.submission.inconsistent_state intent_id=%s decision=%s requires_human=%s",
        intent_id,
        decision.get("decision") if decision else None,
        evaluation.get("requires_human"),
    )
    raise SubmissionRefused("inconsistent_state", "This button is no longer valid.")


def commit_submission(
    *,
    authority_store,
    replay_store,
    claim_key: str,
    claimant: str,
    intent_id: str,
    route: Literal["approval", "execute"],
    submission_payload: dict,
    now: datetime,
    target_kind: str | None = None,
) -> dict:
    """Commit the submission and its PENDING row as ONE transaction with the
    claim itself, so "this submission is recorded" and "the PENDING row
    reflects it" share one atomic fate. The caller holds ``claim_key`` and
    builds ``submission_payload``; returns the claim's recorded result."""
    from botocore.exceptions import BotoCoreError, ClientError

    from src.github_jit import pending as pending_mod
    from src.security.dispatch_common import error_code, release_best_effort
    from src.security.store import ClaimLost, CoCommitConflict, CoCommitRejected

    # Named only for a kind other than a repository's: the pending row is a
    # full item, so a team request has to say what it is.
    kind = {"target_kind": target_kind} if target_kind else {}
    result = {"route": route, "intent_id": intent_id}
    transact_items = [
        authority_store.evidence_transact_item(
            intent_id,
            evidence_id=SUBMISSION_EVIDENCE_ID,
            payload=submission_payload,
            now=now,
        )
    ]
    if route == "approval":
        transact_items.append(pending_mod.approval_put(authority_store.table_name, intent_id, submitted_at=now, **kind))
    elif route == "execute":
        # T14-R1: ``approved_at=now`` (submit time), not the decision row's
        # own ``created_at`` -- ``read_evidence`` returns only the evidence
        # row's payload, not its ``created_at`` attribute, and the brief
        # accepts "or now" as a fallback. This anchors the 24h dispatch
        # window (``pending.DISPATCH_WINDOW``) at SUBMIT time rather than at
        # whenever the auto-decision was originally recorded -- harmless
        # because gate 6 (``request_policy.authorize_request``) above
        # already re-evaluated eligibility fresh, immediately before this
        # commit; ``approved_at`` itself is audit-trail display only, never
        # a security-conditioned field.
        transact_items.append(
            pending_mod.dispatch_put_from_submit(
                authority_store.table_name, intent_id, now=now, approved_at=now, **kind
            )
        )
    else:
        # Fail before any write: an unvalidated route must never fall through to execute.
        raise ValueError(f"commit_submission route must be 'approval' or 'execute', got {route!r}")

    try:
        replay_store.complete_claim(
            claim_key,
            claimant=claimant,
            result=result,
            now=now,
            extra_transact_items=transact_items,
        )
    except CoCommitRejected as rejected:
        # UNREACHABLE through every current writer -- see the module
        # docstring. Logged at ERROR: reaching this means some future PENDING
        # writer broke the "first write ever creates this row" invariant.
        logger.error(
            "github_jit.submission.co_commit_rejected intent_id=%s failed_indices=%s",
            intent_id,
            rejected.failed_indices,
        )
        release_best_effort(
            replay_store,
            claim_key,
            claimant=claimant,
            now=now,
            reason="co_commit_rejected",
            log_prefix="github_jit.submission",
        )
        raise SubmissionRefused("inconsistent_state", "This button is no longer valid.") from rejected
    except CoCommitConflict as conflict:
        # A GENUINELY CONCURRENT writer collided with a CO-COMMITTED item at
        # the same instant (DynamoDB never adjudicated a condition at all --
        # see ``CoCommitConflict``'s own docstring). Unlike
        # ``decision_dispatch.py``'s equivalent handler, there is no re-read
        # to perform here: no PENDING row exists before a SUBMIT ever
        # commits (both ``approval_put`` and ``dispatch_put_from_submit``
        # are the FIRST write that ever creates it), so there is no "who
        # won" state to distinguish -- the only two writers who could ever
        # collide on THIS intent's PENDING row are two SUBMIT commits racing
        # each other, and ``begin_claim``'s own condition already serializes
        # that. The honest answer is simply "try again": release this claim
        # so a later click takes over immediately rather than waiting out
        # the rest of the lease.
        logger.info("github_jit.submission.co_commit_conflict intent_id=%s", intent_id)
        release_best_effort(
            replay_store,
            claim_key,
            claimant=claimant,
            now=now,
            reason="co_commit_conflict",
            log_prefix="github_jit.submission",
        )
        raise SubmissionRefused("busy", _BUSY_MESSAGE) from conflict
    except ClaimLost as lost:
        # T14-R2: a PLAIN ClaimLost -- this claimant's OWN lease expired
        # mid-commit and another worker already took the claim over. The
        # claim is NOT ours any more, so releasing it here would be
        # releasing a claim we do not hold (harmless against
        # ``release_claim``'s own fencing, which would simply no-op, but
        # wrong in intent): refuse busy WITHOUT releasing, exactly as
        # ``decision_dispatch.py`` now also does for the same exception.
        logger.warning("github_jit.submission.claim_lost intent_id=%s", intent_id)
        raise SubmissionRefused("busy", _BUSY_MESSAGE) from lost
    except (ClientError, BotoCoreError) as error:
        # M3: complete_claim's OWN transport failure after the claim was
        # already taken. Whether the transaction actually committed is
        # unknown from here -- release is a harmless no-op if it did (the
        # claim is already COMPLETE and the condition simply fails), and
        # frees the key immediately if it did not.
        logger.warning(
            "github_jit.submission.complete_claim_transport_failed exception_class=%s error_code=%s intent_id=%s",
            type(error).__name__,
            error_code(error),
            intent_id,
        )
        release_best_effort(
            replay_store,
            claim_key,
            claimant=claimant,
            now=now,
            reason="complete_claim_transport",
            log_prefix="github_jit.submission",
        )
        raise SubmissionRefused("busy", _BUSY_MESSAGE, outcome_unknown=True) from error

    return result


def dispatch_submission(
    evidence,
    *,
    authority_store,
    replay_store,
    gateway,
    request_policy,
    accepting: Callable[[], bool],
    now: datetime,
    deadline: "Deadline | None" = None,
    claimant: str | None = None,
) -> SubmissionOutcome:
    """Check and, when the click is legitimate, hand off to the claim.

    ``evidence`` is a ``VerifiedSlackAction`` for ``Action.SUBMIT`` -- already
    signature-verified by the ingress. This function performs every check the
    §3.4/§4.3 order requires BEFORE any write; the claim and commit are Task
    14's continuation of this same function (part b), reached only once
    every check here has passed or 5b has determined the click is a replay.

    ``deadline``, when given, gates ``authorize_request`` on the same floor
    ``decision_dispatch.py`` uses (P3/PF8) -- checked BEFORE the call, never
    after, so the call itself cannot burn the very budget the check protects.
    ``None`` (every existing caller) skips the check entirely.
    """
    from src.security.evidence import Action, CanonicalizationError, EvidenceRejected, bind_action
    from src.security.slack_gateway import GatewayDenied

    intent_id = evidence.intent_id

    # 0. ONLY A SUBMIT may reach this dispatcher, mirroring
    #    ``decision_dispatch.py``'s own step 0. Every check from here on
    #    (actor/coordinate/binding) is action-agnostic, so without this gate
    #    a boundary bug routing an APPROVE/DENY/REVOKE evidence object here
    #    would be silently treated as a submission. No write either way.
    if evidence.action is not Action.SUBMIT:
        logger.warning(
            "github_jit.submission.not_a_submission intent_id=%s action=%s", intent_id, evidence.action.value
        )
        raise SubmissionRefused("not_a_submission", "This button is no longer valid.")

    # 1. Paused intake refuses EVERYTHING, before any read of this intent at
    #    all -- a global switch, not a per-request check.
    if not accepting():
        logger.info("github_jit.submission.intake_paused intent_id=%s", intent_id)
        raise SubmissionRefused("intake_paused", "Paused; try later.")

    # 2. The authority's OWN snapshot, read consistently. Never the
    #    requester's claim about what it contains.
    stored_intent = authority_store.read_intent_for_action(intent_id)
    if stored_intent is None:
        logger.warning("github_jit.submission.unknown_intent intent_id=%s", intent_id)
        raise SubmissionRefused("unknown_intent", "This button is no longer valid.")

    # 3. THE COORDINATE CHECK. ``expected_kind="confirmation"`` -- a genuine
    #    APPROVAL coordinate for this same intent is a real row this store
    #    recorded and would otherwise satisfy a kind-blind lookup, exactly
    #    the gap ``decision_dispatch.py`` closes for approve/deny in the
    #    other direction.
    try:
        gateway.verify_click_coordinate(
            channel=evidence.channel_id,
            message_ts=evidence.message_ts,
            intent_id=intent_id,
            expected_kind="confirmation",
        )
    except GatewayDenied as denied:
        logger.warning("github_jit.submission.coordinate_refused reason=%s intent_id=%s", denied.reason, intent_id)
        raise SubmissionRefused(denied.reason, "This button is no longer valid.") from denied

    # 4. Bind the evidence against the stored snapshot. THE CANCELLATION READ
    #    happens here, exactly as ``decision_dispatch.py`` does it and for
    #    the same reason: ``bind_action`` is pure over its arguments, and
    #    BOTH cancellation channels (the intent's own ``cancelled_at`` and the
    #    append-only ``EVIDENCE#cancellation`` row) must be consulted, since
    #    the Put-only boundary can only ever write the second.
    cancelled_evidence = authority_store.read_evidence(intent_id, "cancellation")
    cancelled = cancelled_evidence is not None
    try:
        bound = bind_action(evidence, stored_intent, now=now, cancelled=cancelled)
    except (EvidenceRejected, CanonicalizationError) as rejected:
        if rejected.reason == "intent_cancelled":
            # ALREADY CLOSED: the clicked message is stale by definition, so
            # the caller must re-render it rather than merely say "no".
            logger.info("github_jit.submission.intent_cancelled intent_id=%s", intent_id)
            raise SubmissionRefused("intent_cancelled", "Already closed.", rerender=True) from rejected
        logger.warning("github_jit.submission.binding_refused reason=%s intent_id=%s", rejected.reason, intent_id)
        raise SubmissionRefused(rejected.reason, "This button is no longer valid.") from rejected

    # 5. ONLY THE REQUESTER MAY SUBMIT THEIR OWN REQUEST. Checked against the
    #    intent's own stored ``actor_id`` -- never the protected-message row,
    #    which proves only WHERE the click came from, not WHO may act on it.
    #    A web actor can never equal a Slack user id, so this same check is
    #    what stops a web-originated identity from submitting a Slack
    #    confirmation.
    if bound.actor_id != stored_intent.intent.actor_id:
        logger.warning("github_jit.submission.not_requester intent_id=%s actor=%s", intent_id, bound.actor_id)
        raise SubmissionRefused("not_requester", "Only the requester can submit.")

    # 5b. ALREADY SUBMITTED? (PF4, spec flaw -- see the module docstring for
    #     the full rationale.) A retry click on a request that already
    #     committed its submission, or whose submission is still actively
    #     being committed by another worker, must skip every cancelling
    #     check below and fall through to the single hand-off point, where
    #     Task 14's claim/commit machinery replays the original result. Only
    #     a PENDING claim whose lease has EXPIRED (a crash before commit --
    #     nothing durable happened) is treated as a fresh click.
    replay_key = submit_replay_key(intent_id)
    submission_evidence_exists = authority_store.read_evidence(intent_id, SUBMISSION_EVIDENCE_ID) is not None
    already_submitted = submission_evidence_exists
    existing_claim = replay_store.read_claim(replay_key)
    if submission_evidence_exists and existing_claim is None:
        # (Minor fix, round 1) NOT corruption: ``EvidenceReplayStore``'s
        # claim rows carry only ``DEFAULT_RETENTION_SECONDS`` (7 days) of
        # TTL, while ``EVIDENCE#submission`` is retained forever -- a retry
        # click arriving after the claim row's own TTL has elapsed (but well
        # within the confirm/approval windows the intent itself still lives
        # under) is the ORDINARY, expected shape of "the submission
        # committed a while ago and its claim row aged out", not a
        # programming error. Refused BEFORE ``begin_claim`` is ever called
        # -- no claim is taken for this click at all -- so the log level is
        # WARNING (an operational fact worth knowing about, not an ERROR
        # demanding investigation) and the reason names exactly what
        # happened rather than the generic "inconsistent state" a missing
        # claim row would otherwise imply downstream.
        logger.warning(
            "github_jit.submission.inconsistent_state intent_id=%s reason=submit_claim_retention_elapsed",
            intent_id,
        )
        raise SubmissionRefused("inconsistent_state", "This button is no longer valid.")
    if not already_submitted and existing_claim is not None:
        state = existing_claim.get("state")
        if state == "complete":
            already_submitted = True
        elif state == "pending" and _lease_is_live(existing_claim.get("lease_expires_at"), now=now):
            logger.info("github_jit.submission.submission_in_progress intent_id=%s", intent_id)
            raise SubmissionRefused("submission_in_progress", _SUBMISSION_IN_PROGRESS_MESSAGE)

    if not already_submitted:
        # 6. THE CONFIRM WINDOW. A stale confirmation click cancels the
        #    request: the requester never confirmed within the window they
        #    were given.
        if now - stored_intent.intent.requested_at > CONFIRM_WINDOW:
            logger.warning("github_jit.submission.confirmation_expired intent_id=%s", intent_id)
            _cancel(authority_store, intent_id, reason="confirmation_expired", actor_id="authority:submit", now=now)
            raise SubmissionRefused("confirmation_expired", "Expired; request again.", cancelled=True)

        # 7. ROUTE from the stored evaluation/decision (``route_from_stored``).
        #    ``evaluation`` is read here, not there: the routing-tightened
        #    guard below needs it too.
        decision = authority_store.read_evidence(intent_id, "decision")
        evaluation = authority_store.read_evidence(intent_id, "evaluation") or {}
        route = route_from_stored(intent_id=intent_id, decision=decision, evaluation=evaluation)

        # 8. THE DEADLINE FLOOR (P3/PF8), BEFORE ``authorize_request`` -- its
        #    cost is not bounded per-call, so the check must precede it,
        #    never follow it. Then the request-policy re-check itself.
        if deadline is not None:
            from src.security.deadline import POLICY_FLOOR_SECONDS

            if not deadline.allows(POLICY_FLOOR_SECONDS):
                logger.info("github_jit.submission.busy_before_policy intent_id=%s", intent_id)
                raise SubmissionRefused("busy", _BUSY_MESSAGE)

        try:
            allowed, detail = request_policy.authorize_request(stored_intent.intent)
        except Exception as error:  # noqa: BLE001 -- classified as configuration below, never silently swallowed
            logger.warning(
                "github_jit.submission.config_blocked reason=request_policy_unavailable intent_id=%s "
                "exception_class=%s",
                intent_id,
                type(error).__name__,
            )
            raise SubmissionRefused(
                "request_policy_unavailable", _CONFIG_BLOCKED_MESSAGE, config_blocked=True
            ) from error

        detail = detail or {}
        if not allowed:
            reason = detail.get("reason") or "request_not_authorized"
            classification = detail.get("classification")
            # T10-R1: ``authority.SUBMIT_CANCELLATION_REASON`` is the SINGLE
            # SOURCE OF TRUTH for which reasons are terminal at SUBMIT --
            # only ``ineligible_request`` and ``requester_inactive``.
            # ``duration_above_maximum``/``invalid_duration`` are
            # DELIBERATELY not in it: a stored intent's duration was already
            # validated at creation (Task 2), so either reason firing here
            # can only mean the DURATION CATALOG was edited between
            # submission and confirmation -- an operator action, not the
            # request's fault -- and falls through to the configuration
            # branch below, exactly like every other operator-configuration
            # refusal. Lazily imported to keep this module's cold-start
            # discipline; a classification of "terminal" for a reason
            # outside this dict is fail-safe to configuration (exactly
            # ``authority._classify_refusal``'s own direction), so a
            # never-seen reason cannot silently start cancelling requests
            # and ``_cancel`` is never handed a reason ``cancellation_payload``
            # would reject.
            from src.github_jit.authority import SUBMIT_CANCELLATION_REASON

            if classification == "terminal" and reason in SUBMIT_CANCELLATION_REASON:
                from src.github_jit.policy_messages import policy_blocked_message
                from src.github_jit.target_kinds import REPOSITORY, TEAM
                from src.github_jit.team_models import TeamIntent

                kind = TEAM if isinstance(stored_intent.intent, TeamIntent) else REPOSITORY
                cancel_reason = SUBMIT_CANCELLATION_REASON[reason]
                logger.warning("github_jit.submission.terminal_refusal reason=%s intent_id=%s", reason, intent_id)
                _cancel(authority_store, intent_id, reason=cancel_reason, actor_id="authority:submit", now=now)
                raise SubmissionRefused(reason, policy_blocked_message(reason, target_kind=kind), cancelled=True)
            # CONFIGURATION. NO WRITE -- the button stays. This exact log
            # token is Task 24's metric filter match.
            logger.warning("github_jit.submission.config_blocked reason=%s intent_id=%s", reason, intent_id)
            raise SubmissionRefused(reason, _CONFIG_BLOCKED_MESSAGE, config_blocked=True)

        # THE ROUTING-TIGHTENED GUARD (M7): the STORED evaluation said a
        # human was not required (an auto-decision was made under looser
        # rules) but the CURRENT re-check now says one is -- refuse and
        # cancel rather than let the click execute on the strength of a
        # decision routing has since tightened past.
        if evaluation.get("requires_human") is False and detail.get("requires_human") is True:
            logger.warning("github_jit.submission.routing_tightened intent_id=%s", intent_id)
            _cancel(authority_store, intent_id, reason="routing_tightened", actor_id="authority:submit", now=now)
            raise SubmissionRefused("routing_tightened", "Now needs approval; please request again.", cancelled=True)

    # Every check has passed, or 5b determined this is a replay. ``route`` was
    # computed above at step 7 for a fresh click; a replay never reaches that
    # branch (it is inside the ``if not already_submitted:`` block), so it is
    # unbound here for a replay and never read on that path below.

    # 8b. THE CLAIM-FLOOR DEADLINE (Task 13 CARRY, P3/PF8): checked
    #     immediately before ``begin_claim`` -- itself a DynamoDB write --
    #     never after, so a slow start cannot burn the very budget this check
    #     protects. Mirrors ``decision_dispatch.py``'s 4d exactly.
    if deadline is not None:
        from src.security.deadline import CLAIM_FLOOR_SECONDS

        if not deadline.allows(CLAIM_FLOOR_SECONDS):
            logger.info("github_jit.submission.busy_before_claim intent_id=%s", intent_id)
            raise SubmissionRefused("busy", _BUSY_MESSAGE)

    from src.security.dispatch_common import release_best_effort
    from src.security.store import ClaimInProgress

    claimant = claimant or f"boundary-{uuid.uuid4()}"
    try:
        claim_outcome = replay_store.begin_claim(replay_key, claimant=claimant, now=now)
    except ClaimInProgress as busy:
        # A genuinely concurrent SUBMIT claim, still live -- indistinguishable
        # from 5b's own "submission_in_progress" refusal to the clicker.
        logger.info("github_jit.submission.submission_in_progress intent_id=%s", intent_id)
        raise SubmissionRefused("submission_in_progress", _SUBMISSION_IN_PROGRESS_MESSAGE) from busy

    if claim_outcome.replayed:
        # A duplicate delivery (or PF4's short-circuit reaching this exact
        # call with nothing else left to do). The ORIGINAL recorded result --
        # never a freshly recomputed one -- and no side effect runs.
        stored_result = dict(claim_outcome.result or {})
        stored_route = stored_result.get("route")
        if stored_route not in ("approval", "execute"):
            # A COMPLETE claim whose stored result does not name a route this
            # dispatcher understands is a programming/data error, not a
            # legitimate replay -- never guess "approval" for a row that
            # might mean something else.
            logger.error(
                "github_jit.submission.inconsistent_state intent_id=%s reason=unrecognised_stored_route route=%s",
                intent_id,
                stored_route,
            )
            raise SubmissionRefused("inconsistent_state", "This button is no longer valid.")
        logger.info("github_jit.submission.replayed intent_id=%s", intent_id)
        return SubmissionOutcome(
            route=stored_route,
            replayed=True,
            stored_intent=stored_intent,
            result=stored_result,
        )

    if already_submitted:
        # 5b saw a submission already recorded (EVIDENCE#submission), but the
        # claim we just took was FRESH, not replayed -- there is no COMPLETE
        # SUBMIT# claim to replay from. This is the "evidence exists without a
        # completed claim" inconsistent state: nothing safe to replay, and
        # nothing safe to commit either (``route`` was never computed, since
        # steps 6-8 were skipped). Release the claim we just took and refuse,
        # rather than let ``route`` below raise a bare ``UnboundLocalError``.
        logger.error(
            "github_jit.submission.inconsistent_state intent_id=%s reason=evidence_without_completed_claim",
            intent_id,
        )
        release_best_effort(
            replay_store,
            replay_key,
            claimant=claimant,
            now=now,
            reason="evidence_without_completed_claim",
            log_prefix="github_jit.submission",
        )
        raise SubmissionRefused("inconsistent_state", "This button is no longer valid.")

    # 9/10. Commit the submission and its PENDING row as ONE transaction with
    #       the claim itself (``commit_submission``).
    from src.security.store import _isoformat

    submission_payload = {
        "actor_id": bound.actor_id,
        "binding_digest": bound.binding_digest,
        "body_sha256": bound.body_sha256,
        "route": route,
        "confirm_channel": evidence.channel_id,
        "confirm_ts": evidence.message_ts,
        "submitted_at": _isoformat(now),
    }
    from src.github_jit.target_kinds import TEAM
    from src.github_jit.team_models import TeamIntent

    team = {"target_kind": TEAM} if isinstance(stored_intent.intent, TeamIntent) else {}
    result = commit_submission(
        **team,
        authority_store=authority_store,
        replay_store=replay_store,
        claim_key=replay_key,
        claimant=claimant,
        intent_id=intent_id,
        route=route,
        submission_payload=submission_payload,
        now=now,
    )

    logger.info("github_jit.submission.committed intent_id=%s route=%s", intent_id, route)
    return SubmissionOutcome(route=route, replayed=False, stored_intent=stored_intent, result=result)
