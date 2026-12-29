"""The authority-owned approve/deny path, in the one order that is safe.

Task 6 proved a ``github_jit_*`` interaction never reaches general Bolt. Task 7
established the web half. This module owns what happens NEXT, and it exists
mainly to make one ORDERING explicit and testable, because every carried
obligation from Tasks 6 and 7 is a statement about order:

    1. read the intent CONSISTENTLY from the authority's own table
    2. verify_click_coordinate  <- Task 6's carried obligation
    3. bind_action              <- recomputes the digest from stored state
    4. verify the approver against PROTECTED policy
    4b. the REQUEST re-check (Task 9's GitHubRequestPolicy), optional
    4c. read PENDING (early expiry refusal)  <- Task 12, §6.4a
    4d. deadline floor (P3/PF8)               <- Task 12
    5. begin_claim("DECISION#<intent_id>")   <- Task 7's nonce, consumed
    6. ... the side effect ...
    7. complete_claim(..., extra_transact_items=[evidence, pending])  <- one atom

TASK 12: THE §6.4a PENDING CO-COMMIT. Every intent that reached SUBMIT carries
a mutable ``PENDING`` row (``src.github_jit.pending``) recording which phase
it is in and the deadline that phase lives under. An approve/deny decision
does not merely record evidence -- it also MOVES that row: approve carries it
from ``approval`` to ``dispatch`` (arming the dispatch worker), deny closes it.
Both writes are conditioned on the row's OWN stored ``phase``/deadline
(``pending.dispatch_put_on_approve``/``closed_put``), copied verbatim from the
design's §6.4a table, and are added to the SAME ``complete_claim`` transaction
the decision evidence already commits through -- so "this decision is recorded"
and "the PENDING row reflects it" cannot come apart. With no PENDING row at
all the approve condition fails BY CONSTRUCTION: there is nothing for the
transaction to move, so no pre-submit approval can ever commit.

WHY THE EARLY EXPIRY REFUSAL (4c) DOES NOT REPLACE THE TRANSACTION'S OWN
CONDITION. A stale approval click arriving after ``approval_deadline`` could
in principle be left to the transaction alone -- its condition would refuse
it just the same. Refusing it BEFORE the claim, on a plain read, means the
5xx-shaped cost of a doomed transaction (and a claim that must then be
released) is paid only when the read did not already know the answer; it also
lets the caller distinguish "this specific decision is late" from "someone
else already decided this" without inspecting cancellation state. Any OTHER
stored phase (``dispatch`` or ``closed``) is NOT refused here -- a genuine
replay must still reach ``begin_claim`` and return the ORIGINAL result, and
answering that call from a plain PENDING-phase guess would be exactly the
"freshly recomputed result that happens to look similar" this module's replay
contract forbids.

THE LOST RACE. Spec §6.4a describes a genuine race: an approve transaction and
F's independent expiry sweep can both be in flight for the same intent, and
DynamoDB decides at most one PENDING write commits. The DECISION# claim's own
condition can still hold for the loser (nothing else was racing IT), so the
failure surfaces as ``CoCommitRejected``, not ``ClaimLost`` -- store.py's
distinction exists for exactly this case. The loser must not keep a live claim
it will never complete (that would strand the intent, EXACTLY the failure the
claim mechanism exists to prevent), so it releases its own claim immediately,
then re-reads the PENDING row to report the WINNER's state: closed with an
``approval_expired`` cancellation means the sweep won and this decision is
``approval_expired``; anything else means some other decision (an earlier
approve or deny) already won, and this one is ``already_decided``.

Deadline checks (P3/PF8) guard the two places on this path with unbounded-ish
cost: ``authorize_request`` reads protected policy documents and cannot itself
be given a per-call timeout, and ``begin_claim`` is a DynamoDB write. Each is
gated on ``deadline.allows(...)`` its own floor BEFORE it runs, never after --
checking after would let the step itself burn the budget the check was meant
to protect. Both checks are skipped entirely when ``deadline is None``, which
is every existing caller and test: the parameter is additive.

WHY EVERY VERIFICATION PRECEDES THE CLAIM. Steps 1-4 are pure reads. Doing
them first means a REJECTED click leaves no PENDING row behind: if the claim
came first, every malformed or forged click would occupy the replay key for a
lease period, and a later GENUINE click on the same intent would be told
"another worker holds this" -- a denial-of-approval bug handed to any attacker
who can produce one bad click. The claim is taken only once the decision is
known to be legitimate and the only thing left is to commit it.

WHY THE COORDINATE CHECK CANNOT BE STRUCTURAL. ``SlackGateway`` refuses
protected-message edits that pass THROUGH it, but three paths never do: a
``response_url`` (which needs no token at all), a separate
ops-bot-token client, and any future direct client. Each can post a lookalike
approval carrying a REAL intent_id and a REAL digest, so every cryptographic
check downstream passes while the human read attacker-authored text. The
gateway therefore cannot enforce its own call; this module must, and
``tests/security/test_decision_dispatch.py`` pins that it does -- the
obligation is held by a test rather than by prose.

WHY THE NONCE IS REAL HERE AND WAS NOT IN TASK 7. ``web_ingress`` mints a
nonce per assertion and deliberately does not consume it: within the TTL the
only party positioned to replay a web assertion is the compromised general
handler, replaying to itself a request it could already make. That stops being
true at an AUTHORITY. An approve/deny replayed here is a SECOND DECISION, not
a repeated read, so the claim is what makes "replay is idempotent, not a new
grant" (design section 4 point 3) true rather than aspirational.

The evidence key is ``DECISION#<intent_id>`` -- ACTION-AGNOSTIC, deliberately.
Keying by action would let one intent be both approved and denied, each
"first" for its own key.

LOGGING CONTRACT (v2). ``EvidenceRejected`` and ``CanonicalizationError`` are
caught SPECIFICALLY and only their ``.reason`` is logged. A bare
``EvidenceError`` has no ``.reason`` and PROPAGATES -- it means a programming
error, not a refused request. Never ``str(exc)``, never ``logger.exception``,
never ``exc_info=True``: all three format ``__cause__``, which on the parse
path still carries the raw signed body by design.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from src.security.decision_keys import (
    DECISION_EVIDENCE_ID,
    DECISION_KEY_PREFIX,  # noqa: F401 (re-export)
    decision_replay_key,
)

if TYPE_CHECKING:
    from src.github_jit.authority_store import StoredIntent
    from src.security.deadline import Deadline

logger = logging.getLogger(__name__)


def lookup_approver_email(client: Any, slack_user_id: str) -> str | None:
    """Exactly one `users_info` call, for the R2 self-approval check
    (`ApproverPolicy.verify_not_requester`).

    Kept HERE rather than as its own module: `security/decision_dispatch.py`
    is already on the boundary's hand-maintained import-closure env-var pin
    (`tests/terraform/test_trusted_authority_terraform.py`), so a new sibling
    leaf module would need its own entry there or in that pin's `EXCLUDED`
    set -- CLAUDE.md's import-closure gotcha says to cut the edge, never
    widen a pin to route around it. This function reads no env var and takes
    no client construction; the caller
    (`src.app_identity_boundary._approver_email_resolver`) builds the
    `WebClient` exactly as `_ack_gateway` does (fresh, deadline-scoped
    timeout) and hands it in.

    No retry -- the caller's deadline gate decides whether this is even
    attempted (`APPROVER_LOOKUP_TIMEOUT_SECONDS`). Deliberately separate from
    `src.services.submission_delivery._resolve_requester_email`, which
    retries three times with no per-call timeout -- reusing it would starve
    the 0.5s budget this lookup is gated on.

    Returns the trimmed profile email, or `None` when the response has no
    usable email. Any exception (a timeout, a `SlackApiError`, a malformed
    response) PROPAGATES -- `verify_not_requester` maps it to a fail-closed
    `busy` refusal; this function never swallows or converts it.
    """
    user_info = client.users_info(user=slack_user_id)
    # `client.users_info(...)` normally returns a `slack_sdk.web.SlackResponse`,
    # which is NOT a dict but exposes the payload via a `.data` dict
    # attribute. Normalise to that dict first so this works for both the
    # real `SlackResponse` and a plain-dict test double -- the same unwrap
    # `_resolve_requester_email` performs.
    payload = user_info.data if hasattr(user_info, "data") and isinstance(user_info.data, dict) else user_info
    email = payload.get("user", {}).get("profile", {}).get("email")
    if not isinstance(email, str):
        return None
    email = email.strip()
    return email or None


#: The one "please retry" message every busy-shaped refusal on this path uses
#: -- a deadline floor, a lost §6.4a race, or a transport failure after the
#: claim (M3). One constant so the five call sites cannot drift in wording.
_BUSY_MESSAGE = "Busy, please click again."


def _decision_actions() -> frozenset:
    """The only two actions that may CONSUME the decision key.

    A function rather than a module constant so importing this module does not
    drag in the evidence module's enum at import time -- the boundary sits in
    the 3-second Slack ack path and every module it imports eagerly is cold
    start it pays for.
    """
    from src.security.evidence import Action

    return frozenset({Action.APPROVE, Action.DENY})


def _cancellation_evidence_id() -> str:
    """The fixed evidence key a cancellation lives at.

    Imported lazily from the authority store rather than duplicated, so the
    key this module writes and the key ``claim_intent_for_execution``
    condition-checks can never drift apart into a cancellation that stops
    nothing.
    """
    from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

    return CANCELLATION_EVIDENCE_SK


def _approve_action():
    """The APPROVE member, resolved lazily for the same cold-start reason
    :func:`_decision_actions` is a function rather than a constant."""
    from src.security.evidence import Action

    return Action.APPROVE


@dataclasses.dataclass(frozen=True)
class DecisionOutcome:
    """What ``dispatch_decision`` actually did, for a caller that needs more
    than the bare replay result (Task 18a's boundary render).

    ``result`` is exactly what every existing caller of ``dispatch_decision``
    already treats as "the" return value -- kept as its own field, not
    replaced, so ``DecisionOutcome`` is additive rather than a breaking
    reshape of the old dict-returning contract.

    ``replayed`` distinguishes a genuinely new commit from a duplicate
    delivery returning the ORIGINAL recorded result -- the same distinction
    ``ClaimOutcome.replayed`` makes one layer down, surfaced here because a
    caller rendering a click's outcome needs to know which one happened
    without reaching into the replay store itself.

    ``stored_intent`` is the authority's OWN snapshot this decision was bound
    against (step 1's read) -- handed back rather than re-read, because a
    caller building a render off the same snapshot the decision was actually
    made against must not risk a second, later read observing something
    different.
    """

    result: dict
    replayed: bool
    stored_intent: "StoredIntent"


class DecisionRefused(Exception):
    """The click was not a legitimate decision and nothing was committed.

    ``reason`` is a stable machine code, never interpolated user content, so
    the caller can map it to a response and an alert without parsing prose --
    the same contract ``EvidenceRejected`` uses.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


# (Fix round 1, item 2) ``_error_code``/``_release_best_effort`` used to be
# defined here as this module's own private helpers. ``submission_dispatch.py``
# needed the identical logic (same M3 contract, same "log by class AND
# botocore error code" discipline), so both are now extracted to
# ``src/security/dispatch_common.py`` (``error_code``/``release_best_effort``)
# and every call site below imports from there directly, with
# ``log_prefix="security.decision"`` reproducing this module's own former
# log tokens (``security.decision.release_claim_failed``) exactly -- a pure
# extraction, no behaviour change.


def _refuse_after_lost_race(
    authority_store, intent_id: str, *, release, release_reason: str, cause: Exception, retry_if_still_open: bool
):
    """Release the claim and decide what a lost §6.4a race actually means.

    Shared by both ``CoCommitRejected`` (a co-committed item's condition was
    evaluated and found false -- the winner's state is real and re-reading it
    is honest) and ``CoCommitConflict`` (a genuinely concurrent writer;
    DynamoDB never adjudicated a condition at all, so a re-read may observe
    either side or neither).

    The full answer:

    * a PENDING row unambiguously CLOSED with an ``approval_expired``
      cancellation means F's sweep won -- refuse ``approval_expired``,
      regardless of which caller;
    * otherwise, if the row is still in ``approval`` phase AND
      ``retry_if_still_open`` -- refuse ``busy``;
    * anything else -- refuse ``already_decided``.

    Returns the ``DecisionRefused`` to raise rather than raising it directly,
    so the caller's ``raise ... from cause`` keeps the original exception as
    ``__cause__`` at the call site instead of losing it to this function's own
    frame.

    Transport failures on the RE-READS (M3) fall back to ``busy`` -- the
    honest answer when this function cannot even find out who won. A failed
    RELEASE is different: it is swallowed by
    ``dispatch_common.release_best_effort`` (logged, left for the ordinary
    lease to recover) and does NOT change this function's answer -- the
    re-read is independent of whether the release itself succeeded, so a
    release failure still yields the true outcome
    (``approval_expired``/``already_decided``/``busy``, whichever the re-read
    actually shows), never a forced ``busy``.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    from src.github_jit import pending as pending_mod
    from src.security.dispatch_common import error_code

    release(release_reason)  # release_best_effort already swallows its own transport errors

    try:
        winner_row = authority_store.read_pending(intent_id)
        winner_cancellation = authority_store.read_evidence(intent_id, _cancellation_evidence_id())
    except (ClientError, BotoCoreError) as error:
        logger.warning(
            "security.decision.lost_race_reread_failed exception_class=%s error_code=%s intent_id=%s",
            type(error).__name__,
            error_code(error),
            intent_id,
        )
        return DecisionRefused("busy", _BUSY_MESSAGE)

    if (
        winner_row is not None
        and winner_row.get("phase") == pending_mod.PHASE_CLOSED
        and winner_cancellation is not None
        and winner_cancellation.get("reason") == "approval_expired"
    ):
        return DecisionRefused("approval_expired", "This request expired before it was approved.")
    if retry_if_still_open and winner_row is not None and winner_row.get("phase") == pending_mod.PHASE_APPROVAL:
        return DecisionRefused("busy", _BUSY_MESSAGE)
    return DecisionRefused("already_decided", "This request was already decided.")


def dispatch_decision(
    evidence,
    *,
    authority_store,
    replay_store,
    gateway,
    policy_authority,
    now: datetime,
    claimant: str | None = None,
    request_policy=None,
    deadline: "Deadline | None" = None,
) -> DecisionOutcome:
    """Bind, authorize and commit ONE approve/deny decision.

    ``evidence`` is a ``VerifiedSlackAction`` -- already signature-verified by
    the ingress, so every field on it came from bytes covered by the HMAC.

    Returns a :class:`DecisionOutcome`. On a REPLAY ``outcome.result`` is the
    ORIGINAL stored result and no side effect runs, which is what makes a
    duplicate delivery idempotent rather than a second grant.

    ``deadline`` is optional and, when given, gates the two steps on this path
    whose own cost is not bounded per-call (P3/PF8): ``authorize_request`` and
    ``begin_claim``. ``None`` (every existing caller) skips both checks.
    """
    from src.github_jit.authority_store import UnsupportedTargetKind
    from src.security.evidence import CanonicalizationError, EvidenceRejected, bind_action
    from src.security.slack_gateway import GatewayDenied
    from src.security.store import ClaimInProgress, CoCommitRejected

    intent_id = evidence.intent_id

    # 0. ONLY a decision may take the decision key. ``_ACTION_IDS`` maps four
    #    actions and the boundary routes every ``github_jit_*`` interaction
    #    here, so without this gate a SUBMIT would claim DECISION#<intent_id>
    #    and record "submit" as the decision -- after which the genuine
    #    approve is told the work is already done and REPLAYS the submit. The
    #    request could then never be approved, and its stored decision would
    #    name an action nobody approved.
    if evidence.action not in _decision_actions():
        logger.warning("security.decision.not_a_decision intent_id=%s action=%s", intent_id, evidence.action.value)
        raise DecisionRefused("not_a_decision", "this action is not an approval decision")

    # 1. The authority's OWN snapshot, read consistently. Never the requester's.
    try:
        stored_intent = authority_store.read_intent_for_action(intent_id)
    except UnsupportedTargetKind as unsupported:
        logger.warning("security.decision.unsupported_kind intent_id=%s", intent_id)
        raise DecisionRefused(
            "unsupported_request_kind",
            "This request can't be decided right now. Nothing was recorded. Please try again later.",
        ) from unsupported
    if stored_intent is None:
        logger.warning("security.decision.unknown_intent intent_id=%s", intent_id)
        raise DecisionRefused("unknown_intent", "this request is no longer available")

    # 2. THE CARRIED OBLIGATION FROM TASK 6. Before anything is bound, prove
    #    the click came from the approval message the authority itself posted.
    try:
        gateway.verify_click_coordinate(
            channel=evidence.channel_id,
            message_ts=evidence.message_ts,
            intent_id=intent_id,
            expected_kind="approval",
        )
    except GatewayDenied as denied:
        # .reason only -- see the module docstring's logging contract.
        logger.warning("security.decision.coordinate_refused reason=%s intent_id=%s", denied.reason, intent_id)
        raise DecisionRefused(denied.reason, "this decision did not come from a valid approval message") from denied

    # 3. Match the evidence against that snapshot: recomputes the digest, so a
    #    modified role/subject/repository/duration cannot reuse this approval.
    #
    #    THE CANCELLATION READ HAPPENS HERE, not inside bind_action, which is
    #    pure over its arguments. BOTH channels are consulted: the intent's
    #    own ``cancelled_at`` (an UpdateItem only the authority role can
    #    perform) and the append-only ``EVIDENCE#cancellation`` row, which is
    #    the ONLY channel this Put-only boundary can write and therefore the
    #    one every real denial and revocation uses. Checking only the former
    #    let a revoke-then-approve click commit a decision row saying
    #    "approved" against a withdrawn intent.
    cancelled = authority_store.read_evidence(intent_id, _cancellation_evidence_id()) is not None
    try:
        bound = bind_action(evidence, stored_intent, now=now, cancelled=cancelled)
    except (EvidenceRejected, CanonicalizationError) as rejected:
        # SPECIFICALLY these two, because only they carry .reason. A bare
        # EvidenceError propagates: it signals a programming error, not a
        # refused request, and flattening it into a 200 would hide a bug.
        logger.warning("security.decision.binding_refused reason=%s intent_id=%s", rejected.reason, intent_id)
        raise DecisionRefused(rejected.reason, "this decision could not be bound to the request") from rejected

    # 4. The approver, checked against PROTECTED policy -- never against a
    #    caller's claim and never against the public admin table.
    #    ``authorize`` now RAISES DecisionRefused("self_approval", ...) on the
    #    Slack-id self-match (R1) rather than returning (False, None) -- that
    #    raise propagates through this call unchanged.
    approved, policy_version = policy_authority.authorize(actor_id=bound.actor_id, intent=stored_intent.intent)
    if not approved:
        logger.warning("security.decision.ineligible_approver intent_id=%s actor=%s", intent_id, bound.actor_id)
        raise DecisionRefused("ineligible_approver", "you are not an eligible approver for this request")

    # 4a. R2: THE WEB-ORIGIN HALF OF THE SELF-APPROVAL GUARD, APPROVE ONLY.
    #     R1 above (the Slack-id compare) is silently vacuous for a
    #     `web:<email>` requester -- that actor_id never equals any Slack
    #     user id, so a requester who submitted from the web and is also a
    #     Slack admin could approve their own click. `verify_not_requester`
    #     resolves the CLICKER's Slack profile email (one bounded lookup, R2
    #     in the module design) and compares it against every email this
    #     intent's requester is known by. It is a no-op (no lookup, `None`
    #     back) for a Slack-origin intent -- see its own docstring.
    #
    #     `getattr` rather than a hard attribute access: an existing test
    #     double that predates this guard (a bare `ApproverPolicy`-shaped
    #     object without the method) must still be handled explicitly rather
    #     than raising AttributeError out of this function -- but the
    #     fallback below still FAILS CLOSED for a web-origin intent, exactly
    #     as a real ApproverPolicy with `approver_email_resolver=None` would.
    #
    #     APPROVE only: DENY is a withdrawal, grants nothing, and a
    #     failure-prone network lookup on that path would return `busy`
    #     during a Slack blip for no security benefit.
    approver_email: str | None = None
    if bound.action == _approve_action():
        verify_not_requester = getattr(policy_authority, "verify_not_requester", None)
        if verify_not_requester is None:
            from src.github_jit.requester_ids import is_email_actor

            if is_email_actor(stored_intent.intent.actor_id):
                logger.warning("security.decision.approver_lookup_unwired intent_id=%s", intent_id)
                raise DecisionRefused("busy", _BUSY_MESSAGE)
        else:
            approver_email = verify_not_requester(
                actor_id=bound.actor_id, intent=stored_intent.intent, deadline=deadline
            )

    # 4b. THE REQUEST, not the clicker. ``policy_authority`` above answered
    #     "may this person decide?"; it never asked "is this request still
    #     allowed to proceed?". Without this an administrator could approve a
    #     request the ruleset DENIES -- the click is legitimate and the
    #     request is not, and every cryptographic check downstream passes.
    #     The AWS path performs the same re-check at approval time
    #     ("the approval-time re-check will refuse it", submission_delivery),
    #     so this is parity rather than a new rung.
    #
    #     BEFORE the claim, like every other verification in this function: a
    #     refused approval must leave no PENDING row that would tell a later
    #     genuine click "another worker holds this".
    #
    #     Optional and defaulting to None so every existing caller and test is
    #     unaffected; a DENY decision skips it, because refusing to record a
    #     denial for an ineligible request would strand the request forever.
    approved_detail: dict = {}
    if request_policy is not None and bound.action == _approve_action():
        # P3/PF8: the policy read cannot itself be given a per-call timeout,
        # so it must not START without room for itself AND the claim that
        # follows it. Checked BEFORE the call, never after -- an after-the-
        # fact check would let the read itself burn the very budget it was
        # meant to protect.
        from src.security.deadline import POLICY_FLOOR_SECONDS

        if deadline is not None and not deadline.allows(POLICY_FLOOR_SECONDS):
            logger.info("security.decision.busy_before_policy intent_id=%s", intent_id)
            raise DecisionRefused("busy", _BUSY_MESSAGE)

        # TASK 10 CARRY: an unexpected exception here (a raw ClientError from
        # a SCIM read, for instance) is a CONFIGURATION problem, not the
        # request's fault -- refuse cleanly rather than let it propagate as an
        # unhandled 500 out of the ack path. Specifically NOT DecisionRefused
        # itself and NOT ClaimInProgress/ClaimLost, which are this module's
        # own control-flow exceptions and must keep propagating unchanged.
        try:
            allowed, detail = request_policy.authorize_request(stored_intent.intent)
        except (DecisionRefused, ClaimInProgress):
            raise
        except Exception as error:  # noqa: BLE001 -- classified below, never silently swallowed
            logger.warning(
                "security.decision.request_policy_error exception_class=%s intent_id=%s",
                type(error).__name__,
                intent_id,
            )
            raise DecisionRefused(
                "request_policy_unavailable", "this request could not be re-checked right now"
            ) from error
        detail = detail or {}
        if not allowed:
            reason = detail.get("reason") or "request_not_authorized"
            logger.warning("security.decision.request_refused reason=%s intent_id=%s", reason, intent_id)
            message = "this request is no longer authorized"
            if reason == "team_unavailable":
                from src.github_jit.team_models import TEAM_GONE, TEAM_LIST_UNAVAILABLE, TeamIntent

                if isinstance(stored_intent.intent, TeamIntent):
                    message = TEAM_GONE if detail.get("team_gone") else TEAM_LIST_UNAVAILABLE
            raise DecisionRefused(reason, message)
        approved_detail = detail

    # 4c. READ PENDING (Task 12, §6.4a). An APPROVE arriving after the row's
    #     OWN stored approval_deadline is refused HERE, on a plain read, rather
    #     than only inside the transaction below -- see the module docstring
    #     for why this does not replace that condition. Any OTHER phase
    #     (dispatch/closed, or no row at all) is NOT refused here: a genuine
    #     replay must still reach begin_claim and return the ORIGINAL result,
    #     and a missing row must still fail the transaction's own condition
    #     (no pre-submit approval may ever commit) rather than being answered
    #     from a guess made on a plain read.
    pending_row: dict | None = None
    if bound.action == _approve_action():
        from botocore.exceptions import BotoCoreError, ClientError

        from src.github_jit.pending import PHASE_APPROVAL, iso as pending_iso
        from src.security.dispatch_common import error_code

        # M3: a transport failure on this read (still BEFORE any claim) must
        # not propagate as a raw 500 -- refuse busy, exactly as a deadline
        # floor would, so the clicker is told to retry rather than shown an
        # error the ack path was never budgeted to survive.
        try:
            pending_row = authority_store.read_pending(intent_id)
        except (ClientError, BotoCoreError) as error:
            logger.warning(
                "security.decision.pending_read_failed exception_class=%s error_code=%s intent_id=%s",
                type(error).__name__,
                error_code(error),
                intent_id,
            )
            raise DecisionRefused("busy", _BUSY_MESSAGE) from error
        if (
            pending_row is not None
            and pending_row.get("phase") == PHASE_APPROVAL
            and pending_row.get("approval_deadline", "") <= pending_iso(now)
        ):
            logger.warning("security.decision.approval_expired intent_id=%s", intent_id)
            raise DecisionRefused("approval_expired", "This request expired before it was approved.")

    # 4d. DEADLINE FLOOR (P3/PF8), immediately before the claim -- the last
    #     write-shaped step this function can still refuse ahead of. Checked
    #     AFTER 4c's read (a read is cheap) but BEFORE begin_claim (a write):
    #     refusing here leaves no claim behind, exactly like every other
    #     verification in this function.
    if deadline is not None:
        from src.security.deadline import CLAIM_FLOOR_SECONDS

        if not deadline.allows(CLAIM_FLOOR_SECONDS):
            logger.info("security.decision.busy_before_claim intent_id=%s", intent_id)
            raise DecisionRefused("busy", _BUSY_MESSAGE)

    # 5. Consume the nonce: claim the right to decide this intent, exactly once.
    replay_key = decision_replay_key(intent_id)
    claimant = claimant or f"boundary-{uuid.uuid4()}"
    try:
        claim_outcome = replay_store.begin_claim(replay_key, claimant=claimant, now=now)
    except ClaimInProgress as busy:
        logger.info("security.decision.claim_in_progress intent_id=%s", intent_id)
        raise DecisionRefused("decision_in_progress", "this request is already being decided") from busy

    if claim_outcome.replayed:
        # A duplicate delivery. The ORIGINAL result, read from storage -- not
        # a freshly recomputed one that happens to look similar.
        logger.info("security.decision.replayed intent_id=%s", intent_id)
        return DecisionOutcome(result=dict(claim_outcome.result or {}), replayed=True, stored_intent=stored_intent)

    # 6/7. Commit the decision and its evidence as ONE transaction.
    result = {
        "decision": bound.action.value,
        "intent_id": intent_id,
        "approver_id": bound.actor_id,
        "binding_digest": bound.binding_digest,
    }
    evidence_payload = {
        "decision": bound.action.value,
        "approver_id": bound.actor_id,
        "workspace_id": bound.workspace_id,
        "intent_digest": bound.intent_digest,
        "binding_digest": bound.binding_digest,
        "body_sha256": bound.body_sha256,
        # From the SAME read that decided the approver -- never a second one,
        # which a concurrent admin edit could land between. Task 9 binds its
        # authorization to this field.
        "policy_version": str(policy_version),
    }
    # R2's resolved approver email, ADDITIVE and only for a web-origin intent
    # (`verify_not_requester` returns `None` for a Slack-origin one). The
    # authority's own step-3 re-check reads this field to re-verify
    # approver != requester from stored evidence, independently of the
    # boundary -- see `src/app_github_authority.py`.
    if approver_email is not None:
        evidence_payload["approver_email"] = approver_email
    # What the request policy re-computed at approval time. Task 10 signs
    # ``approved_duration_hours`` into the execution authorization, so it must
    # be the value the APPROVAL was granted under, not one recomputed later.
    if approved_detail:
        approved_hours = approved_detail.get("approved_duration_hours")
        if approved_hours is not None:
            evidence_payload["approved_duration_hours"] = approved_hours
            # STRINGIFIED in the replay RESULT, on the same contract that
            # forces policy_version to a string: the result round-trips
            # through DynamoDB, which returns numbers as Decimal, so a
            # replayed delivery would otherwise return a value that differs
            # from the original by type. The store enforces this.
            result["approved_duration_hours"] = str(approved_hours)
        policy_versions = approved_detail.get("policy_versions")
        if policy_versions:
            evidence_payload["request_policy_versions"] = policy_versions
    transact_items = [
        authority_store.evidence_transact_item(
            intent_id,
            evidence_id=DECISION_EVIDENCE_ID,
            payload=evidence_payload,
            now=now,
        )
    ]
    # A DENIAL IS A CANCELLATION INTENT, committed in the SAME atom as the
    # decision that caused it.
    #
    # Design section 4 and the brief both require deny/withdraw/manual-revoke
    # to become immutable cancellation intents. A decision row alone is not
    # that: it records what was decided, while the cancellation row is what
    # ``claim_intent_for_execution`` conditions on, so it is the only one a
    # worker enforces ATOMICALLY at claim time.
    #
    # In the same transaction rather than a following write, because the two
    # must not come apart: a denial recorded without its cancellation would
    # leave an intent a worker could still claim, and the crash window between
    # two separate writes is exactly where that happens.
    if bound.action != _approve_action():
        from src.github_jit.authority import cancellation_payload

        transact_items.append(
            authority_store.evidence_transact_item(
                intent_id,
                evidence_id=_cancellation_evidence_id(),
                payload=cancellation_payload("denied", actor_id=bound.actor_id),
                now=now,
            )
        )

    # THE §6.4a PENDING CO-COMMIT (Task 12). APPROVE moves the row from
    # ``approval`` to ``dispatch``, carrying the row's OWN stored
    # ``approval_deadline`` forward for the audit trail (an empty string when
    # there was no row at all, so the condition below simply fails rather
    # than crashing on a missing key -- there is nothing for an approve
    # against a never-submitted intent to move). DENY closes it. Both
    # conditioned on the row's OWN stored phase/deadline, copied verbatim from
    # §6.4a, and added to the SAME transaction the decision evidence commits
    # through: "this decision is recorded" and "the PENDING row reflects it"
    # must share one atomic fate.
    from src.github_jit import pending as pending_mod
    from src.github_jit.target_kinds import TEAM
    from src.github_jit.team_models import TeamIntent

    # A full-item write: a team row has to keep saying that it is one.
    team = {"target_kind": TEAM} if isinstance(stored_intent.intent, TeamIntent) else {}
    if bound.action == _approve_action():
        transact_items.append(
            pending_mod.dispatch_put_on_approve(
                authority_store.table_name,
                intent_id,
                now=now,
                # A row that already left the approval phase may have no
                # deadline; the condition then refuses the write.
                approval_deadline=(pending_row or {}).get("approval_deadline", ""),
                **team,
            )
        )
    else:
        transact_items.append(
            pending_mod.closed_put(
                authority_store.table_name,
                intent_id,
                now=now,
                closed_reason="denied",
                condition="deny",
                **team,
            )
        )

    from botocore.exceptions import BotoCoreError, ClientError

    from src.security.dispatch_common import error_code, release_best_effort
    from src.security.store import ClaimLost, CoCommitConflict

    try:
        replay_store.complete_claim(
            replay_key,
            claimant=claimant,
            result=result,
            now=now,
            extra_transact_items=transact_items,
        )
    except CoCommitRejected as rejected:
        logger.info("security.decision.pending_race_lost intent_id=%s", intent_id)
        raise _refuse_after_lost_race(
            authority_store,
            intent_id,
            release=lambda reason: release_best_effort(
                replay_store, replay_key, claimant=claimant, now=now, reason=reason, log_prefix="security.decision"
            ),
            release_reason="co_commit_rejected",
            cause=rejected,
            retry_if_still_open=False,
        ) from rejected
    except CoCommitConflict as conflict:
        # I2 (review finding): a GENUINELY CONCURRENT writer, not a condition
        # DynamoDB evaluated and found false -- see ``CoCommitConflict``'s
        # docstring in store.py. A re-read here may observe either writer's
        # state or neither, so the only honest answer is "try again": the
        # shared re-read below only ever escalates to a firm terminal reason
        # when the PENDING row is unambiguously closed with an
        # ``approval_expired`` cancellation; any other observation (including
        # the row still sitting in ``approval``, which IS the expected shape
        # of a real transaction conflict -- ``retry_if_still_open=True``)
        # falls through to ``busy``.
        logger.info("security.decision.pending_race_conflict intent_id=%s", intent_id)
        raise _refuse_after_lost_race(
            authority_store,
            intent_id,
            release=lambda reason: release_best_effort(
                replay_store, replay_key, claimant=claimant, now=now, reason=reason, log_prefix="security.decision"
            ),
            release_reason="co_commit_conflict",
            cause=conflict,
            retry_if_still_open=True,
        ) from conflict
    except ClaimLost as lost:
        # T14-R2 (fix round 1): a PLAIN ``ClaimLost`` -- this claimant's own
        # lease expired mid-commit and another worker already took the claim
        # over. The claim is NOT ours any more: refuse busy WITHOUT
        # releasing, since releasing here would mean releasing a claim we no
        # longer hold.
        logger.warning("security.decision.claim_lost intent_id=%s", intent_id)
        raise DecisionRefused("busy", _BUSY_MESSAGE) from lost
    except (ClientError, BotoCoreError) as error:
        # M3: complete_claim's OWN transport failure (a throttle, a timeout)
        # after the claim was already taken. Whether the transaction actually
        # committed or not is unknown from here -- release is a harmless
        # no-op if it did (the claim is already COMPLETE and the condition
        # simply fails), and frees the key immediately if it did not. Either
        # way the clicker is told to retry rather than shown a raw 500.
        logger.warning(
            "security.decision.complete_claim_transport_failed exception_class=%s error_code=%s intent_id=%s",
            type(error).__name__,
            error_code(error),
            intent_id,
        )
        release_best_effort(
            replay_store,
            replay_key,
            claimant=claimant,
            now=now,
            reason="complete_claim_transport",
            log_prefix="security.decision",
        )
        raise DecisionRefused("busy", _BUSY_MESSAGE) from error

    logger.info(
        "security.decision.committed intent_id=%s decision=%s approver=%s",
        intent_id,
        bound.action.value,
        bound.actor_id,
    )
    return DecisionOutcome(result=result, replayed=False, stored_intent=stored_intent)


class ApproverPolicy:
    """Who may approve, decided from PROTECTED storage only.

    A thin adapter rather than a second policy engine: it reads the admin list
    the boundary already trusts and applies the one rule the design states
    directly -- an approver must be an administrator, and NEVER the requester.

    THE SELF-APPROVAL GUARD is here rather than deferred because it is the
    difference between "a human approved this" and "the requester clicked
    their own button". Design section 4 point 4 requires the authority to
    "verify eligible approver identity itself"; an authority that lets the
    requester satisfy that check verifies nothing.

    ``approver_email_resolver`` is INJECTED, following the ``request_policy``
    pattern (``dispatch_decision``'s own optional parameter): it is a
    ``Callable[[str, float], str | None]`` -- Slack user id and a per-call
    timeout in, an email or ``None`` out, exceptions propagating -- so this
    module gains no import of ``services/`` or ``slack_sdk``. It exists
    because a Slack-id-only comparison (the check above) cannot catch a
    web-origin requester approving through Slack: a ``web:<email>`` actor_id
    never equals any Slack user id, so ``authorize``'s own check is silently
    vacuous for that shape. See ``verify_not_requester``.
    """

    def __init__(self, store: Any, *, approver_email_resolver=None) -> None:
        self._store = store
        self._approver_email_resolver = approver_email_resolver

    def authorize(self, *, actor_id: str, intent) -> tuple[bool, int | None]:
        """Decide the approver AND report the generation that decided.

        ONE READ returning both answers, because the two must not be allowed to
        disagree. Split into ``is_approver`` plus a separate ``policy_version``
        read -- which is how this was first written -- a concurrent admin edit
        lands between them and the evidence records a generation the decision
        was NOT made under. Task 9 binds its KMS authorization to exactly that
        field, so the authorization would attest to the wrong policy.

        Raises ``DecisionRefused("self_approval", ...)`` on the Slack-id
        self-match -- distinguishable from ``ineligible_approver`` in logs and
        tests, rather than folding both into the same ``(False, None)`` shape
        the caller could not tell apart.
        """
        from src.security.policy_authority import ADMIN_USERS_KEY

        if not actor_id:
            return False, None
        # NEVER the requester, whatever the admin list says -- checked before
        # the list is even read: an authority that lets the requester satisfy
        # its own approver check verifies nothing. Action-neutral wording:
        # this check runs on BOTH approve and deny, so "approve your own
        # request" would read wrong when a requester denies their own click.
        if actor_id == intent.actor_id:
            logger.warning("security.decision.self_approval_refused intent_id=%s", intent.intent_id)
            raise DecisionRefused("self_approval", "You cannot decide your own request.")

        document = self._store.read(ADMIN_USERS_KEY)
        approvers = document.value
        if not isinstance(approvers, list):
            return False, document.version
        allowed = actor_id in {entry for entry in approvers if isinstance(entry, str)}
        return allowed, document.version

    def verify_not_requester(self, *, actor_id: str, intent, deadline: "Deadline | None" = None) -> str | None:
        """R2: the web-origin half of the self-approval guard, APPROVE only.

        Called ONLY after ``authorize`` has already passed both the Slack-id
        self-match (R1) and the admin-list membership check (C2) -- so this
        never runs for a non-admin or for a Slack-origin requester's own
        click, and it never pays a Slack call for either.

        Returns the normalised approver email when it performed the lookup
        (a web-origin intent), or ``None`` when R2 was not needed at all (a
        Slack-origin intent -- R1 is the complete cheap check there, see the
        design's "why R2 is not needed for Slack-origin intents").

        FAIL-CLOSED, at every branch:
          * the intent's own ``requester_emails(intent)`` is EMPTY (Opus
            review I2) -- ``requester_unverified``, a distinct, NON-RETRYABLE
            reason (never ``busy``: no retry could produce a requester
            identity this intent simply does not carry). Checked before the
            budget floor and before any network call, since it depends only
            on the stored intent.
          * no resolver wired (``approver_email_resolver is None``) for a
            web-origin intent -- ``busy``. A misconfigured wiring must never
            silently skip the check.
          * the budget cannot cover the lookup AND the policy floor that
            follows it -- ``busy``. The resolver is never called.
          * the resolver raises, times out, or returns ``None``/blank --
            ``busy``. Logged by exception class only (this module's logging
            contract): never the email, never ``str(exc)``.
          * the resolved email matches any of the requester's known emails --
            ``self_approval``.

        NEVER allows on a failure: every branch above ends in ``busy``,
        ``requester_unverified`` or ``self_approval``, never in returning
        without having actually proven a mismatch.

        FOR ANY FUTURE WEB OR API DECISION SURFACE (design section 6: no such
        surface exists today -- the only way to decide a GitHub intent is the
        protected Slack approval button). If one is ever added, it must NOT
        simply call this method the way the Slack path does:
          * it should call this with the WEB PRINCIPAL'S OWN VERIFIED email
            as ``actor_id`` already resolved -- no Slack lookup is needed,
            because the web assertion carries the email directly;
          * it must ALSO compare in the OTHER direction: the REQUESTER'S
            Slack id against the web approver, which R1 (the Slack-id
            compare in ``authorize``) cannot do for a web-origin approver.
            That requires the approver's Slack id, which is only resolvable
            through Slack -- so such a surface should instead carry the
            REQUESTER's email (``evidence_ref`` / the evaluation row) and
            compare it against the web approver's OWN email, symmetrically
            to what this method already does for the Slack-clicker case.
        """
        from src.github_jit.requester_ids import is_email_actor
        from src.github_jit.self_approval import norm_email, requester_emails

        if not is_email_actor(intent.actor_id):
            return None

        # Opus review I2: an UNVERIFIABLE requester -- `requester_emails`
        # can legitimately return an EMPTY frozenset (a `web:` actor whose
        # email is blank after stripping, combined with a non-`saml:`
        # evidence_ref). `approver_email in frozenset()` is `False`, so
        # skipping this check would silently ALLOW such an intent -- the
        # membership test alone cannot distinguish "proven not the
        # requester" from "no requester identity to compare against at
        # all". Checked BEFORE the budget floor and the network call: this
        # is a property of the STORED INTENT, not of the clicker's
        # remaining budget, so a retry could never fix it -- `busy` (which
        # promises "try again") would be a lie here.
        known_requester_emails = requester_emails(intent)
        if not known_requester_emails:
            logger.warning("security.decision.requester_unverified intent_id=%s", intent.intent_id)
            raise DecisionRefused(
                "requester_unverified",
                "This request can't be approved: the requester's identity could not be verified.",
            )

        from src.security.deadline import APPROVER_LOOKUP_TIMEOUT_SECONDS, POLICY_FLOOR_SECONDS

        if deadline is not None and not deadline.allows(APPROVER_LOOKUP_TIMEOUT_SECONDS + POLICY_FLOOR_SECONDS):
            logger.info("security.decision.approver_lookup_skipped_busy intent_id=%s", intent.intent_id)
            raise DecisionRefused("busy", _BUSY_MESSAGE)

        resolver = self._approver_email_resolver
        if resolver is None:
            # Fail closed: a policy authority wired without a resolver must
            # never silently skip R2 for a web-origin intent.
            logger.warning("security.decision.approver_lookup_unwired intent_id=%s", intent.intent_id)
            raise DecisionRefused("busy", _BUSY_MESSAGE)

        try:
            resolved_email = resolver(actor_id, APPROVER_LOOKUP_TIMEOUT_SECONDS)
        except Exception as error:  # noqa: BLE001 -- classified below, never allowed through
            logger.warning(
                "security.decision.approver_email_unverifiable exception_class=%s intent_id=%s",
                type(error).__name__,
                intent.intent_id,
            )
            raise DecisionRefused("busy", _BUSY_MESSAGE) from error

        approver_email = norm_email(resolved_email)
        if not approver_email:
            logger.warning("security.decision.approver_email_unverifiable intent_id=%s", intent.intent_id)
            raise DecisionRefused("busy", _BUSY_MESSAGE)

        if approver_email in known_requester_emails:
            logger.warning("security.decision.self_approval_refused intent_id=%s", intent.intent_id)
            raise DecisionRefused("self_approval", "You cannot decide your own request.")

        return approver_email
