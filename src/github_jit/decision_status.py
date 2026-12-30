"""Pure classification of a grant operation's outcome and derivation of a
request's dispatch status (plan Task 9; design doc section 7.1).

Both entry points are pure: no I/O, no boto3, no storage reads. They import
only ``src.github_jit.models`` enums, ``src.github_jit.cancellation_reasons``
(the lean, stdlib-only reason vocabulary -- NOT ``authority.py``, whose
heavy chain (authority_store, policy, signing) this module must never pull
in), and stdlib. Callers (Tasks 15, 19b, 22b) do every read; this module
only judges already-read rows.

THE CENTRAL INVARIANT (spec 7.1): ``FAILED`` is DEFINITIVE only for
``FAILED``+``NOT_ATTEMPTED`` (excluding ``already_sufficient``, which is a
``no_change``, never a failure) or ``FAILED``+``DEFINITE_REJECTION``.
``GRANT_PENDING`` with ANY outcome -- including a timeout or an ambiguous
5xx after the mutation may have landed -- is ``unknown`` and is handed to
reconcile, never rendered as a failure: a local lease alone is not proof
that a timed-out network operation stopped (design section 6).

T9-R1 (review finding): a prior version of this module ended
``classify_operation`` in a catch-all ``return "not_this_grant"``, and its
"exhaustive" test only iterated the CURRENT enum members -- adding a new
``OperationLifecycleState`` member silently fell into that catch-all and
passed every test. Every state is now named explicitly below, and an
unmapped state RAISES rather than falling through.

T9-R2 (review finding): ``REVOCATION_PENDING``/``EXPIRED``/``REVOKED`` are
``success`` for dispatch purposes regardless of outcome -- the outcome value
at those states describes the REVOKE call, not the original grant, so a
non-``OBSERVED_SUCCESS`` outcome there must never read back as a failure of
the grant itself (a confirmed grant being revoked must never render
"confirmation delayed" or trigger an unresolved-grant alert).
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import TYPE_CHECKING, Literal

from src.github_jit.cancellation_reasons import CANCELLATION_REASONS
from src.github_jit.models import OperationLifecycleState as _State
from src.github_jit.models import ProviderOutcome as _Outcome

if TYPE_CHECKING:
    # Type only: that module imports boto3, and this one stays pure.
    from src.github_jit.team_entitlement_store import TeamGrant

Classification = Literal["success", "no_change", "definitive_failure", "unknown", "not_this_grant"]

#: The dispatch status vocabulary (design section 5.4 / this task's brief).
#: Every ``Status`` returned by ``derive_status`` has ``name`` drawn from
#: this set.
DispatchStatus = frozenset(
    {
        # LEGACY (submit-on-create): reachable only by click-path intents and
        # orphans; delete in the contract release.
        "awaiting_submit",
        "awaiting_approval",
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

#: ``(name, reason)``. ``reason`` is ``None`` unless the status is
#: ``not_granted`` or ``expired``, where it carries the machine reason
#: string (a ``resolution_reason`` or a ``CANCELLATION_REASONS`` member).
Status = tuple[str, "str | None"]

#: Cancellation reasons that render as a closed, non-granting "expired"
#: status -- the request timed out or was administratively paused/tightened
#: before any grant happened. Distinct from ``denied`` (a decision) and from
#: the ``not_granted`` reasons below (which are closures with no timing
#: connotation: a real grant attempt failed, or the request was withdrawn or
#: manually revoked).
_EXPIRED_CANCELLATION_REASONS = frozenset(
    {
        "confirmation_expired",
        "approval_expired",
        "dispatch_expired",
        "dispatch_exhausted",
        "granting_paused",
        "cleanup_behind",
        "routing_tightened",
        "reevaluation_denied",
    }
)

#: Cancellation reasons that render as ``not_granted`` -- a closure without
#: a grant that is not an "expiry" in the above sense.
_NOT_GRANTED_CANCELLATION_REASONS = frozenset(
    {
        "grant_failed",
        "ineligible_request",
        "requester_inactive",
        "duration_invalid",
        "withdrawn",
        "manual_revoke",
    }
)

# PF7: every member of CANCELLATION_REASONS must be mapped to exactly one of
# "denied", the expired bucket, or the not_granted bucket. Checked eagerly at
# import time (not just by a test) so a reason added to
# cancellation_reasons.py without an entry here fails LOUDLY at import,
# never silently rendering an awaiting_* status forever.
_MAPPED_CANCELLATION_REASONS = _EXPIRED_CANCELLATION_REASONS | _NOT_GRANTED_CANCELLATION_REASONS | {"denied"}
if _MAPPED_CANCELLATION_REASONS != CANCELLATION_REASONS:
    raise RuntimeError(
        "every CANCELLATION_REASONS member must be mapped to denied/expired/not_granted "
        f"(unmapped: {CANCELLATION_REASONS - _MAPPED_CANCELLATION_REASONS}, "
        f"stale: {_MAPPED_CANCELLATION_REASONS - CANCELLATION_REASONS})"
    )

#: States that assert a CONFIRMED provider mutation happened, regardless of
#: what the recorded outcome says (T9-R2): the grant landed (ACTIVE), or a
#: grant that landed is now being revoked/has already ended
#: (REVOCATION_PENDING/EXPIRED/REVOKED). A revoke call's own outcome
#: (in-flight, ambiguous, or even a rejection) describes the REVOKE, not the
#: original grant -- it must never demote this back to "unknown" or
#: "definitive_failure".
_CONFIRMED_GRANT_STATES = frozenset({_State.ACTIVE, _State.REVOCATION_PENDING, _State.EXPIRED, _State.REVOKED})

#: States reachable only before any provider call could have happened
#: (REQUESTED/PENDING_APPROVAL/AUTHORIZED), or a policy decision that never
#: dispatches (DENIED). Never reached by the grant lane in a
#: legally-constructed Operation; classified as "no operation for this
#: intent" (``not_this_grant``), never a failure.
_PRE_GRANT_STATES = frozenset({_State.REQUESTED, _State.PENDING_APPROVAL, _State.AUTHORIZED, _State.DENIED})


def classify_operation(
    state: _State,
    outcome: _Outcome,
    resolution_reason: str | None,
) -> Classification:
    """Classify one (state, outcome, resolution_reason) row for dispatch
    purposes.

    Every ``OperationLifecycleState`` member is named explicitly (T9-R1): an
    unmapped state RAISES rather than falling through to a default
    classification, so adding a new lifecycle state without updating this
    function fails immediately and loudly, instead of silently being
    misclassified (e.g. read as ``approved_dispatching`` while a grant call
    is actually still in flight).
    """
    if state is _State.GRANT_PENDING:
        # Spec 7.1: an unresolved outcome is never a failure, regardless of
        # what the outcome value says -- GRANT_PENDING itself means "call in
        # flight or its result ambiguous," so even DEFINITE_REJECTION here
        # (which _ALLOWED_OUTCOMES permits) cannot be trusted as final.
        return "unknown"

    if state is _State.FAILED:
        if outcome is _Outcome.NOT_ATTEMPTED:
            if resolution_reason == "already_sufficient":
                return "no_change"
            return "definitive_failure"
        if outcome is _Outcome.DEFINITE_REJECTION:
            return "definitive_failure"
        # FAILED+UNKNOWN cannot legally be constructed (models.py
        # _ALLOWED_OUTCOMES excludes it), but this function stays total over
        # the full (state, outcome) product, legal or not: an unresolved
        # outcome is never definitive, so it reads as unknown, never a
        # failure.
        return "unknown"

    if state in _CONFIRMED_GRANT_STATES:
        # T9-R2: success for ALL outcomes. The grant already happened; a
        # revoke-side outcome (in flight, ambiguous, even rejected) never
        # retroactively un-grants it for dispatch-classification purposes.
        # Whether access has since ENDED is decided by derive_status from
        # the raw state (EXPIRED/REVOKED), not from this classification.
        return "success"

    if state in _PRE_GRANT_STATES:
        return "not_this_grant"

    raise ValueError(f"classify_operation: unmapped OperationLifecycleState member: {state!r}")


def operation_belongs_to_intent(operation_nonce: str | None, authorization_nonce: str | None) -> bool:
    """The entitlement operation row is keyed per ENTITLEMENT, not per
    intent -- a later intent for the same (repo, user, role) reuses the same
    row. A row belongs to THIS intent only when its nonce equals the
    intent's current ``EVIDENCE#authorization.nonce``; otherwise it is
    someone else's operation (an earlier or later intent's) or the
    authorization was never issued, and must be treated as no operation for
    this intent -- never read as this intent's success or failure.
    """
    if operation_nonce is None or authorization_nonce is None:
        return False
    return operation_nonce == authorization_nonce


@dataclasses.dataclass(frozen=True)
class DecisionSnapshot:
    """Already-read rows for one intent, consistent as of one read (Task
    15/19b/22b's ``read_snapshot``). Nothing in this dataclass does I/O --
    every field is a plain value or ``None``.

    ``operation``: ``(state, outcome, resolution_reason) | None`` -- the
    entitlement operation row for this intent, already filtered by the
    caller through ``operation_belongs_to_intent``. ``None`` means either no
    operation row exists yet or it belonged to a different intent.
    ``derive_status`` reads the raw ``state`` from this tuple directly (not
    just its classification) to decide ``access_ended`` (T9-R2): that
    status is a fact about the correlated operation's own lifecycle state,
    never inferred from a caller-supplied timestamp alone.
    """

    submitted: bool
    decision: dict | None
    cancellation: dict | None
    operation: tuple[_State, _Outcome, "str | None"] | None
    now: datetime


def _cancellation_status(reason: str) -> Status:
    if reason == "denied":
        return ("denied", None)
    if reason in _EXPIRED_CANCELLATION_REASONS:
        return ("expired", reason)
    if reason in _NOT_GRANTED_CANCELLATION_REASONS:
        return ("not_granted", reason)
    # Unreachable given the module-level check above, but kept explicit
    # (never silently falls through to an awaiting_* status) in case that
    # check is ever weakened.
    raise ValueError(f"unmapped cancellation reason: {reason!r}")


def derive_status(snapshot: DecisionSnapshot) -> Status:
    """Derive the one dispatch status for this intent, first-match-wins
    (design section 5.4 / this task's brief). See the precedence comments
    inline -- each corresponds to one row of the brief's table.
    """
    if snapshot.operation is not None:
        state, outcome, resolution_reason = snapshot.operation

        # 1. access_ended (T9-R2): derived from the correlated operation's
        #    own raw state, EXPIRED/REVOKED -- NOT from a caller-supplied
        #    access_ended_at timestamp alone, which is display data only and
        #    carries no authority here. Outranks everything else, including
        #    a fresh re-grant race, because access truly ended for THIS
        #    authorization.
        if state in (_State.EXPIRED, _State.REVOKED):
            return ("access_ended", None)

        classification = classify_operation(state, outcome, resolution_reason)

        # 2. operation success outranks a stale cancellation: a cancellation
        #    row can predate a race that later succeeded (e.g. an approval
        #    expired but a dispatch that was already in flight completed
        #    anyway) -- the operation's truth wins.
        if classification == "success":
            return ("granted", None)

        # 3. no_change: already_sufficient -- ruling P2, never grant_failed.
        if classification == "no_change":
            return ("no_change", None)

        # 4. definitive_failure: carries the resolution reason, falling
        #    back to "unknown" only when the row somehow lacks one (should
        #    not happen once Task 8's resolution_reason write path is
        #    always exercised, but derive_status stays total either way).
        if classification == "definitive_failure":
            return ("not_granted", resolution_reason or "unknown")

        # 5. unknown: handed to reconcile, never rendered as a failure --
        #    outranks any cancellation row, because a cancellation cannot
        #    prove the in-flight/ambiguous call did not land.
        if classification == "unknown":
            return ("unconfirmed", None)

        # classification == "not_this_grant": falls through -- treated as no
        # operation for this intent, exactly as if snapshot.operation were
        # None.

    return _status_before_grant(snapshot.submitted, snapshot.decision, snapshot.cancellation)


def _status_before_grant(submitted: bool, decision: dict | None, cancellation: dict | None) -> Status:
    """The status of a request nothing has been granted for yet."""
    if cancellation is not None:
        return _cancellation_status(cancellation.get("reason"))

    # M1 (final wave, group A): checked BEFORE the decision row. The
    # auto-approve route commits EVIDENCE#decision=approve at create_request
    # time -- before the requester has ever clicked Submit -- so a decision
    # present with no submission yet is still the pre-submit window, not
    # approved_dispatching. Reading `submitted` first here (but still after
    # `cancellation`, so a `confirmation_expired` cancellation before Submit
    # correctly renders `expired`, never masked by this earlier decision
    # check) keeps the buttoned Submit-request confirm DM from being read as
    # already decided while it is still the live message a human must click.
    # LEGACY (submit-on-create): only click-path intents and orphans can be
    # unsubmitted; delete this rung in the contract release.
    if not submitted:
        return ("awaiting_submit", None)

    if decision is not None and decision.get("decision") == "approve":
        return ("approved_dispatching", None)

    return ("awaiting_approval", None)


@dataclasses.dataclass(frozen=True)
class TeamDecisionSnapshot:
    """``DecisionSnapshot`` for a team request. ``grant`` is this intent's own
    grant row, or ``None``.
    """

    submitted: bool
    decision: dict | None
    cancellation: dict | None
    grant: TeamGrant | None


def derive_team_status(snapshot: TeamDecisionSnapshot) -> Status:
    """The one status of a team request. The grant row, once there is one,
    outranks the evidence: it records what was done on GitHub.

    As above, every state is named and an unknown one raises.
    """
    grant = snapshot.grant
    # A reservation has sent nothing to GitHub, so a cancellation still stands.
    if grant is None or (grant.state == "reserved" and snapshot.cancellation is not None):
        return _status_before_grant(snapshot.submitted, snapshot.decision, snapshot.cancellation)
    state = grant.state
    if state == "reserved":
        return ("approved_dispatching", None)
    if state == "adding":
        return ("unconfirmed", None)
    if state == "unclear":
        # Nothing will settle it: a person has to.
        return ("unconfirmed", "unclear")
    if state == "superseded":
        # A permanent grant took over: the access itself did not end.
        return ("access_ended", "superseded")
    if state == "active":
        return ("granted", None)
    if state == "removing":
        # Without ``granted_at`` the add got no answer and is being undone; the
        # person may still be in the team.
        return ("granted", None) if grant.granted_at else ("unconfirmed", None)
    if state == "ended":
        return ("access_ended", None) if grant.granted_at else ("not_granted", grant.reason)
    if state == "failed":
        return ("not_granted", grant.reason)
    raise ValueError(f"derive_team_status: unmapped grant state: {state!r}")
