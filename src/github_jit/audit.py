"""TASK 20. The privileged administrator ``resolve_review`` action, and the
authority-owned audit events for administrative resolution.

WHAT THIS MODULE IS, and the one thing it must never permit
===========================================================

``resolve_review`` is the escape hatch for an entitlement the automated paths
cannot settle: a cleanup whose provider outcome is unknowable, a baseline no
live read could resolve, a revocation whose worker died. An administrator
invoking it is making a judgement the system could not make for itself, and
the design (spec section 8) explicitly requires that "unknown grants require
administrator resolution".

WHAT IT MUST NEVER BE is a way to make an EXPIRED GRANT LIVE AGAIN. There is
no deadline to edit here -- this module cannot write ``expires_at`` at all --
so the vector is LAUNDERING: adopting the outstanding grant's own role as a
permanent baseline. Every write the grant lifecycle makes would then be
correct, the grant row untouched and duly expired, and the user would still
permanently hold exactly the access the grant gave them, now described as a
pre-existing right that cleanup RESTORES rather than removes. That is what
``_REACTIVATION`` refuses, and it is the reason this module exists as its own
guarded surface rather than as a thin wrapper over ``import_baseline``.

WHY IT ONLY RECORDS, AND NEVER APPLIES
======================================

The authority role holds ``dynamodb:PutItem`` on the entitlement table and
DELIBERATELY NOT ``UpdateItem`` -- pinned by SET EQUALITY in
``test_the_authority_role_may_import_a_baseline_and_do_NOTHING_else_to_that_table``.
That boundary is load-bearing rather than incidental: an operation transition
is a GENERATION-FENCED write, and Tasks 18 and 19 spent themselves making the
one such writer outside the workers (the sweep) safe -- live-lease detection,
quarantine-as-lease, the ``manual_review``-on-terminal refusal. A second
fenced writer here would be a second implementation of all of it, and the
first one to drift would be the one nobody was testing under concurrency.

So ``verify`` and ``resume`` RECORD a resolution; the sweep APPLIES it on its
next pass with the machinery it already owns. Two consequences are deliberate
and are asserted by the tests:

* the returned record says ``recorded``, never ``applied``; and
* an overdue incident STAYS OPEN until the sweep observes the resolved state.
  "Verification closes the incident" is therefore true by construction --
  the process that opened it closes it, on evidence, rather than an operator
  asserting closure directly.

``adopt`` routes to ``EntitlementStore.import_baseline``, the pre-existing
administrator fallback, which is already a Put, already permitted, and
already refuses to overwrite a PROVEN baseline at the DynamoDB condition.
"""

from __future__ import annotations

import dataclasses
import uuid

from src.github_jit.models import ROLE_ORDER, DirectBaseline

#: The closed action set. A resolution action not in this set is refused
#: rather than falling through to a default branch -- an unrecognised action
#: reaching the least-guarded path is how an escape hatch becomes a bypass.
VERIFY = "verify"
ADOPT = "adopt"
RESUME = "resume"
RESOLUTION_ACTIONS = frozenset({VERIFY, ADOPT, RESUME})

#: Refusal reason codes. Fixed strings so alarms, metric filters and the
#: operator console can key on them; renaming one must break a test rather
#: than silently mute a signal.
EVIDENCE_REQUIRED = "evidence_required"
REASON_REQUIRED = "reason_required"
GENERATION_REQUIRED = "expected_generation_required"
APPROVER_REQUIRED = "approver_required"
UNKNOWN_ACTION = "unknown_action"
BASELINE_UNRESOLVED = "baseline_unresolved"
REACTIVATION = "would_reactivate_expired_grant"
NO_OPERATION = "no_operation_to_resolve"
#: A VERIFICATION whose cited evidence contradicts the cleanup it certifies.
#: Deliberately NOT ``REACTIVATION``: an adopt refusal says "this adoption
#: would launder a grant", a verify refusal says "your evidence says the
#: access is still there while you are certifying it gone". Different
#: operator situations, so they must page differently.
CONTRADICTORY_EVIDENCE = "evidence_contradicts_cleanup"
#: The caller is not an eligible approver. Deliberately ONE code for all four
#: refusals the shared admin guard makes (unauthenticated, not an admin, an
#: agent session, a third-party credential): the operator response to every
#: one of them is the same -- an ineligible principal reached the privileged
#: action -- and the guard's own message carries which of the four it was.
#: Distinct from ``APPROVER_REQUIRED``, which is a MALFORMED request that
#: names nobody; this one names somebody who may not decide.
APPROVER_UNAUTHORIZED = "approver_unauthorized"


class ResolveReviewRefused(Exception):
    """A resolution request that will not be recorded.

    Carries a stable ``reason`` code alongside the message: callers (and the
    tests) match on the code, so the human-readable half can be improved
    without breaking anything that depends on the distinction.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason


@dataclasses.dataclass(frozen=True)
class RecordedResolution:
    """An administrator resolution that PASSED every guard.

    Deliberately named for what it is -- a record of a decision -- and not
    ``AppliedResolution``: for ``verify`` and ``resume`` the state change is
    the sweep's to make. ``baseline`` is populated only for ``adopt``.
    """

    entitlement_key: str
    action: str
    reason: str
    approver: str
    expected_generation: int
    baseline: DirectBaseline | None


def resolve_review_request(
    *,
    entitlement_key: str,
    action: str,
    evidence: DirectBaseline | None,
    reason: str | None,
    expected_generation: int | None,
    approver: str | None,
    outstanding_grant_roles: frozenset[str] = frozenset(),
) -> RecordedResolution:
    """Validate one administrator resolution and return it as a record.

    PURE VALIDATION -- no AWS client, no write. Separating the judgement from
    the persistence keeps every refusal below testable without a table, and
    keeps this function callable from the authority before it commits to
    anything durable.

    ``outstanding_grant_roles`` are the roles of the managed grants this
    entitlement still has outstanding. THEY ARE DERIVED FROM THE STORE BY
    ``resolve_review`` AND MUST NEVER COME FROM THE REQUEST: a caller who
    could pass an empty set here would skip the reactivation guard entirely,
    which is the whole protection. This function is pure so that the guard is
    testable without a table; ``resolve_review`` is the only production
    caller and it reads the grants itself.
    """
    # EACH INPUT CHECKED SEPARATELY, in a fixed order, so a request missing
    # several is refused for the first -- and so no single mutation can
    # remove one check while another still fails the same test.
    if evidence is None:
        raise ResolveReviewRefused(EVIDENCE_REQUIRED, "a resolution must cite an observed baseline")
    if not reason:
        raise ResolveReviewRefused(REASON_REQUIRED, "a resolution must record why it was made")
    if expected_generation is None:
        raise ResolveReviewRefused(
            GENERATION_REQUIRED,
            "a resolution must name the operation generation it was decided against",
        )
    if not approver:
        raise ResolveReviewRefused(APPROVER_REQUIRED, "a resolution must record who approved it")

    if action not in RESOLUTION_ACTIONS:
        raise ResolveReviewRefused(
            UNKNOWN_ACTION,
            f"{action!r} is not a resolution action ({', '.join(sorted(RESOLUTION_ACTIONS))})",
        )

    # AN UNKNOWN OBSERVATION IS NOT EVIDENCE. Checked via ``.known`` and never
    # by reading ``.direct_role``, which RAISES on an UNKNOWN baseline by
    # design (Task 3). This is the guard that stops "we could not tell" from
    # being recorded as "there is nothing there".
    if not evidence.known:
        raise ResolveReviewRefused(
            BASELINE_UNRESOLVED,
            "an unresolved baseline observation cannot justify a resolution; "
            f"the observation reads {evidence.reason or 'unknown'}",
        )

    if action == ADOPT:
        _refuse_reactivation(evidence, outstanding_grant_roles)
    elif action == VERIFY:
        _refuse_contradictory_evidence(evidence, outstanding_grant_roles)

    return RecordedResolution(
        entitlement_key=entitlement_key,
        action=action,
        reason=reason,
        approver=approver,
        expected_generation=expected_generation,
        baseline=evidence if action == ADOPT else None,
    )


def _refuse_reactivation(evidence: DirectBaseline, outstanding_grant_roles: frozenset[str]) -> None:
    """Refuse an adoption that would preserve, or exceed, the access an
    outstanding managed grant conveys.

    RANKED, NOT EQUAL. An earlier cut compared the adopted role to the grant's
    role with ``==``, which refused the exact-match laundering and permitted a
    STRICTLY WORSE one: cleaning up a ``maintain`` grant while adopting
    ``admin`` as the permanent baseline. The comparison is therefore on
    ``ROLE_ORDER`` rank, and it refuses at ``>=``.

    WHY ``>=`` IS THE RIGHT LINE, and not merely a cautious one: a baseline
    that already equalled or exceeded the granted role would have made the
    grant unnecessary -- spec section 8's "already-sufficient access" case,
    which never issues a grant at all. So a legitimate pre-grant baseline is
    necessarily BELOW every outstanding grant's role, and adopting at or above
    one is not a baseline being recovered but a grant being made permanent.

    Reached only for a KNOWN baseline (the caller checks ``.known`` first), so
    reading ``.direct_role`` here cannot raise.
    """
    if not outstanding_grant_roles:
        return
    adopted = evidence.direct_role
    if adopted is None:
        # An ABSENT baseline conveys no access and can launder nothing.
        return
    highest = max(outstanding_grant_roles, key=ROLE_ORDER.index)
    if ROLE_ORDER.index(adopted) >= ROLE_ORDER.index(highest):
        raise ResolveReviewRefused(
            REACTIVATION,
            f"adopting {adopted!r} as a permanent baseline would preserve at least the access the "
            f"outstanding managed grant of {highest!r} conveys, making a temporary grant permanent "
            "under another name; adopt the role that predates the grant, or verify the cleanup",
        )


def outstanding_grant_roles(entitlement_store, entitlement_key: str) -> frozenset[str]:
    """Every role this entitlement still has outstanding, READ FROM THE STORE.

    Two sources, because a grant can be outstanding in two different senses
    and missing either one reopens the laundering hole:

    * a LANDED grant row that is not revoked -- the ordinary case; and
    * an IN-FLIGHT operation's ``call_role``, which names a grant whose
      provider call was issued but whose row may not exist yet. Ignoring it
      would let an adoption slip through in exactly the window the sweep
      exists to cover.

    Revoked grants are excluded: their access is already gone, so adopting
    that role is a genuine baseline question rather than a laundering one.
    Expiry is NOT filtered on -- an EXPIRED-but-unrevoked grant is precisely
    the one whose cleanup is outstanding, and it is the main thing this guard
    protects.
    """
    roles = {
        grant.role for grant in entitlement_store.read_active_grants_for_action(entitlement_key) if not grant.revoked
    }
    operation = entitlement_store.read_operation_for_action(entitlement_key)
    if operation is not None and operation.call_role:
        roles.add(operation.call_role)
    return frozenset(roles)


def resolve_review(
    *,
    entitlement_store,
    entitlement_key: str,
    action: str,
    evidence: DirectBaseline | None,
    reason: str | None,
    expected_generation: int | None,
    approver: str | None,
    now,
) -> RecordedResolution:
    """THE ENTRY POINT for an administrator resolution, and the only one that
    should ever be wired to a caller.

    WHY THIS EXISTS SEPARATELY from ``resolve_review_request``: that function
    takes the outstanding roles as an ARGUMENT, which makes the reactivation
    guard skippable by anyone who passes an empty set. Here the roles are read
    from the store and the request has no say in them. The pure function stays
    for testing the guard in isolation; this is what production calls.

    ``adopt`` routes to ``import_baseline`` -- the pre-existing administrator
    fallback, which is a Put the authority role already holds, and which
    refuses at the DynamoDB condition to overwrite a PROVEN baseline. So an
    adoption can fill an UNKNOWN baseline and can never rewrite a known one.

    ``verify`` and ``resume`` are RECORDED for the sweep to apply: see the
    module docstring for why the authority must not transition an operation
    itself.

    WHERE THE ADMINISTRATIVE AUDIT TRAIL LIVES: on the ENTITLEMENTS table, not
    ``github_authority_audit``. That table is keyed by intent, and a
    resolution has no intent -- it is about an entitlement whose request may
    be long gone. ``adopt`` writes its audit row through ``import_baseline``'s
    own transaction; ``verify``/``resume`` leave their ``RESOLUTION#`` marker
    in place after application (stamped ``applied_at`` rather than deleted),
    which is the durable record of who decided what, and why.
    """
    recorded = resolve_review_request(
        entitlement_key=entitlement_key,
        action=action,
        evidence=evidence,
        reason=reason,
        expected_generation=expected_generation,
        approver=approver,
        outstanding_grant_roles=outstanding_grant_roles(entitlement_store, entitlement_key),
    )

    if recorded.action in (VERIFY, RESUME):
        # AN OPERATION MUST EXIST TO RESOLVE. The sweep applies these markers
        # from ``_reconcile_lease``, which returns early when there is no
        # operation row -- so a marker recorded against an operation-less
        # entitlement would sit in the due index being re-read forever and
        # never applied. Refuse at the point of recording rather than accept
        # something nothing can consume.
        if entitlement_store.read_operation_for_action(entitlement_key) is None:
            raise ResolveReviewRefused(
                NO_OPERATION,
                f"{entitlement_key} has no operation to {recorded.action}",
            )

        # RECORDED FOR THE SWEEP, not applied here. See the module docstring:
        # the authority cannot transition an operation, and should not -- the
        # sweep already owns generation fencing and live-lease detection.
        entitlement_store.record_resolution(
            entitlement_key,
            resolution_id=uuid.uuid4().hex,
            action=recorded.action,
            reason=recorded.reason,
            approver=recorded.approver,
            expected_generation=recorded.expected_generation,
            evidence_ref=recorded.baseline.evidence_ref if recorded.baseline else evidence.evidence_ref,
            now=now,
        )

    if recorded.action == ADOPT:
        entitlement_store.import_baseline(
            entitlement_key,
            recorded.baseline,
            audit_event={
                "action": ADOPT,
                "approver": recorded.approver,
                "reason": recorded.reason,
                "expected_generation": recorded.expected_generation,
                "evidence_ref": recorded.baseline.evidence_ref,
                "adopted_role": recorded.baseline.direct_role,
            },
            now=now,
        )

    return recorded


def _refuse_contradictory_evidence(evidence: DirectBaseline, outstanding_grant_roles: frozenset[str]) -> None:
    """Refuse a verification whose evidence says the access is STILL THERE.

    THE SECOND DOOR INTO THE SAME HARM. ``_refuse_reactivation`` guards
    ``adopt``; this guards ``verify``, and an earlier cut had only the first.
    A verification certifies "the managed access is gone" and settles the
    grant on that word -- so evidence citing the granted role as PRESENT is
    self-contradictory, and accepting it records
    ``REVOKED``/``OBSERVED_SUCCESS`` for access that demonstrably still
    exists.

    WHY THAT IS UNRECOVERABLE RATHER THAN MERELY WRONG: settling drops the
    grant out of the expiry due index, and nothing re-observes it afterwards.
    The sweep holds no broker invoke by design, so there is no drift check or
    sync path left to re-detect it. It does not EXTEND an expiry -- the letter
    of "cannot reactivate an expired grant" survives -- but the effect is the
    same class of silent permanent access.

    RANKED, NOT "ANY PRESENT EVIDENCE". Removing a ``maintain`` grant can
    legitimately leave a permanent ``read`` behind; that is what restoring a
    baseline MEANS. Only evidence at or above an outstanding grant's role
    contradicts the cleanup, so the comparison mirrors
    ``_refuse_reactivation``'s ``>=`` on ``ROLE_ORDER``.

    Reached only for a KNOWN baseline (the caller checks ``.known`` first), so
    reading ``.direct_role`` here cannot raise.
    """
    if not outstanding_grant_roles:
        return
    observed = evidence.direct_role
    if observed is None:
        # A KNOWN ABSENCE is the natural evidence for a verification.
        return
    highest = max(outstanding_grant_roles, key=ROLE_ORDER.index)
    if ROLE_ORDER.index(observed) >= ROLE_ORDER.index(highest):
        raise ResolveReviewRefused(
            CONTRADICTORY_EVIDENCE,
            f"the cited evidence observes {observed!r}, at or above the outstanding managed grant of "
            f"{highest!r} -- it says the access is still present while certifying that it is gone; "
            "verifying on it would settle the grant and drop it out of the expiry index with nothing "
            "left to re-detect it",
        )
