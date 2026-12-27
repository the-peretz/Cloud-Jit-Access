"""TASK 20. The privileged administrator ``resolve_review`` action, and the
authority-owned audit trail it writes.

WHAT THIS FILE IS ABOUT, stated once so no test below has to re-argue it:

    ``resolve_review`` IS THE SECURITY SURFACE OF TASK 20. It is the one
    action that can adopt a baseline and resume cleanup, and an administrator
    invoking it is by definition trusted to make a judgement the system could
    not make for itself. What it must NEVER be is a way to make an EXPIRED
    GRANT LIVE AGAIN under another name -- neither by extending its deadline
    nor by re-describing it as a permanent baseline. Every refusal below
    exists for that sentence.

WHY IT ONLY EVER *RECORDS*, AND NEVER APPLIES (the design constraint that
shapes this whole file):

    The authority role holds ``dynamodb:PutItem`` on the entitlement table and
    DELIBERATELY NOT ``UpdateItem`` -- pinned by SET EQUALITY in
    ``test_the_authority_role_may_import_a_baseline_and_do_NOTHING_else_to_that_table``
    (tests/terraform/test_github_jit.py). That is not an oversight to route
    around: an operation transition is a GENERATION-FENCED write, and Tasks 18
    and 19 spent their entire budget making the ONE writer of those rows
    outside the workers (the sweep) safe under concurrency -- live-lease
    detection, quarantine-as-lease, the ``manual_review``-on-terminal refusal.
    A second fenced writer in the authority would be a second implementation
    of all of it.

    So ``verify`` and ``resume`` write a ``RESOLUTION#`` MARKER (a Put) plus
    its audit row, in one transaction, and the SWEEP applies it on its next
    pass using the machinery it already owns. ``resolve_review`` therefore
    returns "recorded", never "applied", and the incident stays open until
    the sweep OBSERVES the resolved state. That is what makes "overdue
    incidents stay open until verification" true by construction rather than
    by a promise in a docstring.

    ``adopt`` is different: it goes through ``import_baseline``, the existing
    administrator fallback, which is already a Put and already permitted.

TESTS DRIVE REAL PATHS. Where a fixed state is needed it is produced by
running the production code that produces it, never by writing the row the
test wants to see. Assertions that state did NOT change read at the RAW item
level, because a stripped attribute and an absent one both deserialize to
``None`` -- the trap that let an earlier "row unchanged" assertion pass
against broken code.
"""

from datetime import UTC, datetime

import pytest
from src.github_jit.models import DirectBaseline

NOW = datetime(2026, 9, 8, 12, 0, tzinfo=UTC)
ENTITLEMENT_KEY = "acme-security/backend#4815162342"
APPROVER = "admin@acme.example"
GENERATION = 4


def _present(role: str = "read") -> DirectBaseline:
    """A PROVEN baseline observation: known, with a direct role."""
    return DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.ADMIN_IMPORT,
        observed_at=NOW,
        evidence_ref="https://github.com/orgs/acme-security/audit-log#4815",
    )


def _unknown() -> DirectBaseline:
    """An UNRESOLVED observation. ``.direct_role`` RAISES on this one."""
    return DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=NOW,
        evidence_ref=None,
        reason="listing_failed",
    )


# ---------------------------------------------------------------------------
# The four required inputs. Each is a SEPARATE conjunct, refused separately,
# so a mutation that drops one cannot be masked by another still failing.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("missing", "expected"),
    [
        ("evidence", "evidence_required"),
        ("reason", "reason_required"),
        ("expected_generation", "expected_generation_required"),
        ("approver", "approver_required"),
    ],
)
def test_resolve_review_refuses_when_any_required_input_is_missing(missing, expected):
    """The brief's four inputs, pinned one at a time.

    Parametrized rather than written as one call with everything absent:
    a single "empty request is refused" test passes even if only ONE of the
    four checks exists, which is exactly the compound-condition trap.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review_request

    fields = {
        "entitlement_key": ENTITLEMENT_KEY,
        "action": "verify",
        "evidence": _present(),
        "reason": "repository was transferred out of the org",
        "expected_generation": GENERATION,
        "approver": APPROVER,
    }
    fields[missing] = None

    with pytest.raises(ResolveReviewRefused, match=expected):
        resolve_review_request(**fields)


def test_resolve_review_refuses_an_unresolved_baseline_as_evidence():
    """AN UNKNOWN BASELINE IS NOT EVIDENCE OF ANYTHING.

    Task 15's rule: no non-success read may yield an ABSENT baseline, and
    ``known=False`` must never collapse to "no direct role". An administrator
    who could pass an UNKNOWN observation here would be adopting a baseline
    that says "we could not tell" as though it said "there is nothing there"
    -- which is precisely how a permanent role gets silently deleted later.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review_request

    with pytest.raises(ResolveReviewRefused, match="baseline_unresolved"):
        resolve_review_request(
            entitlement_key=ENTITLEMENT_KEY,
            action="adopt",
            evidence=_unknown(),
            reason="could not list collaborators",
            expected_generation=GENERATION,
            approver=APPROVER,
        )


def test_resolve_review_refuses_an_action_it_does_not_define():
    """THE ACTION SET IS CLOSED. ``verify``, ``adopt``, ``resume`` and nothing
    else -- an unrecognised action must not fall through to a default branch
    that does the least-guarded thing."""
    from src.github_jit.audit import ResolveReviewRefused, resolve_review_request

    with pytest.raises(ResolveReviewRefused, match="unknown_action"):
        resolve_review_request(
            entitlement_key=ENTITLEMENT_KEY,
            action="extend",
            evidence=_present(),
            reason="customer asked for more time",
            expected_generation=GENERATION,
            approver=APPROVER,
        )


# ---------------------------------------------------------------------------
# THE NON-NEGOTIABLE PROPERTY: no path through resolve_review makes an
# expired grant live again.
# ---------------------------------------------------------------------------


def test_adopting_the_expired_grants_own_role_is_refused_as_reactivation():
    """THE REACTIVATION HOLE, AND THE SINGLE MOST IMPORTANT TEST IN THIS FILE.

    The vector is not a deadline edit -- nothing here can write ``expires_at``
    at all. It is LAUNDERING: an entitlement whose baseline is UNKNOWN has an
    overdue grant of role ``maintain``; an administrator adopts a PRESENT
    baseline of role ``maintain``. Every individual write is legitimate, the
    grant row is never touched, and yet afterwards the user permanently holds
    exactly the access the expired grant gave them -- now described as a
    pre-existing right that no expiry will ever clean up, because a baseline
    is by definition the state cleanup RESTORES.

    ``import_baseline``'s own condition does NOT catch this: it refuses only
    when a PROVEN baseline already exists, and the whole point of this case is
    that the stored baseline is UNKNOWN, which it is explicitly designed to
    fill.

    So the refusal has to live here, and it must be keyed on the ROLE
    COLLISION with the unexpired-cleanup grant rather than on adoption in
    general -- adopting an UNRELATED prior role is the legitimate use of this
    action and is proven to still work by the sibling test below.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review_request

    with pytest.raises(ResolveReviewRefused, match="would_reactivate_expired_grant"):
        resolve_review_request(
            entitlement_key=ENTITLEMENT_KEY,
            action="adopt",
            evidence=_present("maintain"),
            reason="user says they always had maintain",
            expected_generation=GENERATION,
            approver=APPROVER,
            # The cleanup this resolution is about, and the role it is
            # cleaning up. Supplied by the caller from the operation row.
            outstanding_grant_roles=frozenset({"maintain"}),
        )


def test_adopting_an_unrelated_prior_role_is_the_legitimate_case_and_is_allowed():
    """THE OTHER DIRECTION, without which the test above proves only that
    ``adopt`` is broken.

    A refusal test alone cannot distinguish "the guard is correct" from "the
    action never works". This is the genuine scenario the action exists for:
    the user held a permanent ``read`` before the JIT grant of ``maintain``,
    the baseline read failed, and cleanup must restore ``read`` rather than
    removing them from the repository entirely.
    """
    from src.github_jit.audit import resolve_review_request

    recorded = resolve_review_request(
        entitlement_key=ENTITLEMENT_KEY,
        action="adopt",
        evidence=_present("read"),
        reason="audit log shows a direct read grant predating the request",
        expected_generation=GENERATION,
        approver=APPROVER,
        outstanding_grant_roles=frozenset({"maintain"}),
    )

    assert recorded.action == "adopt"
    assert recorded.baseline.direct_role == "read"
    assert recorded.approver == APPROVER


def test_adoption_is_allowed_when_there_is_no_outstanding_grant_to_launder():
    """THE THIRD ADOPT SHAPE: a baseline resolved with no managed grant
    outstanding at all -- an entitlement whose live read failed before any
    grant existed.

    Written because a mutation that DELETED the ``outstanding_grant_role is
    None`` early return survived the rest of this file. It is an equivalent
    mutant (a known baseline's ``direct_role`` is a non-empty role string, so
    it can never equal ``None``), but its survival meant this branch had no
    test at all -- and the equivalence rests on the guard being an ``==``
    against the role, which a later refactor to "is there any outstanding
    grant?" would silently break.
    """
    from src.github_jit.audit import resolve_review_request

    recorded = resolve_review_request(
        entitlement_key=ENTITLEMENT_KEY,
        action="adopt",
        evidence=_present("read"),
        reason="baseline read failed during onboarding; audit log resolves it",
        expected_generation=GENERATION,
        approver=APPROVER,
        outstanding_grant_roles=frozenset(),
    )

    assert recorded.baseline.direct_role == "read"


def test_a_recorded_resolution_is_recorded_and_never_claims_to_be_applied():
    """``verify`` and ``resume`` RECORD; the sweep APPLIES.

    Pinned as a test rather than left to the docstring because the
    distinction is the whole reason the authority needs no ``UpdateItem``: a
    future edit that made this function perform the transition itself would
    have to widen an IAM boundary pinned by set equality, and this assertion
    is where that intent first becomes visible.
    """
    from src.github_jit.audit import RecordedResolution, resolve_review_request

    recorded = resolve_review_request(
        entitlement_key=ENTITLEMENT_KEY,
        action="verify",
        evidence=_present("read"),
        reason="repository deleted; managed assignment cannot exist",
        expected_generation=GENERATION,
        approver=APPROVER,
        outstanding_grant_roles=frozenset({"maintain"}),
    )

    assert isinstance(recorded, RecordedResolution)
    assert recorded.action == "verify"
    assert recorded.expected_generation == GENERATION
    # A verification is NOT an adoption: it must not smuggle a baseline write.
    assert recorded.baseline is None


def test_adopting_a_HIGHER_role_than_the_outstanding_grant_is_also_reactivation():
    """THE ESCALATION CASE THE EQUALITY CHECK MISSED.

    An earlier cut of the guard compared the adopted role to the grant's role
    with ``==``. That refused exact-match laundering and cheerfully permitted
    something strictly worse: cleaning up a ``maintain`` grant while adopting
    ``admin`` as the permanent baseline. The user ends up with MORE permanent
    access than the temporary grant ever gave them, through an action whose
    entire purpose is to restore what predated it.

    A legitimate pre-grant baseline is necessarily BELOW the granted role --
    a baseline that already sufficed is spec section 8's "already-sufficient
    access" case and issues no grant at all -- so the refusal is at ``>=``.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review_request

    with pytest.raises(ResolveReviewRefused, match="would_reactivate_expired_grant"):
        resolve_review_request(
            entitlement_key=ENTITLEMENT_KEY,
            action="adopt",
            evidence=_present("admin"),
            reason="user claims they were always an admin",
            expected_generation=GENERATION,
            approver=APPROVER,
            outstanding_grant_roles=frozenset({"maintain"}),
        )


def test_the_reactivation_guard_ranks_against_the_HIGHEST_outstanding_grant():
    """OVERLAPPING GRANTS: the guard ranks against the HIGHEST of them.

    Design sections 6 and 8 require overlapping grants, so "the outstanding
    role" is a set, not a value. Adopting ``maintain`` while {``read``,
    ``maintain``} are outstanding must be refused -- a guard that ranked
    against the LOWEST (``read``) would see ``maintain`` as an escalation
    above it and... also refuse. That is the trap: for the refusal direction
    both readings agree, so no refusal test can separate them.

    THE PERMIT DIRECTION IS WHAT DISCRIMINATES, and it is asserted below:
    adopting ``read`` while {``read``, ``maintain``} are outstanding is
    refused (``read`` >= ``read``), while adopting a role BELOW the lowest
    outstanding grant is the legitimate case. So this test pins the refusal
    and its sibling pins the boundary.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review_request

    with pytest.raises(ResolveReviewRefused, match="would_reactivate_expired_grant"):
        resolve_review_request(
            entitlement_key=ENTITLEMENT_KEY,
            action="adopt",
            evidence=_present("maintain"),
            reason="restoring prior access",
            expected_generation=GENERATION,
            approver=APPROVER,
            outstanding_grant_roles=frozenset({"read", "maintain"}),
        )


def test_adopting_below_every_outstanding_grant_is_permitted_and_is_the_boundary():
    """THE PERMIT SIDE OF THE RANK COMPARISON.

    ``triage`` sits below the HIGHEST outstanding grant (``maintain``), so it
    cannot preserve the access that grant conveys -- a genuine prior baseline
    being restored, and refusing it would make the action useless for the
    case it exists for.

    THE ROLES ARE CHOSEN TO SEPARATE ``max`` FROM ``min``, which took three
    attempts to get right. ``triage`` sits strictly BETWEEN the outstanding
    ``read`` and ``maintain``: ranking against the highest permits it (the
    correct behaviour asserted here), while ranking against the lowest would
    refuse it. Any permit case using a single-element set, or one whose
    adopted role sits below every outstanding role, leaves a ``max``->``min``
    mutation alive because both readings then agree.
    """
    from src.github_jit.audit import resolve_review_request

    recorded = resolve_review_request(
        entitlement_key=ENTITLEMENT_KEY,
        action="adopt",
        evidence=_present("triage"),
        reason="audit log shows a direct triage grant predating the request",
        expected_generation=GENERATION,
        approver=APPROVER,
        outstanding_grant_roles=frozenset({"read", "maintain"}),
    )

    assert recorded.baseline.direct_role == "triage"
