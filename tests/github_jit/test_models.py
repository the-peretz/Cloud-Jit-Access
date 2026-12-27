"""Tests for src/github_jit/models.py -- the immutable JIT lifecycle contracts
(design doc section 6, plan Task 3).

Every test here is written to fail if the behavior it names is broken, not
merely if the module fails to import -- see the Task 1 review note in the
task-3 brief. In particular:

- The baseline tri-state tests assert BOTH the illegal constructor combo
  raising AND the helper's output, so either a leaky constructor or a leaky
  helper trips a failure.
- The naive-datetime tests are per-field, not just on ``expires_at``.
"""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta

import pytest
from src.github_jit.models import (
    ROLE_ORDER,
    DirectBaseline,
    ExecutionAuthorization,
    GrantIntent,
    ManagedGrant,
    Operation,
    OperationLifecycleState,
    ProviderOutcome,
    VerifiedGitHubIdentity,
    desired_direct_role,
)


def _aware(hour_offset: float) -> datetime:
    return datetime.now(UTC) + timedelta(hours=hour_offset)


def _identity(actor_id: str = "actor-1", github_user_id: str = "gh-user-1") -> VerifiedGitHubIdentity:
    return VerifiedGitHubIdentity(
        actor_id=actor_id,
        github_user_id=github_user_id,
        github_login="octocat",
        evidence_ref="evidence://slack/123",
    )


def _present_baseline(role: str, observed_at=None) -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=observed_at or _aware(-1),
        evidence_ref="evidence://github/collaborators",
    )


def _absent_baseline(observed_at=None) -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=observed_at or _aware(-1),
        evidence_ref="evidence://github/collaborators",
    )


def _unknown_baseline(reason: str = "transport_failure", observed_at=None) -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=observed_at or _aware(-1),
        evidence_ref=None,
        reason=reason,
    )


def _grant(role: str, expires_at, *, revoked: bool = False) -> ManagedGrant:
    return ManagedGrant(
        grant_id="grant-1",
        role=role,
        granted_at=_aware(-2),
        expires_at=expires_at,
        revoked=revoked,
    )


# ---------------------------------------------------------------------------
# ROLE_ORDER / desired_direct_role -- transcribed verbatim from the brief
# ---------------------------------------------------------------------------


def test_role_order_is_exactly_the_brief_tuple():
    # A reorder here silently changes "maximum role" semantics for every
    # later task; this must fail loudly if ROLE_ORDER ever drifts.
    assert ROLE_ORDER == ("read", "triage", "write", "maintain", "admin")


def test_desired_direct_role_unknown_baseline_raises():
    with pytest.raises(ValueError, match="baseline_unresolved"):
        desired_direct_role(_unknown_baseline(), [], datetime.now(UTC))


def test_desired_direct_role_no_grants_no_baseline_role_is_none():
    assert desired_direct_role(_absent_baseline(), [], datetime.now(UTC)) is None


def test_desired_direct_role_excludes_revoked_grants():
    now = datetime.now(UTC)
    grants = [_grant("admin", now + timedelta(hours=1), revoked=True)]
    assert desired_direct_role(_absent_baseline(), grants, now) is None


def test_desired_direct_role_excludes_expired_grants():
    now = datetime.now(UTC)
    grants = [_grant("admin", now - timedelta(minutes=1))]
    assert desired_direct_role(_absent_baseline(), grants, now) is None


def test_overlapping_admin_write_expiries_produce_write_then_baseline():
    """Brief's explicit assertion: two overlapping grants (admin expiring
    first, write expiring later) must yield 'write' once admin lapses, then
    fall back to the baseline once write also lapses. If the helper picked
    the wrong role at either step, or fell back to admin instead of write,
    this fails."""
    now = datetime.now(UTC)
    admin_grant = _grant("admin", now + timedelta(hours=1))
    write_grant = _grant("write", now + timedelta(hours=3))
    baseline = _present_baseline("triage")

    # Before admin's expiry: max(admin, write, triage) = admin.
    assert desired_direct_role(baseline, [admin_grant, write_grant], now) == "admin"

    # After admin lapses, before write lapses: max(write, triage) = write.
    after_admin = now + timedelta(hours=2)
    assert desired_direct_role(baseline, [admin_grant, write_grant], after_admin) == "write"

    # After both lapse: falls back to the baseline's direct role.
    after_both = now + timedelta(hours=4)
    assert desired_direct_role(baseline, [admin_grant, write_grant], after_both) == "triage"


def test_inherited_read_is_never_added_to_direct_role_list():
    """Brief's explicit assertion. A baseline recording ABSENT direct access
    (even though the user may have INHERITED read via team/org) must never
    surface 'read' as the desired direct role once a temporary grant expires
    -- inherited access is not a direct baseline role, ever."""
    now = datetime.now(UTC)
    expired_admin = _grant("admin", now - timedelta(minutes=1))
    # The baseline has no direct role at all (absence), which is what an
    # inherited-only user's baseline must look like -- never "read".
    assert desired_direct_role(_absent_baseline(), [expired_admin], now) is None


# ---------------------------------------------------------------------------
# GrantIntent -- the five allowed roles, rejection of custom roles
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["read", "triage", "write", "maintain", "admin"])
def test_grant_intent_accepts_each_allowed_role(role):
    intent = GrantIntent(
        intent_id="intent-1",
        identity=_identity(),
        actor_id="actor-1",
        organization_id="org-1",
        repository_id="repo-1",
        role=role,
        requested_duration_hours=4,
        justification="need it",
        requested_at=_aware(0),
    )
    assert intent.role == role


@pytest.mark.parametrize("bad_role", ["Admin", "pull", "push", "owner", "custom-role", "", "ADMIN"])
def test_grant_intent_rejects_unknown_or_custom_roles(bad_role):
    # Task 1's ROLE_TO_PERMISSION uses the API permission strings ("pull",
    # "push", ...) as VALUES -- exactly the kind of adjacent-but-wrong input
    # that must not slip past construction-time validation.
    with pytest.raises(ValueError):
        GrantIntent(
            intent_id="intent-1",
            identity=_identity(),
            actor_id="actor-1",
            organization_id="org-1",
            repository_id="repo-1",
            role=bad_role,
            requested_duration_hours=4,
            justification="need it",
            requested_at=_aware(0),
        )


def test_grant_intent_stable_identifiers_survive_login_change():
    """Identifiers, not display logins, are what identity is keyed on."""
    identity_before = VerifiedGitHubIdentity(
        actor_id="actor-1", github_user_id="gh-user-1", github_login="octocat", evidence_ref="e1"
    )
    identity_after_rename = VerifiedGitHubIdentity(
        actor_id="actor-1", github_user_id="gh-user-1", github_login="octocat-renamed", evidence_ref="e2"
    )
    intent_before = GrantIntent(
        intent_id="intent-1",
        identity=identity_before,
        actor_id="actor-1",
        organization_id="org-1",
        repository_id="repo-1",
        role="read",
        requested_duration_hours=1,
        justification="x",
        requested_at=_aware(0),
    )
    intent_after = dataclasses.replace(intent_before, identity=identity_after_rename)
    assert intent_before.entitlement_key() == intent_after.entitlement_key()

    # Negative control: a DIFFERENT github_user_id must change the key.
    # Without this, a test that only checks rename-invariance can't tell
    # "keyed on IDs" apart from "keyed on nothing" (e.g. a constant string).
    identity_different_user = VerifiedGitHubIdentity(
        actor_id="actor-1", github_user_id="gh-user-2", github_login="octocat", evidence_ref="e3"
    )
    intent_different_user = dataclasses.replace(intent_before, identity=identity_different_user)
    assert intent_before.entitlement_key() != intent_different_user.entitlement_key()


def test_grant_intent_rejects_actor_identity_mismatch():
    """Self-only identity binding: the authenticated actor must match the
    identity the intent is bound to, or construction fails."""
    with pytest.raises(ValueError):
        GrantIntent(
            intent_id="intent-1",
            identity=_identity(actor_id="actor-1"),
            actor_id="someone-else",
            organization_id="org-1",
            repository_id="repo-1",
            role="read",
            requested_duration_hours=1,
            justification="x",
            requested_at=_aware(0),
        )


def test_grant_intent_rejects_naive_requested_at():
    with pytest.raises(ValueError):
        GrantIntent(
            intent_id="intent-1",
            identity=_identity(),
            actor_id="actor-1",
            organization_id="org-1",
            repository_id="repo-1",
            role="read",
            requested_duration_hours=1,
            justification="x",
            requested_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
        )


# ---------------------------------------------------------------------------
# DirectBaseline -- the central tri-state invariant
# ---------------------------------------------------------------------------


def test_baseline_known_true_for_present_and_absent():
    assert _present_baseline("write").known is True
    assert _absent_baseline().known is True


def test_baseline_known_false_for_unknown():
    assert _unknown_baseline().known is False


def test_baseline_present_requires_a_role():
    with pytest.raises(ValueError):
        DirectBaseline(
            state=DirectBaseline.State.PRESENT,
            direct_role=None,
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=_aware(-1),
            evidence_ref="e",
        )


def test_baseline_absent_cannot_carry_a_role():
    """This is THE central invariant: known=False (or here, ABSENT) can never
    smuggle a role, and ABSENT specifically can never be given one either --
    if this raised nothing, a later reader could mistake an inherited role
    for a direct one."""
    with pytest.raises(ValueError):
        DirectBaseline(
            state=DirectBaseline.State.ABSENT,
            direct_role="read",
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=_aware(-1),
            evidence_ref="e",
        )


def test_baseline_unknown_cannot_carry_a_role():
    with pytest.raises(ValueError):
        DirectBaseline(
            state=DirectBaseline.State.UNKNOWN,
            direct_role="read",
            source=None,
            observed_at=_aware(-1),
            evidence_ref=None,
            reason="transport_failure",
        )


def test_baseline_unknown_requires_a_reason():
    with pytest.raises(ValueError):
        DirectBaseline(
            state=DirectBaseline.State.UNKNOWN,
            direct_role=None,
            source=None,
            observed_at=_aware(-1),
            evidence_ref=None,
            reason=None,
        )


def test_baseline_known_states_require_source_and_evidence():
    with pytest.raises(ValueError):
        DirectBaseline(
            state=DirectBaseline.State.ABSENT,
            direct_role=None,
            source=None,
            observed_at=_aware(-1),
            evidence_ref=None,
        )


def test_baseline_rejects_naive_observed_at():
    with pytest.raises(ValueError):
        DirectBaseline(
            state=DirectBaseline.State.ABSENT,
            direct_role=None,
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
            evidence_ref="e",
        )


def test_baseline_admin_import_is_a_valid_source():
    # Spec section 6: "an independently verified administrative baseline
    # import is acceptable, with provenance".
    baseline = DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role="write",
        source=DirectBaseline.Source.ADMIN_IMPORT,
        observed_at=_aware(-1),
        evidence_ref="evidence://admin-import/2026-09-05",
    )
    assert baseline.source is DirectBaseline.Source.ADMIN_IMPORT


def test_baseline_present_rejects_unknown_role():
    # PRESENT requires a role from ROLE_ORDER -- "owner" is a real GitHub
    # collaborator role_name but not one of the five direct roles this
    # feature manages.
    with pytest.raises(ValueError, match="direct_role"):
        DirectBaseline(
            state=DirectBaseline.State.PRESENT,
            direct_role="owner",
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=_aware(-1),
            evidence_ref="e",
        )


def test_baseline_unknown_rejects_empty_reason():
    # Falsy check, not just `is None` -- consistent with
    # VerifiedGitHubIdentity's convention. An empty-string reason is exactly
    # as uninformative as no reason at all.
    with pytest.raises(ValueError, match="reason"):
        DirectBaseline(
            state=DirectBaseline.State.UNKNOWN,
            direct_role=None,
            source=None,
            observed_at=_aware(-1),
            evidence_ref=None,
            reason="",
        )


def test_baseline_known_state_rejects_empty_evidence_ref():
    with pytest.raises(ValueError, match="evidence_ref"):
        DirectBaseline(
            state=DirectBaseline.State.ABSENT,
            direct_role=None,
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=_aware(-1),
            evidence_ref="",
        )


# ---------------------------------------------------------------------------
# DirectBaseline.direct_role -- THE read-side collapse fix (Important 1)
# ---------------------------------------------------------------------------


def test_unknown_baseline_direct_role_raises_baseline_unresolved():
    """The read-side twin of the central invariant: a plausible consumer
    (`if baseline.direct_role is None: remove_direct_collaborator()`) must
    NOT be able to read an UNKNOWN baseline's direct_role as None and
    mistake it for a known absence. Reading .direct_role on UNKNOWN must
    raise, not silently return None."""
    with pytest.raises(ValueError, match="baseline_unresolved"):
        _ = _unknown_baseline().direct_role


def test_absent_baseline_direct_role_is_none():
    # Only a genuinely KNOWN absence may present direct_role=None.
    assert _absent_baseline().direct_role is None


def test_present_baseline_direct_role_returns_role():
    assert _present_baseline("write").direct_role == "write"


def test_unknown_baseline_repr_does_not_raise():
    # Regression guard: a naive fix (a post-hoc property shadowing a
    # same-named dataclass field) makes the generated __repr__ (and asdict,
    # and any logging call) raise on an UNKNOWN baseline, since those all
    # read the attribute by its field name. repr() must stay safe.
    repr(_unknown_baseline())


def test_unknown_baseline_still_reports_known_false():
    # The property must not disturb .known -- desired_direct_role's guard
    # reads .known, never .direct_role, and must keep working unmodified.
    assert _unknown_baseline().known is False


# ---------------------------------------------------------------------------
# ManagedGrant / Operation / ExecutionAuthorization -- timezone-aware
# deadlines and invalid control combinations
# ---------------------------------------------------------------------------


def test_managed_grant_rejects_naive_expires_at():
    with pytest.raises(ValueError):
        ManagedGrant(
            grant_id="g1",
            role="write",
            granted_at=_aware(-1),
            expires_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
            revoked=False,
        )


def test_managed_grant_rejects_naive_granted_at():
    with pytest.raises(ValueError):
        ManagedGrant(
            grant_id="g1",
            role="write",
            granted_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
            expires_at=_aware(1),
            revoked=False,
        )


def test_managed_grant_rejects_unknown_role():
    with pytest.raises(ValueError):
        ManagedGrant(grant_id="g1", role="owner", granted_at=_aware(-1), expires_at=_aware(1), revoked=False)


def _make_operation(state, outcome, *, manual_review=False, updated_at=None):
    return Operation(
        operation_id="op-1",
        entitlement_key="org-1/repo-1/gh-user-1",
        state=state,
        outcome=outcome,
        manual_review=manual_review,
        lease_owner=None,
        lease_expires_at=None,
        updated_at=updated_at or _aware(0),
    )


#: The full (state, outcome) legality table this task's Critical-1 fix
#: introduces. Built independently of the implementation's own table so a
#: FAILED-sized hole (or its opposite: a state made too strict) shows up as
#: a mismatch rather than the test importing the same bug it's meant to
#: catch.
#:
#: - REQUESTED / PENDING_APPROVAL / AUTHORIZED / DENIED: no provider call
#:   could have happened yet (or, for DENIED, ever) -- NOT_ATTEMPTED only.
#: - GRANT_PENDING / REVOCATION_PENDING: the only states where ambiguity is
#:   allowed to live -- any of the four outcomes.
#: - ACTIVE / EXPIRED / REVOKED: assert a CONFIRMED provider mutation --
#:   OBSERVED_SUCCESS only.
#: - FAILED: definitively failed, reachable either pre-call (e.g.
#:   baseline_unresolved -- NOT_ATTEMPTED) or via a confirmed rejection
#:   (DEFINITE_REJECTION) -- but NEVER via UNKNOWN or OBSERVED_SUCCESS ("a
#:   worker whose grant call times out can mark the operation terminally
#:   FAILED" is exactly the hole this table closes).
_ALLOWED_OUTCOMES = {
    OperationLifecycleState.REQUESTED: {ProviderOutcome.NOT_ATTEMPTED},
    OperationLifecycleState.PENDING_APPROVAL: {ProviderOutcome.NOT_ATTEMPTED},
    OperationLifecycleState.AUTHORIZED: {ProviderOutcome.NOT_ATTEMPTED},
    OperationLifecycleState.GRANT_PENDING: {
        ProviderOutcome.NOT_ATTEMPTED,
        ProviderOutcome.UNKNOWN,
        ProviderOutcome.OBSERVED_SUCCESS,
        ProviderOutcome.DEFINITE_REJECTION,
    },
    OperationLifecycleState.ACTIVE: {ProviderOutcome.OBSERVED_SUCCESS},
    OperationLifecycleState.REVOCATION_PENDING: {
        ProviderOutcome.NOT_ATTEMPTED,
        ProviderOutcome.UNKNOWN,
        ProviderOutcome.OBSERVED_SUCCESS,
        ProviderOutcome.DEFINITE_REJECTION,
    },
    OperationLifecycleState.EXPIRED: {ProviderOutcome.OBSERVED_SUCCESS},
    OperationLifecycleState.REVOKED: {ProviderOutcome.OBSERVED_SUCCESS},
    OperationLifecycleState.DENIED: {ProviderOutcome.NOT_ATTEMPTED},
    OperationLifecycleState.FAILED: {ProviderOutcome.NOT_ATTEMPTED, ProviderOutcome.DEFINITE_REJECTION},
}

_ALL_STATE_OUTCOME_PAIRS = [(state, outcome) for state in OperationLifecycleState for outcome in ProviderOutcome]


@pytest.mark.parametrize("state,outcome", _ALL_STATE_OUTCOME_PAIRS)
def test_operation_state_outcome_legality_full_cross_product(state, outcome):
    """The full 10 (states) x 4 (outcomes) cross-product, asserting
    construct-iff-allowed against an independently authored table. This is
    the only test shape that cannot have a FAILED-sized hole again: every
    state is exercised against every outcome, not just the three the
    original tests happened to parametrize (ACTIVE/EXPIRED/REVOKED)."""
    should_succeed = outcome in _ALLOWED_OUTCOMES[state]
    if should_succeed:
        op = _make_operation(state, outcome)
        assert op.state is state
        assert op.outcome is outcome
    else:
        with pytest.raises(ValueError, match="outcome"):
            _make_operation(state, outcome)


def test_operation_manual_review_cannot_coexist_with_any_terminal_state():
    """manual_review is a flagged unresolved condition -- never true
    alongside ANY terminal state (design section 6), not just
    expired/revoked. Terminal means resolved; a "definitively failed" or
    "denied" operation flagged manual_review is a contradiction -- if it
    still needs review, it isn't definitively anything yet."""
    for state in (
        OperationLifecycleState.EXPIRED,
        OperationLifecycleState.REVOKED,
        OperationLifecycleState.DENIED,
        OperationLifecycleState.FAILED,
    ):
        outcome = next(iter(_ALLOWED_OUTCOMES[state]))
        with pytest.raises(ValueError, match="manual_review"):
            _make_operation(state, outcome, manual_review=True)


def test_operation_denied_constructs_with_not_attempted():
    # No provider call ever happens for a policy denial.
    op = _make_operation(OperationLifecycleState.DENIED, ProviderOutcome.NOT_ATTEMPTED)
    assert op.state is OperationLifecycleState.DENIED


def test_operation_failed_constructs_pre_call_with_not_attempted():
    # e.g. baseline_unresolved -- FAILED reached before any provider call.
    op = _make_operation(OperationLifecycleState.FAILED, ProviderOutcome.NOT_ATTEMPTED)
    assert op.state is OperationLifecycleState.FAILED


def test_operation_failed_constructs_with_definite_rejection():
    op = _make_operation(OperationLifecycleState.FAILED, ProviderOutcome.DEFINITE_REJECTION)
    assert op.state is OperationLifecycleState.FAILED


def test_operation_failed_with_unknown_outcome_is_rejected():
    """THE Critical-1 regression test: a worker whose grant call times out
    (UNKNOWN) must NOT be able to mark the operation terminally FAILED --
    that would be a permanent-access path (design section 6: "A local lease
    alone is not proof that a timed-out network operation stopped'')."""
    with pytest.raises(ValueError, match="outcome"):
        _make_operation(OperationLifecycleState.FAILED, ProviderOutcome.UNKNOWN)


def test_operation_unknown_outcome_allowed_while_pending():
    # Unknown provider outcomes remain pending -- this must NOT raise.
    op = _make_operation(OperationLifecycleState.GRANT_PENDING, ProviderOutcome.UNKNOWN)
    assert op.state is OperationLifecycleState.GRANT_PENDING


def test_operation_rejects_naive_updated_at():
    with pytest.raises(ValueError, match="updated_at"):
        _make_operation(
            OperationLifecycleState.REQUESTED,
            ProviderOutcome.NOT_ATTEMPTED,
            updated_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
        )


def test_operation_rejects_naive_lease_expires_at():
    with pytest.raises(ValueError, match="lease_expires_at"):
        Operation(
            operation_id="op-1",
            entitlement_key="org-1/repo-1/gh-user-1",
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            manual_review=False,
            lease_owner="worker-1",
            lease_expires_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
            updated_at=_aware(0),
        )


def test_execution_authorization_rejects_naive_expires_at():
    with pytest.raises(ValueError):
        ExecutionAuthorization(
            schema_version=1,
            audience="github-jit-grant",
            action="grant",
            request_id="req-1",
            organization_id="org-1",
            installation_id="install-1",
            repository_id="repo-1",
            user_id="gh-user-1",
            role="write",
            approved_duration_hours=4,
            policy_version="v1",
            operation_generation=1,
            nonce="nonce-1",
            issued_at=_aware(0),
            expires_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
        )


def test_execution_authorization_rejects_naive_issued_at():
    # Per-field, not just expires_at -- issued_at is validated independently.
    with pytest.raises(ValueError, match="issued_at"):
        ExecutionAuthorization(
            schema_version=1,
            audience="github-jit-grant",
            action="grant",
            request_id="req-1",
            organization_id="org-1",
            installation_id="install-1",
            repository_id="repo-1",
            user_id="gh-user-1",
            role="write",
            approved_duration_hours=4,
            policy_version="v1",
            operation_generation=1,
            nonce="nonce-1",
            issued_at=datetime.now(),  # noqa: DTZ005 -- deliberately naive
            expires_at=_aware(0.02),
        )


def test_execution_authorization_rejects_unknown_role():
    with pytest.raises(ValueError):
        ExecutionAuthorization(
            schema_version=1,
            audience="github-jit-grant",
            action="grant",
            request_id="req-1",
            organization_id="org-1",
            installation_id="install-1",
            repository_id="repo-1",
            user_id="gh-user-1",
            role="owner",
            approved_duration_hours=4,
            policy_version="v1",
            operation_generation=1,
            nonce="nonce-1",
            issued_at=_aware(0),
            expires_at=_aware(0.02),
        )


def test_execution_authorization_rejects_expires_before_issued():
    with pytest.raises(ValueError):
        ExecutionAuthorization(
            schema_version=1,
            audience="github-jit-grant",
            action="grant",
            request_id="req-1",
            organization_id="org-1",
            installation_id="install-1",
            repository_id="repo-1",
            user_id="gh-user-1",
            role="write",
            approved_duration_hours=4,
            policy_version="v1",
            operation_generation=1,
            nonce="nonce-1",
            issued_at=_aware(0),
            expires_at=_aware(-0.02),
        )


def test_frozen_dataclasses_are_immutable():
    identity = _identity()
    with pytest.raises(dataclasses.FrozenInstanceError):
        identity.actor_id = "someone-else"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# dataclasses.replace() on DirectBaseline -- carried Task 3 finding.
#
# `@dataclass(frozen=True, init=False)` suppresses __init__ GENERATION but
# leaves every field's `init` flag True, so dataclasses.replace() rebuilds the
# instance by passing EVERY field under its own field name -- `_direct_role=`,
# not the public `direct_role=` keyword the hand-written __init__ declared.
# Before the fix that made replace() raise TypeError for ANY field, including
# fields having nothing to do with the role (the third case below), which
# Task 4 hits the moment it reconstructs a stored baseline.
# ---------------------------------------------------------------------------


def test_replace_accepts_the_private_field_name():
    """The name replace() itself passes. Must round-trip, not TypeError."""
    replaced = dataclasses.replace(_present_baseline("admin"), _direct_role="read")

    assert replaced.direct_role == "read"
    assert replaced.state is DirectBaseline.State.PRESENT


def test_replace_accepts_the_public_constructor_keyword():
    """`direct_role=` is the public constructor keyword, so a caller writing
    the obvious thing must work too -- and must WIN over the copied-forward
    `_direct_role` value replace() supplies from the source instance."""
    replaced = dataclasses.replace(_present_baseline("admin"), direct_role="read")

    assert replaced.direct_role == "read"


def test_replace_of_an_unrelated_field_leaves_the_role_untouched():
    """The sharpest case: before the fix, replacing evidence_ref -- a field
    with no relationship to the role at all -- raised TypeError, because
    replace() still passed the copied `_direct_role=` through."""
    replaced = dataclasses.replace(_present_baseline("maintain"), evidence_ref="evidence://github/import")

    assert replaced.direct_role == "maintain"
    assert replaced.evidence_ref == "evidence://github/import"


def test_the_public_keyword_wins_over_the_private_alias():
    """replace() ALWAYS copies the source's `_direct_role` forward, so
    `replace(b, direct_role="read")` reaches __init__ with BOTH spellings
    present. The explicit public keyword must win -- otherwise the public
    spelling is unusable through replace(), which is the defect being fixed.
    Asserted directly on the constructor so the precedence is pinned
    independently of replace()'s internals."""
    baseline = DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role="read",
        _direct_role="admin",
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=_aware(-1),
        evidence_ref="evidence://github/collaborators",
    )

    assert baseline.direct_role == "read"


def test_construction_without_either_spelling_fails():
    """The sentinel must not silently default a missing role to None -- that
    would let a PRESENT baseline be built with no role at all if _validate
    were ever relaxed, and it hides a caller bug either way."""
    with pytest.raises(TypeError, match="missing required keyword argument 'direct_role'"):
        DirectBaseline(
            state=DirectBaseline.State.ABSENT,
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=_aware(-1),
            evidence_ref="evidence://github/collaborators",
        )


def test_replace_preserves_the_unknown_read_side_invariant():
    """Replacing an UNKNOWN baseline's reason must not quietly promote it to
    a known state: reading .direct_role on the result must STILL raise."""
    replaced = dataclasses.replace(_unknown_baseline(), reason="rate_limited")

    assert replaced.state is DirectBaseline.State.UNKNOWN
    assert replaced.known is False
    with pytest.raises(ValueError, match="baseline_unresolved"):
        _ = replaced.direct_role


def test_replace_preserves_the_absent_read_side_invariant():
    """ABSENT stays a KNOWN absence across replace(): direct_role is None and
    does not raise -- the other half of the tri-state that must not collapse."""
    replaced = dataclasses.replace(_absent_baseline(), evidence_ref="evidence://github/import")

    assert replaced.known is True
    assert replaced.direct_role is None


def test_replace_still_enforces_construction_validation():
    """replace() goes through __init__, so _validate must still run -- an
    ABSENT baseline cannot be given a role by the back door."""
    with pytest.raises(ValueError, match="must be None when state is 'absent'"):
        dataclasses.replace(_absent_baseline(), direct_role="admin")
