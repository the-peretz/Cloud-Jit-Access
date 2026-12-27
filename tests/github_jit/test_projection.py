"""The authority -> public-screen projection (Task 21).

THE ONE THING THIS FILE EXISTS TO PREVENT: a GitHub grant that is not
established as live rendering, in an existing screen, as if it were.

Two distinct ways that happens, and both are tested here rather than
assumed:

1. **Pending verification shown as active.** ``GRANT_PENDING`` means a
   provider call is (or was) in flight; ``ACTIVE`` means a mutation was
   CONFIRMED (``_ALLOWED_OUTCOMES`` in ``src/github_jit/models.py`` permits
   only ``OBSERVED_SUCCESS`` for ACTIVE, precisely so this distinction is
   structural). The existing web/Slack screens speak the AWS vocabulary
   ("granted" = you have access). Mapping GRANT_PENDING onto "granted"
   would tell a requester their access is live while the GitHub call may
   still be in flight or may have failed.

2. **UNKNOWN baseline flattened to "no access".** ``DirectBaseline`` is
   deliberately tri-state and ``.direct_role`` RAISES on UNKNOWN. A
   projection that renders a boolean must not turn that raise into a quiet
   ``False``.

Every mapping here is a TOTAL function over the authority's own enums --
``project_status`` does a no-default dict lookup, so a lifecycle state added
by a later task fails loudly at import rather than silently rendering as
whatever the ``.get()`` default happened to be. That is the same technique
``models._ALLOWED_OUTCOMES`` uses and for the same reason.
"""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta

import pytest
from src.github_jit.models import (
    DirectBaseline,
    OperationLifecycleState,
    ProviderOutcome,
)
from src.github_jit.projection import (
    ACTIVE_PUBLIC_STATUSES,
    GitHubAccessProjection,
    baseline_display,
    project_status,
    projection_from_operation,
)

NOW = datetime(2026, 9, 8, 12, 0, tzinfo=UTC)


def _baseline(state, role=None):
    """UNKNOWN requires a ``reason`` (models.DirectBaseline.__post_init__):
    the model refuses an unresolved baseline that cannot say WHY, so the
    helper supplies one only on that branch rather than passing a
    meaningless reason on the two resolved ones."""
    extra = {"reason": "collaborator_read_failed"} if state is DirectBaseline.State.UNKNOWN else {}
    return DirectBaseline(
        state=state,
        direct_role=role,
        source="collaborator_permission_api",
        observed_at=NOW,
        evidence_ref="ev-1",
        **extra,
    )


class TestStatusProjectionIsTotal:
    """A no-default lookup over the authority's own enum."""

    def test_every_lifecycle_state_projects(self):
        for state in OperationLifecycleState:
            assert isinstance(project_status(state), str)

    def test_an_unmapped_value_raises_rather_than_defaulting(self):
        with pytest.raises(KeyError):
            project_status("grant_pending")  # the STRING, not the enum member


class TestPendingVerificationIsNotActive:
    """Design section 6: 'unknown provider outcomes remain pending'."""

    def test_grant_pending_does_not_project_to_an_active_status(self):
        assert project_status(OperationLifecycleState.GRANT_PENDING) not in ACTIVE_PUBLIC_STATUSES

    def test_authorized_does_not_project_to_an_active_status(self):
        assert project_status(OperationLifecycleState.AUTHORIZED) not in ACTIVE_PUBLIC_STATUSES

    def test_revocation_pending_does_not_project_to_an_active_status(self):
        """Cleanup in flight is not access that has ended, but it is also not
        a healthy live grant a screen should offer to revoke again."""
        assert project_status(OperationLifecycleState.REVOCATION_PENDING) not in ACTIVE_PUBLIC_STATUSES

    def test_only_active_projects_to_an_active_status(self):
        active_states = {state for state in OperationLifecycleState if project_status(state) in ACTIVE_PUBLIC_STATUSES}
        assert active_states == {OperationLifecycleState.ACTIVE}


class TestTheProjectionCarriesTheAuthoritysOwnFacts:
    def test_an_active_operation_projects_as_active_and_verified(self):
        projection = projection_from_operation(
            entitlement_key="O_1/R_1/U_1",
            state=OperationLifecycleState.ACTIVE,
            outcome=ProviderOutcome.OBSERVED_SUCCESS,
            manual_review=False,
            repository_id="R_1",
            role="write",
            expires_at=NOW + timedelta(hours=4),
        )
        assert projection.status in ACTIVE_PUBLIC_STATUSES
        assert projection.verified is True
        assert projection.provider == "github"
        assert projection.account_id == "R_1"

    def test_a_grant_pending_operation_is_not_verified(self):
        projection = projection_from_operation(
            entitlement_key="O_1/R_1/U_1",
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            manual_review=False,
            repository_id="R_1",
            role="write",
            expires_at=NOW + timedelta(hours=4),
        )
        assert projection.verified is False
        assert projection.status not in ACTIVE_PUBLIC_STATUSES

    def test_manual_review_is_surfaced_and_never_reads_as_expired(self):
        """'manual_review is a flagged unresolved condition, never successful
        expiry' (design section 6). A screen that showed it as expired would
        tell an operator the cleanup succeeded."""
        projection = projection_from_operation(
            entitlement_key="O_1/R_1/U_1",
            state=OperationLifecycleState.REVOCATION_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            manual_review=True,
            repository_id="R_1",
            role="admin",
            expires_at=NOW,
        )
        assert projection.manual_review is True
        assert projection.status != "expired"

    def test_the_projection_is_frozen(self):
        projection = projection_from_operation(
            entitlement_key="O_1/R_1/U_1",
            state=OperationLifecycleState.ACTIVE,
            outcome=ProviderOutcome.OBSERVED_SUCCESS,
            manual_review=False,
            repository_id="R_1",
            role="read",
            expires_at=NOW,
        )
        with pytest.raises(dataclasses.FrozenInstanceError):
            projection.status = "expired"  # type: ignore[misc]


class TestVerifiedRequiresBOTHConJUNCTS:
    """``verified`` is property 6's security-bearing field, and its two
    conjuncts are pinned INDEPENDENTLY here -- one variable at a time.

    The two tests in the class above move ``state`` and ``outcome``
    TOGETHER (ACTIVE+OBSERVED_SUCCESS, then GRANT_PENDING+UNKNOWN), so
    ``state`` alone explains both results and the ``outcome`` half is never
    exercised. Mutating the implementation to ``verified=(state is ACTIVE)``
    survives every one of them. That is the gap this class closes.
    """

    def _verified(self, state, outcome):
        return projection_from_operation(
            entitlement_key="O_1/R_1/U_1",
            state=state,
            outcome=outcome,
            manual_review=False,
            repository_id="R_1",
            role="write",
            expires_at=NOW + timedelta(hours=4),
        ).verified

    def test_active_with_an_UNKNOWN_outcome_is_NOT_verified(self):
        """THE OUTCOME CONJUNCT. ``state`` is held at ACTIVE -- the value
        that makes the mutant pass -- and only ``outcome`` varies, so this
        can fail for exactly one reason."""
        assert self._verified(OperationLifecycleState.ACTIVE, ProviderOutcome.UNKNOWN) is False

    def test_active_with_a_NOT_ATTEMPTED_outcome_is_NOT_verified(self):
        assert self._verified(OperationLifecycleState.ACTIVE, ProviderOutcome.NOT_ATTEMPTED) is False

    def test_active_with_a_DEFINITE_REJECTION_outcome_is_NOT_verified(self):
        """The worst case: GitHub said no, and the row still claims ACTIVE."""
        assert self._verified(OperationLifecycleState.ACTIVE, ProviderOutcome.DEFINITE_REJECTION) is False

    def test_ONLY_observed_success_verifies_an_active_state(self):
        """Exhaustive over the outcome enum with ``state`` pinned -- so a
        future fifth ProviderOutcome cannot be admitted by accident."""
        verifying = {outcome for outcome in ProviderOutcome if self._verified(OperationLifecycleState.ACTIVE, outcome)}
        assert verifying == {ProviderOutcome.OBSERVED_SUCCESS}

    def test_ONLY_the_active_state_verifies_an_observed_success(self):
        """THE STATE CONJUNCT, varied the other way: ``outcome`` is held at
        OBSERVED_SUCCESS and every state is tried. Kills the mirror mutant,
        ``verified=(outcome is OBSERVED_SUCCESS)``, which the tests above
        would all pass."""
        verifying = {
            state for state in OperationLifecycleState if self._verified(state, ProviderOutcome.OBSERVED_SUCCESS)
        }
        assert verifying == {OperationLifecycleState.ACTIVE}

    def test_the_one_combination_that_DOES_verify_still_does(self):
        """The equivalent-mutant control: ``verified = False`` outright would
        pass every test above."""
        assert self._verified(OperationLifecycleState.ACTIVE, ProviderOutcome.OBSERVED_SUCCESS) is True


class TestBaselineDisplayKeepsTheTriState:
    def test_present_reports_the_role(self):
        display = baseline_display(_baseline(DirectBaseline.State.PRESENT, "read"))
        assert display.known is True
        assert display.direct_role == "read"

    def test_absent_reports_a_known_absence(self):
        display = baseline_display(_baseline(DirectBaseline.State.ABSENT))
        assert display.known is True
        assert display.direct_role is None

    def test_unknown_is_not_rendered_as_no_access(self):
        """THE COLLAPSE THIS FILE EXISTS FOR. ``known`` must be False and the
        role must NOT read as a known absence -- an UNKNOWN baseline
        rendering identically to ABSENT is exactly the bug the tri-state
        model was built to make impossible."""
        display = baseline_display(_baseline(DirectBaseline.State.UNKNOWN))
        assert display.known is False
        assert display.label == "unknown"

    def test_unknown_and_absent_do_not_render_identically(self):
        """Asserts the two are DISTINGUISHABLE, not merely that each has the
        value we expect: a future refactor that made both produce
        ``known=False, direct_role=None`` would pass the two tests above's
        ``direct_role`` half and still have reintroduced the collapse."""
        assert baseline_display(_baseline(DirectBaseline.State.UNKNOWN)) != baseline_display(
            _baseline(DirectBaseline.State.ABSENT)
        )

    def test_reading_an_unknown_baseline_never_raises_out_of_the_projection(self):
        """``.direct_role`` raises ``baseline_unresolved`` on UNKNOWN. The
        projection must CHECK ``.known`` first rather than letting that
        escape into a screen render as a 500."""
        display = baseline_display(_baseline(DirectBaseline.State.UNKNOWN))
        assert display.direct_role is None  # reached without raising


class TestTheProjectionIsReadOnlyEvidence:
    def test_the_module_performs_no_writes(self):
        """A projection module that could write would be a second door into
        authority state. Pinned by source inspection: the projection is pure
        and imports no store."""
        import inspect

        from src.github_jit import projection

        source = inspect.getsource(projection)
        for forbidden in ("put_item", "update_item", "delete_item", "boto3", "AuthorityStore", "EntitlementStore"):
            assert forbidden not in source, f"projection must not reference {forbidden}"


class TestProjectionsAreNotConstructedFromPublicRows:
    def test_a_projection_cannot_be_built_from_an_access_request_row(self):
        """``GitHubAccessProjection`` takes authority-owned enums, not a
        public ``AccessRequest``. Passing a public row's free-string status
        must be refused rather than trusted."""
        with pytest.raises(KeyError, match="OperationLifecycleState"):
            projection_from_operation(
                entitlement_key="O_1/R_1/U_1",
                state="granted",  # a PUBLIC status string, not an authority enum
                outcome=ProviderOutcome.OBSERVED_SUCCESS,
                manual_review=False,
                repository_id="R_1",
                role="write",
                expires_at=NOW,
            )

    def test_the_dataclass_is_exported_for_typing(self):
        assert GitHubAccessProjection is not None
