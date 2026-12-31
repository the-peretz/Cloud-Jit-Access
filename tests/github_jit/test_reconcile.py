"""TASK 19. Concurrent and ambiguous provider writes.

WHAT THIS FILE IS ABOUT, stated once so no test below has to re-argue it:

    GITHUB OFFERS NO COMPARE-AND-SET. A DynamoDB generation fences our own
    writers against each other; it fences NOTHING against GitHub. A worker
    that times out mid-PUT has issued a mutation whose fate is not knowable
    locally, and no finite quarantine can prove that mutation will never
    land. The invariant this task builds is therefore DURABLE CONTINUED
    CONVERGENCE AND ALERTING -- the system keeps re-reading and re-driving
    cleanup until observed state matches desired state, and pages an
    operator while it is unresolved. It is NOT instantaneous exactly-once
    GitHub writes, and no test here claims that stronger property.

THE THREE-PASS SHAPE the sweep implements, and why each pass is separate:

  * a LIVE lease means a predecessor may still be executing. Successors
    OBSERVE -- no write of any kind, because the write itself is the hazard
    (``_pending`` strips a live lease and thereby CAUSES the double
    execution the nonce exists to prevent -- Task 18's finding).
  * a DEAD lease on an in-flight operation means the holder is gone and its
    call outcome is unknown. The sweep hands the operation to the revoke
    lane and RE-LEASES it for the quarantine window. The lease due-row IS
    the quarantine clock; there is no second timer.
  * once the quarantine lease is itself dead, the hand-off is enqueued, and
    re-enqueued on every later pass until the operation reaches a terminal
    state. That repetition is the "continued convergence" above.

TESTS DRIVE REAL PATHS. Where a fixed state is needed, it is produced by
running the production code that produces it (a timing-out ``execute_grant``,
a real ``reserve_expiry``), never by writing the row the test wants to see.
Assertions about state NOT changing read at the RAW item level, because a
stripped lease and an absent lease both deserialize to ``None`` -- the exact
trap that let Task 18's "row unchanged" assertion pass against broken code.
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from src.github_jit.entitlement_store import (
    DueKind,
    EntitlementFrozen,
    EntitlementStore,
    ExpiredWorkUndrained,
    StaleGeneration,
)
from src.github_jit.models import (
    DirectBaseline,
    ManagedGrant,
    OperationLifecycleState,
    ProviderOutcome,
)

# REUSED, NOT REBUILT. ``test_grant.py``'s harness already wires the real
# stores, signer, verifier, catalog and scheduler against moto, and its
# ``_run`` drives the REAL ``execute_grant`` entry point. A second harness
# here would be a second definition of "what production looks like", free to
# drift from the one the grant tests actually pin.
from tests.github_jit.test_grant import (
    GH_LOGIN as _LOGIN,
)
from tests.github_jit.test_grant import (
    GH_USER_ID as _USER,
)
from tests.github_jit.test_grant import (
    ORG_ID as _ORG_ID,
    ORG_LOGIN as _ORG,
)
from tests.github_jit.test_grant import (
    REPO_NAME as _REPO,
)
from tests.github_jit.test_grant import (
    INTENT_ID,
    REPO_NAME,
    FakeLambda,
    RouteOpener,
    _baseline_absent,
    _collaborators_page,
    _direct_edge,
    _happy_routes,
    _json,
    _put_route,
    _repo_payload,
    _repo_route,
    _Response,
    _run,
    _saml_page,
    grant_id_for,
    harness,  # noqa: F401 -- a pytest fixture, used by injection
)

ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
KEY = "org-1/repo-1/gh-1"
NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)


def _aware(hours: float) -> datetime:
    return NOW + timedelta(hours=hours)


@pytest.fixture
def dynamodb():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=ENTITLEMENT_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        yield client


@pytest.fixture
def entitlements(dynamodb):
    return EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1", due_shard_count=4)


def _raw_operation(dynamodb, key: str = KEY) -> dict:
    """THE OPERATION ITEM AS DYNAMODB HOLDS IT -- attribute-value shapes, no
    deserialization.

    Load-bearing, not pedantry. ``read_operation_for_action`` maps BOTH an
    absent ``lease_owner`` and a REMOVEd one to ``None``, so an assertion
    that a live lease "was not stripped" passes through the reader even when
    the code under test stripped it. Only the raw item distinguishes them --
    the precise trap Task 18's review caught.
    """
    response = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": "OPERATION"}},
        ConsistentRead=True,
    )
    return response.get("Item", {})


def _absent_baseline() -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=_aware(-1),
        evidence_ref="evidence://github/permission-sources",
    )


def _grant_pending_with_lease(entitlements, *, lease_expires_at, now=NOW, grant_id="grant-1"):
    """An operation mid-grant, holding a worker lease -- produced through
    ``begin_operation``, the same call the grant worker makes."""
    return entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=grant_id,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner="worker-a",
        lease_expires_at=lease_expires_at,
    )


def _land_grant(entitlements, grant, *, generation, now=NOW):
    """Land a grant through the REAL path -- reserve expiry, prove delivery
    ready, then record. ``record_active_grant`` refuses unless durable
    expiry delivery is proven for exactly this deadline (Task 16), so there
    is no shortcut here that would still exercise the store's own
    conditions.
    """
    entitlements.reserve_expiry(
        KEY,
        grant_id=grant.grant_id,
        intent_id="intent-1",
        organization_id="org-1",
        granted_at=grant.granted_at,
        expires_at=grant.expires_at,
        authorization_generation=1,
        expected_generation=generation,
        now=now,
    )
    entitlements.mark_expiry_delivery_ready(
        KEY,
        grant_id=grant.grant_id,
        expires_at=grant.expires_at,
        schedule_name=f"github-expiry-intent-1-{grant.grant_id}",
        schedule_arn=(
            "arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/"
            f"github-expiry-intent-1-{grant.grant_id}"
        ),
        now=now,
    )
    entitlements.record_active_grant(KEY, grant, expected_generation=generation, now=now)


def _resolved_operation(entitlements, *, now=NOW, grant_id="grant-1"):
    """An entitlement whose previous operation has FINISHED -- the only
    situation in which admission is even reached.

    Load-bearing for the freeze tests below. While an operation is still
    in-flight, ``begin_operation`` refuses every new one on serialization
    grounds long before it looks at ``frozen``, so a freeze test built on an
    in-flight row would pass for entirely the wrong reason -- it would be
    pinning serialization, not the freeze. Driven to FAILED through
    ``advance_generation``, the real resolution path.
    """
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=grant_id,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner="worker-a",
        lease_expires_at=now + timedelta(hours=1),
    )
    return entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.DEFINITE_REJECTION,
        now=now,
    )


# ---------------------------------------------------------------------------
# 1. THE HAND-OFF: the store write that makes an abandoned grant revocable
# ---------------------------------------------------------------------------
#
# WHY A NEW STORE METHOD AND NOT advance_generation. ``execute_revoke``
# begins with ``begin_operation`` under the deterministic nonce
# ``revoke_operation_nonce(grant_id)``, and its RESUME path -- the only path
# that can adopt an operation somebody else opened -- is reachable ONLY when
# that nonce REPLAYS (``begun.created is False``). A hand-off that moved the
# state with ``advance_generation`` alone would leave no marker: the revoke
# worker's nonce would be new, ``begin_operation`` would see an in-flight
# state, and every delivery forever would be refused ``operation_in_flight``.
# The state change and the marker must land together or the hand-off is a
# message into a dead end.


def test_a_handed_off_operation_is_revocation_pending_and_carries_the_revoke_nonce(entitlements, dynamodb):
    """Both halves in ONE transaction. The nonce marker is what
    ``execute_revoke`` replays against, so a state change without it is
    unreachable work."""
    from src.github_jit.revoke import revoke_operation_nonce

    begun = _grant_pending_with_lease(entitlements, lease_expires_at=_aware(-1))

    handed = entitlements.hand_off_to_revocation(
        KEY,
        grant_id="grant-1",
        expected_generation=begun.operation.generation,
        now=NOW,
        quarantine_until=_aware(1),
        owner="reconcile:sweep-1",
    )

    assert handed.state is OperationLifecycleState.REVOCATION_PENDING
    # UNKNOWN, NOT NOT_ATTEMPTED. A grant worker that died mid-PUT made a
    # call whose effect is not established; recording NOT_ATTEMPTED would
    # claim an innocence a timed-out call has not earned.
    assert handed.outcome is ProviderOutcome.UNKNOWN
    assert handed.generation == begun.operation.generation + 1

    marker = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": f"NONCE#{revoke_operation_nonce('grant-1')}"}},
        ConsistentRead=True,
    )
    assert "Item" in marker, (
        "the hand-off wrote no revoke nonce marker: execute_revoke's begin_operation would see a NEW "
        "nonce against an in-flight state and refuse every delivery forever"
    )


def test_the_handed_off_operation_id_is_the_one_execute_revoke_derives(entitlements):
    """``execute_revoke`` passes ``operation_id=f"op_{nonce}"`` to
    ``begin_operation``. On the replay path the STORED operation is returned
    and its id is what every later fenced write names. A hand-off that left
    the grant's operation_id in place would have the resume path advancing an
    operation under a different id than the one it replayed."""
    from src.github_jit.revoke import revoke_operation_nonce

    begun = _grant_pending_with_lease(entitlements, lease_expires_at=_aware(-1))

    handed = entitlements.hand_off_to_revocation(
        KEY,
        grant_id="grant-1",
        expected_generation=begun.operation.generation,
        now=NOW,
        quarantine_until=_aware(1),
        owner="reconcile:sweep-1",
    )

    assert handed.operation_id == f"op_{revoke_operation_nonce('grant-1')}"


def test_a_hand_off_does_not_inherit_the_abandoned_operation_s_reason(entitlements):
    """Fix round 1 (Opus review, Important I1). The reused-row hazard Ruling
    P2 exists to prevent, at the ``hand_off_to_revocation`` layer this time:
    the abandoned GRANT operation may carry a ``resolution_reason`` from an
    earlier post-claim refusal on THIS SAME row (the operation row is reused,
    never re-created -- exactly the situation ``_start_next_operation``
    already had to clear it for). Left in place, it would misdescribe the
    hand-off's own eventual resolution rather than whatever refusal produced
    it originally."""
    begun = _grant_pending_with_lease(entitlements, lease_expires_at=_aware(-1))
    wrote = entitlements.record_refusal_reason(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        reason="invitation_created",
        now=NOW,
    )
    assert wrote is True
    assert entitlements.read_operation_for_action(KEY).resolution_reason == "invitation_created"

    handed = entitlements.hand_off_to_revocation(
        KEY,
        grant_id="grant-1",
        expected_generation=begun.operation.generation,
        now=NOW,
        quarantine_until=_aware(1),
        owner="reconcile:sweep-1",
    )

    assert handed.resolution_reason is None
    assert entitlements.read_operation_for_action(KEY).resolution_reason is None


def test_the_quarantine_window_is_the_lease_and_therefore_stays_in_the_due_index(entitlements):
    """THERE IS NO SECOND TIMER, and that is a correctness decision.

    ``advance_generation`` with no lease REMOVEs ``due_shard``/``due_at``/
    ``due_kind`` from the operation item. A quarantine recorded as a bare
    attribute would drop the row out of ``find_due(LEASE)`` and the sweep
    would never look at it again -- a permanently stuck operation that no
    sweep can see. Carrying the window AS the lease keeps the row in the
    index, and makes Task 18's ``lease_live``/``lease_dead`` predicates the
    quarantine test with no new vocabulary.
    """
    from src.github_jit.entitlement_store import DueKind

    begun = _grant_pending_with_lease(entitlements, lease_expires_at=_aware(-1))
    quarantine_until = _aware(1)

    entitlements.hand_off_to_revocation(
        KEY,
        grant_id="grant-1",
        expected_generation=begun.operation.generation,
        now=NOW,
        quarantine_until=quarantine_until,
        owner="reconcile:sweep-1",
    )

    # Not due while quarantined...
    assert entitlements.find_due(DueKind.LEASE, now=NOW) == []
    # ...and due once the window closes, which is what re-drives cleanup.
    due = entitlements.find_due(DueKind.LEASE, now=quarantine_until)
    assert [item.entitlement_key for item in due] == [KEY]


def test_a_hand_off_on_a_stale_generation_is_refused_by_dynamodb(entitlements):
    """Two sweeps racing the same abandoned operation: the loser is refused
    at the database, not in application code.

    The generation is made stale WITHOUT leaving GRANT_PENDING (a
    same-state ``advance_generation``), so this exercises the generation
    conjunct alone. The state conjunct has its own test below -- a single
    case that tripped both would pass even if one of them were deleted.
    """
    begun = _grant_pending_with_lease(entitlements, lease_expires_at=_aware(-1))
    moved = entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(-1),
    )
    assert moved.state is OperationLifecycleState.GRANT_PENDING

    with pytest.raises(StaleGeneration, match="expected generation"):
        entitlements.hand_off_to_revocation(
            KEY,
            grant_id="grant-1",
            expected_generation=begun.operation.generation,
            now=NOW,
            quarantine_until=_aware(1),
            owner="reconcile:sweep-2",
        )


def test_a_hand_off_is_refused_unless_the_operation_is_a_GRANT(entitlements):
    """THE STATE CONJUNCT, pinned separately from the generation one.

    An operation the ordinary expiry path already moved to
    REVOCATION_PENDING has its own nonce marker and its own live worker.
    Handing it off again would re-lease a cleanup that is already under way
    -- and would do so with a CURRENT generation, so the generation
    condition alone cannot catch it.
    """
    from src.github_jit.entitlement_store import InvalidOperationState

    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_revoke-grant-1",
        nonce="revoke-grant-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )

    with pytest.raises(InvalidOperationState, match="revocation_pending"):
        entitlements.hand_off_to_revocation(
            KEY,
            grant_id="grant-1",
            expected_generation=begun.operation.generation,
            now=NOW,
            quarantine_until=_aware(1),
            owner="reconcile:sweep-1",
        )


def test_a_revoked_overdue_grant_does_not_block_a_new_grant(entitlements):
    """THE OTHER CONJUNCT of the drain check. ``read_active_grants_for_action``
    returns REVOKED rows too, so a check that only compared deadlines would
    block every entitlement that had ever had a grant cleaned up -- which is
    every entitlement, permanently, after its first expiry."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    grant = ManagedGrant(grant_id="grant-1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    _land_grant(entitlements, grant, generation=begun.operation.generation)

    # Cleaned up through the real sequence: the operation enters
    # REVOCATION_PENDING (the only state a revocation lands from) and then
    # settles. The grant row survives, flagged revoked -- which is exactly
    # the row the drain check must learn to ignore.
    later = _aware(5)
    entitlements.begin_operation(
        KEY,
        operation_id="op_revoke-grant-1",
        nonce="revoke-grant-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=later,
        lease_owner="worker-r",
        lease_expires_at=later + timedelta(hours=1),
    )
    entitlements.revoke_grant(
        KEY,
        "grant-1",
        expected_generation=entitlements.read_operation_for_action(KEY).generation,
        now=later,
        resolve_to=OperationLifecycleState.EXPIRED,
    )
    assert [g.revoked for g in entitlements.read_active_grants_for_action(KEY)] == [True], (
        "the revoked grant row must still be present, or this test proves nothing about the conjunct"
    )

    admitted = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-2",
        nonce="grant-2",
        state=OperationLifecycleState.GRANT_PENDING,
        now=later,
        lease_owner="worker-b",
        lease_expires_at=later + timedelta(hours=1),
    )
    assert admitted.operation.state is OperationLifecycleState.GRANT_PENDING


# ---------------------------------------------------------------------------
# 2. THE FREEZE: unexplained drift suspends NEW GRANTS ONLY
# ---------------------------------------------------------------------------


def test_a_frozen_entitlement_refuses_a_new_grant(entitlements):
    """Spec section 6: "Known unexpected direct-access changes suspend new
    grants for the entitlement and enter urgent manual reconciliation instead
    of clobbering another administrator's change." """
    resolved = _resolved_operation(entitlements)
    entitlements.freeze_entitlement(
        KEY,
        expected_generation=resolved.generation,
        now=NOW,
        reason="pre_write_state_drifted",
    )

    with pytest.raises(EntitlementFrozen, match="frozen"):
        entitlements.begin_operation(
            KEY,
            operation_id="op_grant-2",
            nonce="grant-2",
            state=OperationLifecycleState.GRANT_PENDING,
            now=NOW,
            lease_owner="worker-b",
            lease_expires_at=_aware(1),
        )


def test_a_frozen_entitlement_still_admits_a_REVOCATION(entitlements):
    """THE NEGATIVE CONJUNCT, and the whole reason the refusal is scoped to
    GRANT_PENDING. Freezing cleanup would strand exactly the access the
    freeze exists to worry about: an entitlement in urgent manual
    reconciliation whose managed grants can never be removed."""
    resolved = _resolved_operation(entitlements)
    entitlements.freeze_entitlement(
        KEY,
        expected_generation=resolved.generation,
        now=NOW,
        reason="pre_write_state_drifted",
    )

    resumed = entitlements.begin_operation(
        KEY,
        operation_id="op_revoke-1",
        nonce="revoke-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-b",
        lease_expires_at=_aware(1),
    )

    assert resumed.operation.state is OperationLifecycleState.REVOCATION_PENDING


def test_the_freeze_survives_the_NEXT_operation_on_that_entitlement(entitlements, dynamodb):
    """``_start_next_operation`` REUSES the operation row with an UPDATE
    whose SET/REMOVE lists do not name ``frozen``. If it clobbered it, the
    freeze would last exactly until the next operation -- i.e. until the very
    grant it exists to refuse.

    THE NEXT OPERATION IS ACTUALLY STARTED HERE. Reading the flag back
    immediately after setting it would assert nothing about survival; it
    would only prove the write landed, which is a different (and much
    weaker) claim.
    """
    resolved = _resolved_operation(entitlements)
    entitlements.freeze_entitlement(
        KEY,
        expected_generation=resolved.generation,
        now=NOW,
        reason="pre_write_state_drifted",
    )
    assert entitlements.read_operation_for_action(KEY).frozen is True

    # A REVOCATION is admitted (the freeze gates grants only) and so runs
    # _start_next_operation over the very row holding the flag.
    entitlements.begin_operation(
        KEY,
        operation_id="op_revoke-1",
        nonce="revoke-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-b",
        lease_expires_at=_aware(1),
    )

    assert entitlements.read_operation_for_action(KEY).frozen is True, (
        "starting the next operation cleared the freeze: the entitlement would admit the "
        "very grant the freeze exists to refuse"
    )
    assert _raw_operation(dynamodb)["frozen"] == {"BOOL": True}


def test_freezing_a_RESOLVED_operation_does_not_flag_it_for_review(entitlements):
    """``Operation.__post_init__`` refuses ``manual_review`` alongside any
    terminal state -- "terminal means resolved". A freeze is routinely
    recorded against a finished operation (a sweep finding an overdue grant
    under an EXPIRED one is the ordinary case), so a freeze that also set
    the review flag would persist a row the domain model CANNOT
    RECONSTRUCT, and every later reader would raise on it.

    ``freeze_entitlement`` writes with ``update_item`` and so never passes
    through ``_validate_transition`` -- which is precisely why this needs
    its own pin rather than trusting the store's usual guard.
    """
    resolved = _resolved_operation(entitlements)
    assert resolved.state in {
        OperationLifecycleState.FAILED,
        OperationLifecycleState.EXPIRED,
        OperationLifecycleState.REVOKED,
        OperationLifecycleState.DENIED,
    }, "this test is only meaningful against a terminal operation"

    entitlements.freeze_entitlement(
        KEY, expected_generation=resolved.generation, now=NOW, reason="pre_write_state_drifted"
    )

    operation = entitlements.read_operation_for_action(KEY)
    assert operation.frozen is True
    assert operation.manual_review is False, (
        "the freeze flagged a TERMINAL operation for review -- Operation.__post_init__ refuses that "
        "combination, so the row can no longer be reconstructed by any reader"
    )


# ---------------------------------------------------------------------------
# 3. DRAIN EXPIRED WORK BEFORE NEW GRANTS
# ---------------------------------------------------------------------------


def test_an_overdue_unrevoked_grant_blocks_a_new_grant_on_that_entitlement(entitlements):
    """The brief: "Drain expired work before new grants." An entitlement
    whose previous grant is past its deadline and still unrevoked has
    UNCLEANED managed access; stacking a second grant on top of it makes the
    restore target ambiguous and hides the overdue one behind a fresh
    deadline.

    The overdue state is built by LANDING A REAL GRANT and advancing the
    clock past it -- never by writing an expired row, which would be the
    "test injects what production omits" disease.
    """
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    grant = ManagedGrant(grant_id="grant-1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    _land_grant(entitlements, grant, generation=begun.operation.generation)

    # THE CLOCK MOVES; the row is untouched. This is exactly what a lost
    # expiry schedule looks like.
    later = _aware(5)

    with pytest.raises(ExpiredWorkUndrained, match="expired_work_undrained"):
        entitlements.begin_operation(
            KEY,
            operation_id="op_grant-2",
            nonce="grant-2",
            state=OperationLifecycleState.GRANT_PENDING,
            now=later,
            lease_owner="worker-b",
            lease_expires_at=later + timedelta(hours=1),
        )

    # AND THE CONJUNCT: before the deadline, the same call is admitted. An
    # unconditional refusal would pass the assertion above while breaking
    # every legitimate overlapping grant (spec section 8 requires overlaps).
    admitted = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-3",
        nonce="grant-3",
        state=OperationLifecycleState.GRANT_PENDING,
        now=_aware(1),
        lease_owner="worker-c",
        lease_expires_at=_aware(2),
    )
    assert admitted.operation.state is OperationLifecycleState.GRANT_PENDING


# ---------------------------------------------------------------------------
# 4. THE ACTIVE-CALL RECORD: what makes a dead lease INTERPRETABLE
# ---------------------------------------------------------------------------
#
# THE PROBLEM THIS SOLVES. A GRANT_PENDING operation with a dead lease is
# ambiguous between two situations that need OPPOSITE handling:
#
#   * the worker died BEFORE issuing the PUT -- nothing was mutated, so the
#     operation should simply fail. Handing it to the revoke lane would
#     manufacture cleanup for access that never existed.
#   * the worker died DURING the PUT -- a mutation is outstanding whose fate
#     is unknowable locally, so the operation MUST be quarantined and then
#     converged.
#
# Nothing in the row distinguished them: ``execute_grant`` left the outcome at
# NOT_ATTEMPTED in both cases, which by ``ProviderOutcome``'s own definition
# claims "no provider call has happened for this operation at all" -- an
# innocence a timed-out call has not earned. The fix is at the source: a
# fenced write immediately BEFORE the PUT records that a call is being
# issued, along with the grant id and role needed to converge it. That record
# is the brief's "active-call record", and it is why the sweep needs no
# second lookup to act.


class _Boom(Exception):
    """A transport failure. ``GitHubApiClient`` maps ANY exception out of the
    opener to ``CallOutcome.UNKNOWN``/``transport_failure`` -- the real shape
    of a timed-out PUT, produced by the real client code path rather than by
    stubbing an outcome."""


def _timing_out_put() -> "object":
    """The happy path in every respect EXCEPT that the PUT never answers."""
    opener = _happy_routes()
    opener.routes[_put_route()] = _Boom("connection timed out")
    return opener


def test_a_timed_out_grant_records_that_a_call_WAS_issued(harness):  # noqa: F811
    """THE ORDER IS THE POINT. The record must be durable BEFORE the PUT, or
    a worker that dies during the call leaves nothing behind saying one was
    made -- which is exactly the case that must never be read as innocent.

    Asserted on the RAW item: ``outcome`` deserializes fine either way, but
    the call attributes are what the sweep reads, and a reader that
    normalised them away would hide their absence.
    """
    key = harness.intent().entitlement_key()
    result = _run(harness, _timing_out_put())

    assert result.outcome == "pending"

    raw = _raw_operation(harness.entitlements._client, key)
    assert raw["state"] == {"S": "grant_pending"}
    assert raw["outcome"] == {"S": "unknown"}, (
        "a PUT was issued and its fate is unknown, but the operation still claims NOT_ATTEMPTED -- "
        "the sweep would fail it as never-attempted and leave the outstanding mutation live"
    )
    assert raw["call_grant_id"] == {"S": "g-" + harness.intent().intent_id}
    assert raw["call_role"] == {"S": "write"}


def test_the_call_record_is_written_BEFORE_the_put_is_issued(harness):  # noqa: F811
    """The conjunct that a "records unknown after a timeout" test cannot
    reach: if the fenced record itself fails, NO CALL MAY BE MADE. Writing
    the PUT first and the record afterwards would satisfy the test above
    while leaving the untraceable mutation this whole mechanism exists to
    prevent.

    The record is made to fail by moving the generation underneath it, which
    is the real concurrent-writer shape rather than a patched method.
    """
    from src.github_jit.entitlement_store import EntitlementStore

    opener = _happy_routes()

    real = EntitlementStore.record_call_in_flight
    calls = {"n": 0}

    def _steal_the_generation(self, entitlement_key, **kwargs):
        # A concurrent writer advances the operation between the claim and
        # this write, so the fenced update is refused by DynamoDB.
        calls["n"] += 1
        self.advance_generation(
            entitlement_key,
            operation_id=kwargs["operation_id"],
            expected_generation=kwargs["expected_generation"],
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=kwargs["now"],
            lease_owner="someone-else",
            lease_expires_at=kwargs["now"] + timedelta(hours=1),
        )
        return real(self, entitlement_key, **kwargs)

    EntitlementStore.record_call_in_flight = _steal_the_generation
    try:
        result = _run(harness, opener)
    finally:
        EntitlementStore.record_call_in_flight = real

    assert calls["n"] == 1, "the call record was never attempted"
    # REFUSED, not pending: no call was made, so nothing is outstanding. The
    # distinction matters downstream -- pending would tell the sweep to
    # quarantine and converge a mutation that provably never happened.
    assert result.outcome == "refused"
    assert result.reason == "call_record_failed"
    assert _put_route() not in opener.calls, (
        "the PUT was issued even though the active-call record was refused -- the mutation is now "
        "untraceable: no row anywhere says a call was made"
    )


# ---------------------------------------------------------------------------
# 5. ADOPTION: the hand-off records revocation intent over an uncertain grant
# ---------------------------------------------------------------------------
#
# Spec section 6: "Expiry arriving during create records revocation intent and
# removes any late grant once its outcome is resolved."
#
# THE GRANT# ROW *IS* THAT RECORD. Rather than teach the revoke lane a second
# entry shape for a grant that never landed, the hand-off SYNTHESISES the row
# an uncertain call may have created -- already past its deadline, so it is
# due immediately -- and ``execute_revoke`` then converges it through the
# path Task 18 already tests. Both real outcomes are handled by code that
# exists: if the late PUT landed, the pre-write read sees the granted role
# and the normal restore/delete runs; if it never landed, the pre-write read
# already equals the target and ``already_at_target`` settles it.
#
# The synthetic row is ALSO what makes "drain expired work before new grants"
# true for this case: it is unrevoked and past due, so _refuse_grant_admission
# blocks new grants on the entitlement until cleanup finishes.


def _handed_off_after_uncertain_call(entitlements, *, now=NOW, role="write", grant_id="g-intent-1"):
    """An abandoned mid-PUT grant, handed off. Built through the store's own
    calls -- begin, announce the call, then hand off -- so the row under test
    is the one production produces."""
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_nonce-1",
        nonce="nonce-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner="worker-a",
        lease_expires_at=now + timedelta(seconds=30),
    )
    announced = entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id=grant_id,
        role=role,
        now=now,
        lease_owner="worker-a",
        lease_expires_at=now + timedelta(seconds=30),
    )
    dead = now + timedelta(minutes=5)
    return dead, entitlements.hand_off_to_revocation(
        KEY,
        grant_id=grant_id,
        expected_generation=announced.generation,
        now=dead,
        quarantine_until=dead + timedelta(seconds=180),
        owner="reconcile:sweep-1",
        adopt_role=role,
    )


def test_the_hand_off_adopts_the_uncertain_grant_as_an_overdue_managed_grant(entitlements):
    """The synthesised row is what makes the ordinary revoke path able to
    converge a call whose effect nobody knows."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    dead, _ = _handed_off_after_uncertain_call(entitlements)

    grants = entitlements.read_active_grants_for_action(KEY)
    assert [g.grant_id for g in grants] == ["g-intent-1"]
    adopted = grants[0]
    assert adopted.role == "write"
    assert adopted.revoked is False
    # ALREADY PAST DUE -- the point of the adoption. A row dated in the
    # future would sit unrevoked and unswept until its original deadline,
    # leaving an unknown mutation live for the whole grant duration.
    assert adopted.expires_at <= dead


def test_the_adopted_grant_is_immediately_due_for_cleanup(entitlements):
    """It must be in the EXPIRY stream of the due index, or no sweep and no
    schedule will ever drive its cleanup."""
    from src.github_jit.entitlement_store import DueKind

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    dead, _ = _handed_off_after_uncertain_call(entitlements)

    due = entitlements.find_due(DueKind.EXPIRY, now=dead)
    assert [(item.entitlement_key, item.grant_id) for item in due] == [(KEY, "g-intent-1")]


def test_the_adopted_grant_blocks_new_grants_until_it_drains(entitlements):
    """ "Drain expired work before new grants" for the uncertain-call case,
    and it falls out of the adoption rather than needing its own rule."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    dead, _ = _handed_off_after_uncertain_call(entitlements)

    # Resolve the operation so admission is actually reached (an in-flight
    # operation is refused earlier, on serialization grounds).
    entitlements.advance_generation(
        KEY,
        operation_id="op_revoke-g-intent-1",
        expected_generation=entitlements.read_operation_for_action(KEY).generation,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.DEFINITE_REJECTION,
        now=dead,
    )

    with pytest.raises(ExpiredWorkUndrained):
        entitlements.begin_operation(
            KEY,
            operation_id="op_nonce-2",
            nonce="nonce-2",
            state=OperationLifecycleState.GRANT_PENDING,
            now=dead,
            lease_owner="worker-b",
            lease_expires_at=dead + timedelta(hours=1),
        )


# ---------------------------------------------------------------------------
# 6. THE SWEEP
# ---------------------------------------------------------------------------


class FakeQueue:
    """The revoke queue boundary. Records bodies so "what did the sweep ask
    for" is answered by inspecting a message rather than by a mock's call
    count."""

    def __init__(self):
        self.sent: list[dict] = []

    def send_message(self, *, QueueUrl, MessageBody):  # boto3's own kwarg names
        import json

        self.queue_url = QueueUrl
        self.sent.append(json.loads(MessageBody))
        return {"MessageId": f"m-{len(self.sent)}"}


def _sweep(entitlements, *, now, queue=None, alerts=None, sweep_id="sweep-1"):
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    recorded = [] if alerts is None else alerts

    return (
        reconcile_due_work(
            entitlement_store=entitlements,
            sqs_client=queue if queue is not None else FakeQueue(),
            revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/cloud-access-bot-github-revoke",
            config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
            sweep_id=sweep_id,
            now=now,
            alert=lambda **fields: recorded.append(fields),
        ),
        recorded,
    )


def test_a_LIVE_lease_is_observed_and_never_written(entitlements, dynamodb):
    """THE MOST IMPORTANT NEGATIVE IN THIS FILE.

    A live lease means a predecessor may still be executing. Task 18 found
    that the WRITE ITSELF is the hazard: ``_flag_for_review`` releases the
    lease and bumps the generation, so a "helpful" sweep write against a live
    worker strips its lease, lets the next delivery match the abandoned
    signature, and produces the double execution the whole nonce mechanism
    exists to prevent.

    Asserted on the RAW item, and that is not pedantry: ``lease_owner`` reads
    back as ``None`` both when it was never set and when it was REMOVEd, so
    an assertion through the deserializing reader passes against code that
    stripped it.
    """
    # A lease deadline with a sub-second component. ``_epoch`` TRUNCATES to
    # whole seconds when writing the index key, so this row becomes DUE at
    # 13:00:00 while its actual deadline is 13:00:00.5 -- due and still live
    # at the same instant. That is the shape that reaches the branch.
    live_until = _aware(1) + timedelta(microseconds=500_000)
    begun = _grant_pending_with_lease(entitlements, lease_expires_at=live_until)
    before = _raw_operation(dynamodb)

    # THE ROW MUST ACTUALLY REACH THE BRANCH, or this test proves nothing.
    #
    # ``find_due`` returns rows with ``due_at <= now``, so sweeping BEFORE the
    # lease deadline finds nothing at all and the observe-only branch is never
    # entered -- an earlier cut of this test did exactly that and survived
    # deleting the branch entirely. The reachable shape is a lease that is
    # DUE (its due_at has passed) and yet still LIVE, which is what a clock
    # skew inside ``clock_allowance_seconds`` produces: the index is keyed on
    # whole seconds while the stored deadline is not.
    #
    # Produced here by a lease deadline carrying sub-second precision, which
    # the whole-second index key truncates away.
    sweep_at = _aware(1)
    due = entitlements.find_due(DueKind.LEASE, now=sweep_at)
    assert [d.entitlement_key for d in due] == [KEY], (
        "the sweep never even sees this row, so it cannot be exercising the observe-only branch"
    )

    (result, alerts) = _sweep(entitlements, now=sweep_at)

    assert result.observed_live == 1, "the observe-only branch was not the one taken"
    assert _raw_operation(dynamodb) == before, (
        "the sweep wrote to an operation whose worker is still alive -- stripping a live lease is "
        "exactly how a successor comes to run alongside it"
    )
    assert entitlements.read_operation_for_action(KEY).generation == begun.operation.generation
    assert alerts == []


def test_a_DEAD_lease_over_an_issued_call_is_handed_off_and_alerted(entitlements, dynamodb):
    """The quarantine begins here: the operation moves to REVOCATION_PENDING,
    the uncertain grant is adopted, and the re-lease sets the window."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_nonce-1",
        nonce="nonce-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id="g-intent-1",
        role="write",
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )

    dead = NOW + timedelta(minutes=5)
    (result, alerts) = _sweep(entitlements, now=dead)

    operation = entitlements.read_operation_for_action(KEY)
    assert operation.state is OperationLifecycleState.REVOCATION_PENDING
    assert operation.outcome is ProviderOutcome.UNKNOWN
    assert result.handed_off == 1
    assert [a["reason"] for a in alerts] == ["uncertain_call_quarantined"]
    # The quarantine window is the lease, and it is in the future.
    assert operation.lease_expires_at == dead + timedelta(seconds=180)
    # The uncertain grant was adopted, so the revoke lane has something to
    # converge.
    assert [g.grant_id for g in entitlements.read_active_grants_for_action(KEY)] == ["g-intent-1"]


def test_a_DEAD_lease_over_a_call_that_was_NEVER_ISSUED_fails_without_adopting(entitlements):
    """THE CONJUNCT THAT KEEPS THE SWEEP HONEST. ``NOT_ATTEMPTED`` means no
    provider call happened at all, so there is no mutation to converge.
    Adopting a grant here would MANUFACTURE cleanup for access that never
    existed -- and, because the adopted row is unrevoked and past due, would
    then block every future grant on the entitlement until an operator
    intervened."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW + timedelta(seconds=30))

    dead = NOW + timedelta(minutes=5)
    (result, alerts) = _sweep(entitlements, now=dead)

    operation = entitlements.read_operation_for_action(KEY)
    assert operation.state is OperationLifecycleState.FAILED
    assert operation.outcome is ProviderOutcome.NOT_ATTEMPTED
    assert result.failed_unattempted == 1
    assert entitlements.read_active_grants_for_action(KEY) == [], (
        "the sweep adopted a grant for a call that provably never happened"
    )
    assert [a["reason"] for a in alerts] == ["abandoned_before_call"]


def test_a_quarantined_operation_is_enqueued_once_its_window_closes(entitlements):
    """The second pass. While quarantined the operation is untouched; once
    the quarantine lease is itself dead, the cleanup is handed to the revoke
    lane."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    dead, handed = _handed_off_after_uncertain_call(entitlements)

    # STILL QUARANTINED: nothing is sent and nothing is written.
    queue = FakeQueue()
    _sweep(entitlements, now=dead + timedelta(seconds=60), queue=queue)
    assert queue.sent == []
    assert entitlements.read_operation_for_action(KEY).generation == handed.generation

    # WINDOW CLOSED: the revoke lane is asked to converge it.
    after = dead + timedelta(seconds=181)
    (result, _alerts) = _sweep(entitlements, now=after, queue=queue)

    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "g-intent-1"}], (
        "the sweep did not hand the quarantined cleanup to the revoke lane"
    )
    assert result.enqueued == 1


def test_the_sweep_keeps_re_enqueueing_until_the_cleanup_actually_finishes(entitlements):
    """DURABLE CONTINUED CONVERGENCE -- the actual invariant of this task.

    No finite quarantine can prove a remote write will not later apply, so
    the sweep does not get to declare victory after one attempt. It re-drives
    an unfinished cleanup on EVERY pass. The assertion is deliberately "at
    least once per pass", never "exactly once ever".
    """
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    dead, _ = _handed_off_after_uncertain_call(entitlements)

    queue = FakeQueue()
    for pass_number in range(1, 4):
        _sweep(entitlements, now=dead + timedelta(seconds=180 + 60 * pass_number), queue=queue)

    assert len(queue.sent) == 3, (
        "an unfinished cleanup stopped being re-driven: with no API-side CAS, a single attempt is "
        "never proof the mutation is gone"
    )


def test_a_terminal_operation_is_left_alone(entitlements):
    """Once the cleanup settles, the sweep stops. A sweep that kept
    re-enqueueing a finished operation would alert forever and re-drive a
    revocation whose nonce is consumed."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    dead, _ = _handed_off_after_uncertain_call(entitlements)

    entitlements.revoke_grant(
        KEY,
        "g-intent-1",
        expected_generation=entitlements.read_operation_for_action(KEY).generation,
        now=dead,
        resolve_to=OperationLifecycleState.REVOKED,
    )

    queue = FakeQueue()
    (_result, alerts) = _sweep(entitlements, now=dead + timedelta(hours=1), queue=queue)

    assert queue.sent == []
    assert alerts == []


def test_an_overdue_grant_whose_schedule_was_lost_is_enqueued(entitlements):
    """The EXPIRY stream, and the reason the sweep exists at all (spec
    section 7: "One-shot schedule loss ... covered by independent
    sweeps"). The grant is ACTIVE and past its deadline with no operation in
    flight, because its EventBridge one-shot never fired."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    grant = ManagedGrant(grant_id="grant-1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    _land_grant(entitlements, grant, generation=begun.operation.generation)

    queue = FakeQueue()
    (_result, alerts) = _sweep(entitlements, now=_aware(5), queue=queue)

    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "grant-1"}]
    assert [a["reason"] for a in alerts] == ["overdue_expiry"]


def _active_grant_expiring_at(entitlements, *, expires_at):
    """An ACTIVE grant whose one-shot schedule is not holding a lease."""
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    grant = ManagedGrant(grant_id="grant-1", role="write", granted_at=NOW, expires_at=expires_at, revoked=False)
    _land_grant(entitlements, grant, generation=begun.operation.generation)


def test_expiry_inside_grace_is_not_swept(entitlements):
    """The 2026-10-19 false page: the sweep ran 11 s after expiry, before the
    normally delivered one-shot schedule had taken its lease. Inside the
    grace the grant is the scheduled revoke's to perform, not the sweep's."""
    expires_at = _aware(4)
    _active_grant_expiring_at(entitlements, expires_at=expires_at)

    queue = FakeQueue()
    (result, alerts) = _sweep(entitlements, now=expires_at + timedelta(seconds=11), queue=queue)

    assert queue.sent == []
    assert alerts == []
    assert result.enqueued == 0
    assert result.errors == 0


def test_expiry_past_grace_is_swept(entitlements):
    from src.github_jit.reconcile import EXPIRY_SWEEP_GRACE

    expires_at = _aware(4)
    _active_grant_expiring_at(entitlements, expires_at=expires_at)

    queue = FakeQueue()
    (_result, alerts) = _sweep(
        entitlements,
        now=expires_at + EXPIRY_SWEEP_GRACE + timedelta(seconds=1),
        queue=queue,
    )

    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "grant-1"}]
    assert [a["reason"] for a in alerts] == ["overdue_expiry"]


def test_expiry_exactly_grace_past_due_is_swept(entitlements):
    from src.github_jit.reconcile import EXPIRY_SWEEP_GRACE

    expires_at = _aware(4)
    _active_grant_expiring_at(entitlements, expires_at=expires_at)

    queue = FakeQueue()
    (_result, alerts) = _sweep(entitlements, now=expires_at + EXPIRY_SWEEP_GRACE, queue=queue)

    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "grant-1"}]
    assert [a["reason"] for a in alerts] == ["overdue_expiry"]


def test_expiry_one_second_short_of_grace_is_not_swept(entitlements):
    from src.github_jit.reconcile import EXPIRY_SWEEP_GRACE

    expires_at = _aware(4)
    _active_grant_expiring_at(entitlements, expires_at=expires_at)

    queue = FakeQueue()
    (result, alerts) = _sweep(
        entitlements,
        now=expires_at + EXPIRY_SWEEP_GRACE - timedelta(seconds=1),
        queue=queue,
    )

    assert queue.sent == []
    assert alerts == []
    assert result.enqueued == 0


def test_expiry_stream_queries_with_grace_cutoff(entitlements, monkeypatch):
    from src.github_jit.reconcile import EXPIRY_SWEEP_GRACE

    expires_at = _aware(4)
    _active_grant_expiring_at(entitlements, expires_at=expires_at)

    calls = []
    real_find_due = entitlements.find_due

    def _spy(kind, *, now):
        calls.append((kind, now))
        return real_find_due(kind, now=now)

    monkeypatch.setattr(entitlements, "find_due", _spy)
    now = _aware(5)
    _sweep(entitlements, now=now)

    assert (DueKind.EXPIRY, now - EXPIRY_SWEEP_GRACE) in calls
    assert (DueKind.LEASE, now) in calls


def test_expiry_sweep_grace_is_two_minutes():
    from src.github_jit.reconcile import EXPIRY_SWEEP_GRACE

    assert EXPIRY_SWEEP_GRACE == timedelta(minutes=2)


# ---------------------------------------------------------------------------
# 7. THE HANDLER
# ---------------------------------------------------------------------------


def test_the_handler_refuses_to_run_without_a_revoke_queue(monkeypatch):
    """A sweep with no queue URL would log a CLEAN PASS while every cleanup
    it decided on went nowhere -- worse than not running, because the
    counters would report the backlog as handled."""
    import src.app_github_reconcile as handler

    monkeypatch.delenv("GITHUB_REVOKE_QUEUE_URL", raising=False)

    with pytest.raises(RuntimeError, match="GITHUB_REVOKE_QUEUE_URL"):
        handler._build_clients()


def test_the_handler_reads_nothing_from_its_event(monkeypatch, entitlements):
    """THE EVENT IS NOT THE AUTHORITY. Everything the sweep acts on comes
    from the due index; a payload naming an entitlement is not rejected, it
    is simply never consulted -- so the assertion is on what was enumerated,
    not on a validation branch."""
    import src.app_github_reconcile as handler

    seen = {}

    def _fake_sweep(**kwargs):
        from src.github_jit.reconcile import SweepResult

        seen.update(kwargs)
        return SweepResult(enqueued=0)

    monkeypatch.setattr("src.github_jit.reconcile.reconcile_due_work", _fake_sweep)
    monkeypatch.setattr(
        handler,
        "_build_clients",
        lambda: {
            "config": None,
            "entitlement_store": entitlements,
            "sqs_client": FakeQueue(),
            "revoke_queue_url": "https://example/queue",
        },
    )
    # TASK 22a's pending pass is a second, independent sweep this test is not
    # about -- stub it out so this test stays a pin on the due-work sweep's
    # event-blindness alone, not on the pending pass's own env/wiring.
    monkeypatch.setattr(handler, "_build_pending_clients", lambda: {})
    from src.github_jit.reconcile import PendingSweepResult

    monkeypatch.setattr("src.github_jit.reconcile.reconcile_pending_work", lambda **_kw: PendingSweepResult())

    handler.lambda_handler(
        {"entitlement_key": "attacker/owned/key", "grant_id": "g-evil", "action": "grant"},
        type("Ctx", (), {"aws_request_id": "req-1"})(),
    )

    assert "entitlement_key" not in seen
    assert "grant_id" not in seen
    assert "action" not in seen, "the handler forwarded a caller-supplied action into the sweep"
    assert seen["sweep_id"] == "req-1"


# ---------------------------------------------------------------------------
# 8. THE WHOLE CHAIN, AGAINST A PROVIDER THAT APPLIES A WRITE AFTER THE
#    CALLER HAS ALREADY TIMED OUT
# ---------------------------------------------------------------------------
#
# THE BRIEF'S OWN ACCEPTANCE STEP, and it needs a fake whose STATE CHANGES --
# not a script that says "pretend the write landed". A scripted page proves
# the revoke lane can parse a response; only a provider that actually holds
# the role, and starts holding it AFTER the caller gave up, proves the system
# converges on a mutation nobody observed.
#
# WHAT IS AND IS NOT CLAIMED. This is not exactly-once: the PUT really was
# issued and really did apply, and nothing here could have prevented that.
# What is asserted is that the system NOTICES and REMOVES it, keeps alerting
# while it is unresolved, and then STOPS -- durable continued convergence,
# which is the only property available without an API-side compare-and-set.


class DeferredWriteOpener:
    """A GitHub whose collaborator state is REAL and whose PUT applies LATE.

    The PUT raises (the caller sees a transport failure and records an
    UNKNOWN outcome) but remembers what it was asked for; ``apply_pending()``
    then makes it so, modelling a mutation that GitHub processed after the
    client gave up waiting. Every read is DERIVED from ``direct_role``, so no
    test can script a response the provider's own state contradicts -- which
    is exactly the forgiving-fixture failure a positional script invites.
    """

    def __init__(self, *, direct_role: str | None = None):
        self.direct_role = direct_role
        self.pending_role: str | None = None
        self.calls: list[str] = []
        self.requests: list = []

    def apply_pending(self) -> None:
        assert self.pending_role is not None, "no write was outstanding"
        self.direct_role = self.pending_role
        self.pending_role = None

    def _collaborators(self):
        from tests.github_jit.test_grant import _collaborators_page, _direct_edge

        return _collaborators_page([_direct_edge(self.direct_role)] if self.direct_role else [])

    def __call__(self, request, timeout):
        import urllib.parse

        from tests.github_jit.test_grant import REPO_ID, _json, _repo_payload, _saml_page

        parsed = urllib.parse.urlsplit(request.full_url)
        key = f"{request.method} {parsed.path}"
        self.requests.append(request)

        if parsed.path == "/graphql":
            self.calls.append("POST /graphql")
            body = (request.data or b"").decode()
            # ROUTED BY QUERY TEXT, not by position: a stateful provider
            # cannot pop a script, and position is what makes an inserted
            # call silently answer with a neighbour's response.
            if "externalIdentities" in body:
                return _Response(*_saml_page())
            if "permissionSources" in body:
                return _Response(*self._collaborators())
            raise AssertionError(f"unrouted GraphQL document: {body[:120]}")

        self.calls.append(key)
        if key == f"GET /repos/{_ORG}/{_REPO}":
            return _Response(*_repo_payload())
        if key == f"GET /repositories/{REPO_ID}":
            # The revoke worker resolves the repository by its immutable id.
            return _Response(*_repo_payload())
        if key == f"GET /user/{_USER}":
            return _Response(*_json(200, {"id": int(_USER), "login": _LOGIN}))
        if key == f"PUT /repos/{_ORG}/{_REPO}/collaborators/{_LOGIN}":
            # THE TIMEOUT. The request is remembered, not discarded -- that
            # is the entire point of this fake.
            #
            # TRANSLATED BACK THROUGH THE REAL MAPPING. The wire carries
            # GitHub's PERMISSION vocabulary ("push"), while every read this
            # fake serves is in ROLE vocabulary ("write"). A fake that stored
            # the wire value verbatim would then answer reads with a role
            # name that does not exist, and the drift check would compare
            # "push" against "write" and see drift that is not there.
            from src.github_jit.client import ROLE_TO_PERMISSION

            wire = json.loads(request.data)["permission"]
            self.pending_role = next(role.value for role, perm in ROLE_TO_PERMISSION.items() if perm == wire)
            raise _Boom("connection timed out")
        if key == f"DELETE /repos/{_ORG}/{_REPO}/collaborators/{_LOGIN}":
            self.direct_role = None
            return _Response(*_json(204, {}))
        if key == f"GET /repos/{_ORG}/{_REPO}/collaborators/{_LOGIN}/permission":
            role = self.direct_role or "read"
            return _Response(*_json(200, {"permission": role, "role_name": role}))
        raise AssertionError(f"UNROUTED CALL {key!r}")


def test_a_write_that_lands_AFTER_the_caller_gave_up_is_found_and_removed(harness):  # noqa: F811
    """THE FULL CHAIN on ONE store and ONE provider: a grant times out, the
    provider applies the write anyway, and the system converges."""
    from src.github_jit.revoke import execute_revoke

    key = harness.intent().entitlement_key()
    opener = DeferredWriteOpener()

    # -- 1. THE GRANT TIMES OUT. The PUT was issued; its fate is unknown.
    result = _run(harness, opener)
    assert result.outcome == "pending"
    raw = _raw_operation(harness.entitlements._client, key)
    assert raw["outcome"] == {"S": "unknown"}

    # -- 2. GITHUB APPLIES IT ANYWAY, long after the caller stopped waiting.
    opener.apply_pending()
    assert opener.direct_role == "write"

    # -- 3. THE SWEEP QUARANTINES IT, then hands it off once the window shuts.
    deadline = _grant_lease_deadline(harness, key)
    queue = FakeQueue()
    (first, _alerts) = _sweep(harness.entitlements, now=deadline + timedelta(seconds=1), queue=queue)
    assert first.handed_off == 1
    assert queue.sent == []

    after = deadline + timedelta(seconds=182)
    (second, _alerts2) = _sweep(harness.entitlements, now=after, queue=queue)
    assert second.enqueued == 1
    body = queue.sent[0]

    # -- 4. THE REVOKE LANE CONVERGES IT, driven by the sweep's own message.
    revoked = execute_revoke(
        entitlement_key=body["entitlement_key"],
        grant_id=body["grant_id"],
        entitlement_store=harness.entitlements,
        lambda_client=_RevokeLambda(),
        broker_function_name="cloud-access-bot-github-broker-revoke",
        organization_logins={_ORG_ID: _ORG},
        config=harness.config,
        worker_id="worker-revoke",
        invocation_deadline=after + timedelta(seconds=30),
        now=after,
        opener=opener,
    )

    assert revoked.outcome == "revoked", f"the late write was not converged: {revoked.reason}"
    assert opener.direct_role is None, (
        "the provider still holds the role a timed-out call created -- the system did not converge"
    )

    operation = harness.entitlements.read_operation_for_action(key)
    assert operation.state is OperationLifecycleState.EXPIRED
    assert [g.revoked for g in harness.entitlements.read_active_grants_for_action(key)] == [True]

    # -- 5. AND THEN IT STOPS. A settled entitlement must not alert forever;
    # the ORIGINAL expiry deadline is well past by now, so this is where a
    # residual due row would show up.
    (_final, final_alerts) = _sweep(harness.entitlements, now=after + timedelta(hours=5), queue=queue)
    assert final_alerts == [], (
        f"a converged entitlement is still alerting: {final_alerts} -- an operator who is paged "
        "forever about resolved work stops reading the alert"
    )
    assert len(queue.sent) == 1, "cleanup was re-driven after it had already succeeded"


def test_a_write_that_NEVER_lands_converges_without_touching_github(harness):  # noqa: F811
    """The other outcome of the same ambiguity. The provider never applied
    the write, so there is nothing to remove -- and a DELETE issued "just in
    case" would be a mutation justified by nothing."""
    from src.github_jit.revoke import execute_revoke

    key = harness.intent().entitlement_key()
    opener = DeferredWriteOpener()

    _run(harness, opener)
    # NO apply_pending(): the mutation never reached GitHub.
    assert opener.direct_role is None

    deadline = _grant_lease_deadline(harness, key)
    queue = FakeQueue()
    _sweep(harness.entitlements, now=deadline + timedelta(seconds=1), queue=queue)
    after = deadline + timedelta(seconds=182)
    _sweep(harness.entitlements, now=after, queue=queue)
    body = queue.sent[0]

    before = list(opener.calls)
    revoked = execute_revoke(
        entitlement_key=body["entitlement_key"],
        grant_id=body["grant_id"],
        entitlement_store=harness.entitlements,
        lambda_client=_RevokeLambda(),
        broker_function_name="cloud-access-bot-github-broker-revoke",
        organization_logins={_ORG_ID: _ORG},
        config=harness.config,
        worker_id="worker-revoke",
        invocation_deadline=after + timedelta(seconds=30),
        now=after,
        opener=opener,
    )

    assert revoked.outcome == "revoked"
    assert revoked.reason == "already_at_target"
    issued = [c for c in opener.calls[len(before) :] if c.startswith(("PUT ", "DELETE "))]
    assert issued == [], f"a call that never landed produced a mutation anyway: {issued}"


class _RevokeLambda:
    """The revoke broker boundary."""

    def invoke(self, **kwargs):
        import io

        return {
            "Payload": io.BytesIO(
                json.dumps({"outcome": "issued", "token": "ghs_scoped", "installation_id": "inst-1"}).encode()
            )
        }


def _grant_lease_deadline(env, key):
    """The lease the timed-out grant worker left behind -- READ FROM THE ROW
    rather than recomputed from ``remaining_ms``, so the sweep's notion of
    "this worker is gone" cannot drift from the worker's own record of when
    it expected to die.

    The parameter is ``env`` rather than ``harness``: the harness fixture is
    imported into this module's namespace, and a same-named parameter would
    shadow it.
    """
    return env.entitlements.read_operation_for_action(key).lease_expires_at


def test_an_overdue_grant_is_re_driven_by_its_OWN_id_not_a_later_grants(entitlements):
    """A STRANDING BUG THE OTHER SWEEP TESTS CANNOT SEE, because they only
    ever have one grant.

    ``call_grant_id`` records the grant an in-flight CALL was creating. It is
    not cleared when that grant lands, so after a second grant it names the
    LATEST one. Now let the first grant go overdue while the second is live
    and let its revoke worker crash after ``begin_operation``:

    * the LEASE pass sees a REVOCATION_PENDING operation with a dead lease
      and, reading ``call_grant_id``, enqueues cleanup for the WRONG grant --
      which the revoke worker refuses as ``grant_not_due`` and ACKs;
    * the EXPIRY pass sees the overdue grant but defers, believing the lease
      pass owns it.

    Nothing re-drives the overdue grant. Its SQS redeliveries run out and it
    lands in the DLQ, invisible to every later sweep -- managed access live
    past its deadline with nothing pointing at it.

    THE FIX: for a REVOCATION_PENDING operation the authoritative grant id is
    its own nonce (``revoke-<grant_id>``), which names exactly the grant that
    cleanup is for.
    """
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)

    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    _land_grant(
        entitlements,
        ManagedGrant(grant_id="grant-1", role="read", granted_at=NOW, expires_at=_aware(2), revoked=False),
        generation=begun.operation.generation,
    )

    # A SECOND, LONGER grant -- an ordinary overlap (spec section 8).
    second = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-2",
        nonce="grant-2",
        state=OperationLifecycleState.GRANT_PENDING,
        now=_aware(0.5),
        lease_owner="worker-b",
        lease_expires_at=_aware(1),
    )
    entitlements.record_call_in_flight(
        KEY,
        operation_id=second.operation.operation_id,
        expected_generation=second.operation.generation,
        grant_id="grant-2",
        role="write",
        now=_aware(0.5),
        lease_owner="worker-b",
        lease_expires_at=_aware(1),
    )
    _land_grant(
        entitlements,
        ManagedGrant(grant_id="grant-2", role="write", granted_at=_aware(0.5), expires_at=_aware(9), revoked=False),
        generation=entitlements.read_operation_for_action(KEY).generation,
        now=_aware(0.5),
    )

    # GRANT-1 IS NOW OVERDUE and its revoke worker crashes right after
    # claiming the operation -- the shape Task 18's resume path exists for.
    overdue = _aware(3)
    entitlements.begin_operation(
        KEY,
        operation_id="op_revoke-grant-1",
        nonce="revoke-grant-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=overdue,
        lease_owner="worker-crashed",
        lease_expires_at=overdue + timedelta(seconds=30),
    )

    queue = FakeQueue()
    _sweep(entitlements, now=overdue + timedelta(minutes=5), queue=queue)

    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "grant-1"}], (
        "the sweep re-drove the wrong grant (or none): the overdue grant-1 is stranded while "
        f"the live grant-2 gets a revocation it will refuse. sent={queue.sent}"
    )


# ---------------------------------------------------------------------------
# 9. DRIFT FREEZES THE ENTITLEMENT, AND THE REFUSAL SAYS WHY
# ---------------------------------------------------------------------------
#
# Spec section 6: "Known unexpected direct-access changes suspend new grants
# for the entitlement and enter urgent manual reconciliation instead of
# clobbering another administrator's change."
#
# Both lanes already REFUSED on drift. Refusing is not suspending: the next
# authorized request simply tried again, read the same drift, and refused
# again -- forever, with nothing recording that the entitlement needed a
# human. The freeze is what turns a repeated refusal into a raised incident.


def test_pre_write_drift_freezes_the_entitlement(harness):  # noqa: F811
    """The grant lane. An out-of-band role appears between the stored
    baseline and the write; the grant is refused AND the entitlement is
    suspended."""
    from tests.github_jit.test_grant import (
        RouteOpener,
        _baseline_absent,
        _collaborators_page,
        _direct_edge,
        _permission_route,
        _repo_payload,
        _repo_route,
        _saml_page,
    )

    key = harness.intent().entitlement_key()
    opener = RouteOpener(
        {_repo_route(): [_repo_payload(), _repo_payload()], _permission_route(): _json_ok()},
        graphql=[
            _saml_page(),
            _baseline_absent(),  # stored baseline: nothing
            # PRE-WRITE: somebody granted admin by hand.
            _collaborators_page([_direct_edge("admin")]),
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "pre_write_state_drifted"
    assert _put_route() not in opener.calls, "the drift was clobbered"

    operation = harness.entitlements.read_operation_for_action(key)
    assert operation.frozen is True, (
        "drift was refused but the entitlement was not suspended: the next authorized request "
        "re-reads the same drift and refuses again, forever, with nothing raising an incident"
    )


def test_a_frozen_entitlement_refuses_the_NEXT_grant_by_name(harness):  # noqa: F811
    """The refusal must name the real reason. Mapping it onto
    ``operation_in_flight`` would send an operator looking for a call that
    does not exist."""
    key = harness.intent().entitlement_key()
    harness.entitlements.begin_operation(
        key,
        operation_id="op_seed",
        nonce="seed",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="w",
        lease_expires_at=NOW + timedelta(hours=1),
    )
    seeded = harness.entitlements.advance_generation(
        key,
        operation_id="op_seed",
        expected_generation=harness.entitlements.read_operation_for_action(key).generation,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.DEFINITE_REJECTION,
        now=NOW,
    )
    harness.entitlements.freeze_entitlement(
        key, expected_generation=seeded.generation, now=NOW, reason="pre_write_state_drifted"
    )

    from tests.github_jit.test_grant import RouteOpener

    opener = RouteOpener({})
    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "entitlement_frozen"
    assert opener.calls == [], "a frozen entitlement still reached GitHub"


def _json_ok():
    from tests.github_jit.test_grant import _json

    return _json(200, {"permission": "write", "role_name": "write"})


def test_a_second_uncertain_call_after_a_converged_adoption_is_handed_off_again(entitlements, dynamodb):
    """ "REPEATED LATE CHANGES CONTINUE CLEANUP" -- and this is the case that
    made the phrase literal rather than aspirational.

    Task 16 DESIGNS a retry that reaches here: a worker that reserved, died,
    and "came back re-authorized at a NEW generation after the envelope's 120s
    TTL" reuses the SAME intent-derived grant id. So after one adoption has
    already converged, the entitlement holds a ``GRANT#`` row with
    ``revoked=True`` -- and a second uncertain call on that same grant id
    must still be handed off.

    With the adoption written as a bare ``Put`` conditioned on
    ``attribute_not_exists``, it could not be: the transaction failed forever,
    the operation stayed GRANT_PENDING with an unknown outcome, and the access
    the second call may have created was live with nothing pointing at it.
    """
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)

    # -- ROUND ONE: adopt, then converge it (the revoke lane's settle).
    dead, _ = _handed_off_after_uncertain_call(entitlements)
    entitlements.revoke_grant(
        KEY,
        "g-intent-1",
        expected_generation=entitlements.read_operation_for_action(KEY).generation,
        now=dead,
        resolve_to=OperationLifecycleState.REVOKED,
    )
    assert [g.revoked for g in entitlements.read_active_grants_for_action(KEY)] == [True]

    # -- ROUND TWO: the SAME grant id is retried and times out again.
    retry = dead + timedelta(minutes=10)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_nonce-retry",
        nonce="nonce-retry",
        state=OperationLifecycleState.GRANT_PENDING,
        now=retry,
        lease_owner="worker-b",
        lease_expires_at=retry + timedelta(seconds=30),
    )
    entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id="g-intent-1",
        role="write",
        now=retry,
        lease_owner="worker-b",
        lease_expires_at=retry + timedelta(seconds=30),
    )

    (result, alerts) = _sweep(entitlements, now=retry + timedelta(minutes=5))

    assert result.handed_off == 1, (
        "the second uncertain call could not be handed off: the operation stays GRANT_PENDING with "
        f"an UNKNOWN outcome forever and nothing points at the access it may have created. {alerts}"
    )
    raw = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "GRANT#g-intent-1"}},
        ConsistentRead=True,
    )["Item"]
    assert raw["revoked"] == {"BOOL": False}, "the converged row was not re-armed for a fresh cleanup"
    due = entitlements.find_due(DueKind.EXPIRY, now=retry + timedelta(minutes=5))
    assert [d.grant_id for d in due] == ["g-intent-1"]


def test_a_hand_off_that_can_never_succeed_still_alerts(entitlements, monkeypatch):
    """A hand-off failure is treated as a lost race -- "the winner owns it" --
    and that reasoning is right for a StaleGeneration and WRONG for a
    transaction that cannot succeed. The invariant is convergence AND
    ALERTING; an operation that can never be handed off is exactly the "live
    access with nothing pointing at it" shape, so it must page rather than
    log a warning nobody reads."""
    from src.github_jit.entitlement_store import EntitlementStore, EntitlementStoreError

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_nonce-1",
        nonce="nonce-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id="g-intent-1",
        role="write",
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )

    def _always_fails(*args, **kwargs):
        raise EntitlementStoreError("the transaction can never succeed")

    monkeypatch.setattr(EntitlementStore, "hand_off_to_revocation", _always_fails)

    (result, alerts) = _sweep(entitlements, now=NOW + timedelta(minutes=5))

    assert result.errors == 1
    assert [a["reason"] for a in alerts] == ["hand_off_failed"], (
        "a hand-off that cannot succeed produced no alert: the operation is stuck GRANT_PENDING "
        "with an unknown mutation outstanding and nothing paging anyone"
    )


def test_adoption_never_overwrites_a_grant_that_ACTUALLY_landed(entitlements, dynamodb):
    """THE OTHER CONJUNCT of the adoption condition, and the reason it is not
    simply "always overwrite".

    If the grant DID land, its real row is authoritative: it carries the
    verified role and the TRUE deadline, anchored once. A synthetic row dated
    ``now`` would move that deadline to the past and revoke a live, legitimate
    grant early -- turning a recovery mechanism into an outage.

    Reachable because ``record_active_grant`` and the hand-off race on exactly
    this row: a worker whose grant landed a moment after the sweep read its
    operation still holds a dead lease and an UNKNOWN outcome.
    """
    from src.github_jit.entitlement_store import InvalidOperationState

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_nonce-1",
        nonce="nonce-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    announced = entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id="g-intent-1",
        role="write",
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    # THE GRANT LANDS -- a real row, with a real future deadline.
    live_until = _aware(4)
    _land_grant(
        entitlements,
        ManagedGrant(grant_id="g-intent-1", role="write", granted_at=NOW, expires_at=live_until, revoked=False),
        generation=announced.generation,
    )

    # A sweep holding the PRE-LANDING generation now tries to adopt.
    #
    # THE GUARD THAT ACTUALLY FIRES, named precisely -- a reachability claim
    # resting on the wrong mechanism is one refactor away from being false.
    #
    # It is NOT "landing makes the operation ACTIVE, and ACTIVE blocks a
    # retry": ACTIVE deliberately PERMITS overlap (design sections 6 and 8),
    # and ``grant_id_for`` is INTENT-derived, so a same-intent retry reuses
    # the id and can legitimately reach a fresh GRANT_PENDING operation.
    #
    # What refuses the retry is ``reserve_expiry``'s
    # ``attribute_not_exists(grant_landed_at)`` (entitlement_store.py, step 7
    # of the grant): once a grant has landed, its reservation cannot be
    # re-reserved, so the retry never reaches step 8b and never writes the
    # UNKNOWN outcome the sweep would act on. The hand-off's own state
    # condition then refuses this direct call as a second line.
    with pytest.raises(InvalidOperationState, match="active"):
        entitlements.hand_off_to_revocation(
            KEY,
            grant_id="g-intent-1",
            expected_generation=announced.generation,
            now=NOW + timedelta(minutes=5),
            quarantine_until=NOW + timedelta(minutes=8),
            owner="reconcile:sweep-1",
            adopt_role="write",
        )

    raw = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "GRANT#g-intent-1"}},
        ConsistentRead=True,
    )["Item"]
    assert raw["expires_at"]["S"].startswith(live_until.isoformat()[:19]), (
        "the adoption moved a LIVE grant's deadline into the past -- it would be revoked early"
    )
    assert "adopted_from_uncertain_call" not in raw


# ---------------------------------------------------------------------------
# 10. A PROVABLY REJECTED WRITE IS NOT AN UNCERTAIN ONE
# ---------------------------------------------------------------------------
#
# REVIEW ROUND 1, IMPORTANT 1. ``client.py`` classifies 401/403/422 as
# DEFINITE_REJECTION -- "the server demonstrably understood and refused, so
# the mutation provably did not take effect". Task 19 made ``UNKNOWN`` the
# value the active-call record writes BEFORE the call, and gave it
# consequences (hand-off, adoption, an operator page). Between those two
# facts sat a gap: ``execute_grant`` returned the same ``pending`` for a
# definite rejection as for a timeout and never wrote the distinction back,
# so the stored outcome stayed UNKNOWN and the sweep adopted access that
# PROVABLY never existed.
#
# This is the harm the sweep's own NOT_ATTEMPTED branch exists to avoid,
# arriving through the one case where innocence was ESTABLISHED rather than
# merely likely. It converges (cleanup finds ``already_at_target``), which is
# why it is not Critical -- the cost is a false page, a phantom GRANT# row,
# and an entitlement blocked for the lease plus quarantine window.
#
# THE SHAPE IS WORTH NAMING: the comment above the branch stated the
# distinction CORRECTLY and the code below discarded it. A comment that
# accurately describes a case the implementation does not act on reads as
# though the case were handled, so it made the gap harder to see, not easier.


def test_a_definitively_rejected_write_is_recorded_as_rejected_not_unknown(harness):  # noqa: F811
    """422 is proof the mutation did not take effect. Recording UNKNOWN
    claims an uncertainty that does not exist."""
    from tests.github_jit.test_grant import _json

    key = harness.intent().entitlement_key()
    opener = _happy_routes()
    opener.routes[_put_route()] = _json(422, {"message": "Validation Failed"})

    result = _run(harness, opener)

    assert result.outcome == "pending"
    raw = _raw_operation(harness.entitlements._client, key)
    assert raw["outcome"] == {"S": "definite_rejection"}, (
        "a provably refused write is still stored as UNKNOWN, so the sweep will adopt a grant for "
        "access that demonstrably never existed"
    )
    assert raw["state"] == {"S": "failed"}


def test_a_definitively_rejected_write_produces_no_hand_off_and_no_page(harness):  # noqa: F811
    """THE CONSEQUENCE, asserted end to end rather than inferred from the
    stored value: no hand-off, no adopted grant, no operator page, and the
    entitlement is not left blocked."""
    from tests.github_jit.test_grant import _json

    key = harness.intent().entitlement_key()
    opener = _happy_routes()
    opener.routes[_put_route()] = _json(422, {"message": "Validation Failed"})
    _run(harness, opener)

    deadline = harness.entitlements.read_operation_for_action(key).lease_expires_at
    queue = FakeQueue()
    (result, alerts) = _sweep(
        harness.entitlements,
        now=(deadline or NOW) + timedelta(minutes=5),
        queue=queue,
    )

    assert result.handed_off == 0, "a provably rejected write was quarantined as uncertain"
    assert harness.entitlements.read_active_grants_for_action(key) == [], (
        "the sweep adopted a phantom grant for a write GitHub demonstrably refused"
    )
    assert queue.sent == []
    assert alerts == [], f"a definite rejection paged an operator: {alerts}"


class TestTheDefaultSweepAlertPostsToSlackAndRaisesOnFailure:
    """Unlike the revoke lane, this alert RAISES on delivery failure: it is
    called only from inside ``_deduplicated``, which has already claimed the
    incident row and needs an exception to roll that claim back. Swallowing
    the failure here (as the revoke lane does) would leave ``notified_at``
    set and silence a real incident forever."""

    FIELDS = {"entitlement_key": "81000001/840000002/850000002", "grant_id": None, "reason": "abandoned_before_call"}
    CONFIG = "src.services.ops_notify.get_config_value"

    def _config(self, key):
        return {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key]

    def test_it_logs_the_alarm_line_before_posting_and_includes_a_none_grant_id(self, caplog, monkeypatch):
        from src.github_jit import reconcile

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        seen = []
        client = MagicMock()
        client.chat_postMessage.side_effect = lambda **kw: seen.append(
            "github_jit.reconcile.sweep_alert" in caplog.text
        )
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.slack_client.get_slack_client", return_value=client),
            patch(self.CONFIG, side_effect=self._config),
        ):
            reconcile._default_alert(**self.FIELDS)
        assert seen == [True, True]
        texts = {c.kwargs["channel"]: c.kwargs["text"] for c in client.chat_postMessage.call_args_list}
        assert "overdue or lost item" in texts["C_OPS"] and "840000002" not in texts["C_OPS"]
        assert "grant_id=None" in texts["U_ADMIN"] and "reason=abandoned_before_call" in texts["U_ADMIN"]

    @pytest.mark.parametrize("failure", ["exception", "false"])
    def test_delivery_failure_raises_a_sanitised_error_after_the_log_line(self, caplog, monkeypatch, failure):
        from src.github_jit import reconcile

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        if failure == "exception":
            factory = patch("src.services.slack_client.get_slack_client", side_effect=RuntimeError("secret-body"))
            config = patch(self.CONFIG, side_effect=self._config)
        else:
            factory = patch("src.services.slack_client.get_slack_client", return_value=MagicMock())
            config = patch(self.CONFIG, side_effect=lambda key: {"ops_channel": None, "admin_users": []}[key])
        with caplog.at_level(logging.ERROR), factory, config:
            with pytest.raises(RuntimeError, match="GitHub sweep operator notification failed") as raised:
                reconcile._default_alert(**self.FIELDS)
        assert raised.value.__cause__ is None, "the sensitive exception must not be chained"
        assert "secret-body" not in str(raised.value) and "secret-body" not in caplog.text
        assert "github_jit.reconcile.sweep_alert" in caplog.text

    def test_with_the_real_dedupe_wrapper_a_failed_delivery_is_retried_next_sweep_and_a_success_is_not(
        self, entitlements, dynamodb, monkeypatch, caplog
    ):
        """End to end through ``_deduplicated``: failure -> claim rolled back ->
        next sweep posts again; success -> next sweep posts nothing."""
        from src.github_jit import reconcile

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        store = entitlements
        now = datetime(2026, 9, 22, 12, 0, tzinfo=UTC)
        attempts = {"n": 0}
        client = MagicMock()

        def post(*, channel, text):
            attempts["n"] += 1
            if attempts["n"] <= 2:  # first sweep: both destinations fail
                raise RuntimeError("Slack down")

        client.chat_postMessage.side_effect = post
        # ERROR captures the delivery-failure log; INFO (still-open) is
        # emitted via logger.info at reconcile.py:237 and needs its own
        # level -- ERROR alone would never see it (verified against source).
        with (
            caplog.at_level(logging.ERROR),
            caplog.at_level(logging.INFO, logger="src.github_jit.reconcile"),
            patch("src.services.slack_client.get_slack_client", return_value=client),
            patch(self.CONFIG, side_effect=self._config),
        ):
            alert = reconcile._deduplicated(reconcile._default_alert, entitlement_store=store, now=now)
            alert(**self.FIELDS)  # sweep 1: delivery fails -> _undeliver
            assert "github_jit.reconcile.incident_delivery_failed" in caplog.text
            alert(**self.FIELDS)  # sweep 2: retried, succeeds
            posted_after_two = client.chat_postMessage.call_count
            alert(**self.FIELDS)  # sweep 3: still open, already delivered -> no post
        assert posted_after_two == 4  # 2 failed + 2 succeeded
        assert client.chat_postMessage.call_count == 4
        assert "github_jit.reconcile.incident_still_open" in caplog.text

    def test_a_missing_gateway_variable_fails_at_alert_time_without_a_token_fallback(self, caplog, monkeypatch):
        """The reconcile-lane analog of
        ``test_revoke.py``'s equivalent case. ``get_slack_client`` raises
        ``KeyError`` (not a fallback to a direct token) when
        ``SLACK_GATEWAY_FUNCTION_NAME`` is unset in Lambda -- an unconfigured
        boundary must fail loudly, never quietly revert to a bot token. Unlike
        the revoke lane, this alert RAISES rather than swallowing the failure,
        because ``_deduplicated`` has already claimed the incident and needs
        the exception to roll that claim back."""
        from src.github_jit import reconcile

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        monkeypatch.delenv("SLACK_GATEWAY_FUNCTION_NAME", raising=False)
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.slack_client._get_ssm_secret") as ssm,
        ):
            with pytest.raises(RuntimeError, match="GitHub sweep operator notification failed") as raised:
                reconcile._default_alert(**self.FIELDS)

        # NO TOKEN FALLBACK. A missing gateway variable must fail at the
        # gateway check itself, never fall through to an SSM-backed direct
        # token -- that fallback is exactly how the boundary would get
        # quietly bypassed in production.
        ssm.assert_not_called()
        assert "github_jit.reconcile.sweep_alert" in caplog.text
        # THE RIGHT REASON, not just any RuntimeError. Without pinning the
        # exception class here, this test would pass unchanged if a future
        # token fallback were added and failed for some other reason (a
        # "green for the wrong reason" pass).
        assert "exception_class=KeyError" in caplog.text
        assert raised.value.__cause__ is None, "the sensitive underlying exception must not be chained"
        assert "KeyError" not in str(raised.value)
        assert "SLACK_GATEWAY" not in str(raised.value)


# ===========================================================================
# TASK 22a. The reconcile sweep's PENDING pass -- rows Task 7's `pending-index`
# names as due, re-driven the same way F itself re-drives them:
# `phase=dispatch` -> invoke A (Event, unqualified) then nudge F;
# `phase=approval` -> nudge F only; `phase=closed` (a stale index read, since
# a closed Put omits both index attributes) -> skip entirely.
#
# TASK 20 CARRY (progress.md): rows are selected by `pending_due_at`
# REGARDLESS of `sent_generation` -- F never re-invokes A once sent, so only
# this sweep renews a sent-but-unconsumed envelope. That is exactly the
# `dispatch` branch below: this pass does not read `sent_generation` at all,
# it just re-invokes A, which is what makes an expired-but-unconsumed
# envelope get a fresh one.
# ===========================================================================

AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"


class _RecordingLambdaClient:
    """A fake `lambda_client` that records every invoke as
    `(FunctionName, Qualifier)`, matching the shape
    `tests/security/test_decision_dispatch.py` already pins for the boundary's
    own post-commit invokes -- so this test's assertion reads the same way."""

    def __init__(self) -> None:
        self.invokes: list[tuple[str, str | None]] = []

    def invoke(self, *, FunctionName, Payload, InvocationType="Event", Qualifier=None, **_kwargs):
        assert InvocationType == "Event"
        self.invokes.append((FunctionName, Qualifier))
        return {"StatusCode": 202}


class _PendingEnv:
    """Builds the authority table with Task 7's `pending-index` GSI, seeds
    `PENDING` rows through the real `pending.py` Put functions (never a
    hand-written item), and wires a `pending_query` that pages the index
    exactly as the brief specifies."""

    def __init__(self, monkeypatch) -> None:
        from src.github_jit import pending as pending_mod
        from src.github_jit.authority_store import AuthorityStore

        # `monkeypatch.setenv`, not a raw `os.environ[...] =` assignment: the
        # latter leaks across tests (pytest's own monkeypatch fixture is what
        # restores the environment at teardown; a bare assignment does not).
        monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", AUTHORITY_TABLE)
        self._client = boto3.client("dynamodb", region_name="us-east-1")
        self._client.create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {
                    "AttributeName": pending_mod.PENDING_INDEX_HASH[0],
                    "AttributeType": pending_mod.PENDING_INDEX_HASH[1],
                },
                {
                    "AttributeName": pending_mod.PENDING_INDEX_RANGE[0],
                    "AttributeType": pending_mod.PENDING_INDEX_RANGE[1],
                },
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": pending_mod.PENDING_INDEX_NAME,
                    "KeySchema": [
                        {"AttributeName": pending_mod.PENDING_INDEX_HASH[0], "KeyType": "HASH"},
                        {"AttributeName": pending_mod.PENDING_INDEX_RANGE[0], "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        self.authority_store = AuthorityStore(
            table_name=AUTHORITY_TABLE,
            audit_table_name=AUTHORITY_TABLE,
            region_name="us-east-1",
            accept_teams=True,
        )
        self.lambda_client = _RecordingLambdaClient()

        # TASK 22b. THE SAME SCHEMA `dynamodb`/`entitlements` above build --
        # this pass's two new alert conditions dedupe incidents through
        # `EntitlementStore`'s own incident rows, exactly like every
        # `reconcile_due_work` alert already does. A SEPARATE table (never
        # the authority one): incidents partition on `entitlement_key`, which
        # lives on the entitlement store's own schema.
        self._client.create_table(
            TableName=ENTITLEMENT_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        self.entitlement_store = EntitlementStore(
            table_name=ENTITLEMENT_TABLE, region_name="us-east-1", due_shard_count=4
        )
        self._alert_failures_remaining = 0
        self.delivered_reasons: list[str] = []

    @property
    def invokes(self):
        return self.lambda_client.invokes

    def alert_fails_once(self) -> None:
        """The next `alert(...)` delivery raises, exactly once -- proving a
        failed delivery is retried by the NEXT sweep (through the real
        `_deduplicated` claim/rollback), never silently dropped nor
        retried within the SAME pass."""
        self._alert_failures_remaining += 1

    def _alert(self, **fields) -> None:
        if self._alert_failures_remaining > 0:
            self._alert_failures_remaining -= 1
            raise RuntimeError("simulated alert delivery failure")
        self.delivered_reasons.append(fields.get("operator_reason"))

    def seed_intent(self, intent_id: str, *, entitlement_key: str = KEY) -> None:
        """A real, readable `INTENT` row -- every alert this pass raises
        derives `entitlement_key` from `stored.intent.entitlement_key()`
        (the brief), so a test that exercises an alert needs a genuine
        intent, not a hand-written PENDING row alone. `entitlement_key`'s
        three slash-separated parts become this intent's org/repo/user ids,
        so the SAME entitlement (and therefore the SAME incident partition)
        can be shared across multiple seeded intents when a test needs that.
        """
        from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

        org_id, repo_id, github_user_id = entitlement_key.split("/")
        intent = GrantIntent(
            intent_id=intent_id,
            identity=VerifiedGitHubIdentity(
                actor_id="U_REQUESTER",
                github_user_id=github_user_id,
                github_login="octocat",
                evidence_ref="saml:octocat@acme.example",
            ),
            actor_id="U_REQUESTER",
            organization_id=org_id,
            repository_id=repo_id,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            requested_at=PENDING_NOW,
        )
        self.authority_store.save_intent(intent, now=PENDING_NOW)

    def seed_team_intent(self, intent_id: str) -> str:
        """A real, readable team `INTENT` row. Returns its entitlement key."""
        from src.github_jit.models import VerifiedGitHubIdentity
        from src.github_jit.team_models import TeamIntent
        from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

        intent = TeamIntent(
            intent_id=intent_id,
            identity=VerifiedGitHubIdentity(
                actor_id="U_REQUESTER",
                github_user_id="42",
                github_login="octocat",
                evidence_ref="saml:octocat@acme.example",
            ),
            actor_id="U_REQUESTER",
            organization_id=TEAM_ORGANIZATION_ID,
            team_id="123",
            grant_mode="temporary",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            requested_at=PENDING_NOW,
        )
        self.authority_store.save_intent(intent, now=PENDING_NOW)
        return intent.entitlement_key()

    def seed_submission_evidence(self, intent_id: str, *, submitted_at: datetime) -> None:
        self.authority_store.save_evidence(
            intent_id,
            evidence_id="submission",
            payload={"submitted_at": submitted_at.isoformat()},
            now=submitted_at,
        )

    def seed_slack_approval_evidence(self, intent_id: str, *, now: datetime) -> None:
        self.authority_store.save_evidence(intent_id, evidence_id="slack_approval", payload={}, now=now)

    def seed_poisoned_submission_evidence(self, intent_id: str, *, now: datetime) -> None:
        """Fix round 1 (Important 5): a `submission` evidence row whose
        `submitted_at` is not a parseable ISO datetime -- the exact shape
        that makes `_alert_if_approval_post_missing`'s `fromisoformat` raise,
        proving the pending pass's per-row isolation against a genuinely
        poisoned row rather than a synthetic monkeypatched exception."""
        self.authority_store.save_evidence(
            intent_id, evidence_id="submission", payload={"submitted_at": "not-a-real-timestamp"}, now=now
        )

    def seed_dispatch(
        self, intent_id: str, *, due: datetime, last_reason: str | None = None, target_kind: str = "repository"
    ) -> None:
        from src.github_jit import pending as pending_mod

        # `dispatch_put_from_submit` fixes the due time at `now + 10 min`, so
        # a test that wants an ARBITRARY due time submits `due - 10 min`.
        self._client.transact_write_items(
            TransactItems=[
                pending_mod.dispatch_put_from_submit(
                    AUTHORITY_TABLE,
                    intent_id,
                    now=due - pending_mod.DISPATCH_DUE,
                    approved_at=due,
                    target_kind=target_kind,
                )
            ]
        )
        if last_reason is not None:
            # `push_due` is the authority's own way of recording `last_reason`
            # (`app_github_authority.py`'s configuration-refusal exit) --
            # reused here rather than hand-writing the attribute, and it
            # takes its OWN due time, so the row's due time is set back to
            # `due` immediately afterward to keep it the one this test asked
            # for.
            pending_mod.PendingStore(self.authority_store._table, self._client).push_due(  # noqa: SLF001
                intent_id, due, last_reason=last_reason
            )

    def seed_approval(
        self, intent_id: str, *, due: datetime, submitted_at: datetime | None = None, target_kind: str = "repository"
    ) -> None:
        from src.github_jit import pending as pending_mod

        # `approval_put` fixes the due time at `submitted_at + 2 min`, so a
        # test that wants an ARBITRARY due time submits `due - 2 min` UNLESS
        # an explicit `submitted_at` is given (the approval-post-missing
        # tests need the due time and the submission clock to move
        # independently: a row due NOW whose submission was 11 minutes ago).
        effective_submitted_at = submitted_at if submitted_at is not None else due - pending_mod.APPROVAL_FIRST_DUE
        self._client.transact_write_items(
            TransactItems=[
                pending_mod.approval_put(
                    AUTHORITY_TABLE, intent_id, submitted_at=effective_submitted_at, target_kind=target_kind
                )
            ]
        )
        if submitted_at is not None:
            # A BARE `pending_due_at` UPDATE, not `push_due` -- `push_due`
            # also sets `last_reason`, which no real approval-phase row ever
            # carries in production (only a dispatch-phase row does, via the
            # authority's configuration-refusal exit). This keeps the seeded
            # row's SHAPE realistic while still letting the due time and the
            # submission clock move independently, which is the whole point
            # of accepting an explicit `submitted_at` separate from `due`.
            self._client.update_item(
                TableName=AUTHORITY_TABLE,
                Key={"pk": {"S": f"INTENT#{intent_id}"}, "sk": {"S": pending_mod.PENDING_SK}},
                UpdateExpression="SET pending_due_at = :due",
                ExpressionAttributeValues={":due": {"S": pending_mod.iso(due)}},
            )

    def pending_query(self, now: datetime):
        """DELEGATES TO THE REAL PRODUCTION PAGER
        (`app_github_reconcile._pending_query`), rather than reimplementing
        the GSI query here. `mock_aws()` is already active for this fixture
        (see `pending_env` below), so the production function's own internal
        `boto3.client("dynamodb", ...)` construction hits moto exactly as it
        would hit real DynamoDB -- and every pending-pass test therefore
        exercises the ACTUAL pager (`ExpressionAttributeValues` shape, the
        `INTENT#` prefix strip, `LastEvaluatedKey` pagination), not a second,
        parallel implementation that could silently drift from it.
        `GITHUB_AUTHORITY_TABLE` is set once, via `monkeypatch`, in
        `__init__` above."""
        from src import app_github_reconcile

        yield from app_github_reconcile._pending_query(now)  # noqa: SLF001 -- intentional production-code reuse

    def kwargs(self, *, now: datetime) -> dict:
        return {
            "authority_store": self.authority_store,
            "entitlement_store": self.entitlement_store,
            "pending_query": self.pending_query,
            "lambda_client": self.lambda_client,
            "authority_function_name": "cloud-access-bot-github-authority",
            "now": now,
            "alert": self._alert,
        }


@pytest.fixture
def pending_env(monkeypatch):
    with mock_aws():
        yield _PendingEnv(monkeypatch)


PENDING_NOW = datetime(2026, 9, 25, 12, 0, tzinfo=UTC)


def test_a_due_dispatch_row_invokes_the_authority_then_the_followup(pending_env, monkeypatch):
    """THE ORDER IS THE POINT (the brief's own assertion shape): ONE recording
    client sees BOTH calls, authority first, boundary second -- exercising the
    REAL `followup_nudge.nudge` (not a stand-in) so the invoke payload shape
    (`Qualifier="live"`) is proven too, not just that a nudge happened."""
    from src.github_jit import reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")

    pending_env.seed_dispatch("i1", due=PENDING_NOW - timedelta(seconds=1))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert pending_env.invokes == [
        ("cloud-access-bot-github-authority", None),
        ("cloud-access-bot-slack-boundary", "live"),
    ]


def test_a_due_dispatch_row_is_re_invoked_even_after_a_sent_generation(pending_env, monkeypatch):
    """TASK 20 CARRY (progress.md), proven BEHAVIOURALLY rather than by
    inspecting that the code never reads `sent_generation`: a dispatch row
    that already carries a `sent_generation`/`sent_expires_at` (F never
    re-invokes A once sent -- that is F's own contract, not this sweep's)
    must STILL be re-invoked here whenever its OWN due time says so, or a
    sent-but-unconsumed envelope would never get a fresh one. Re-invoking a
    not-yet-expired sent envelope is always safe: the authority's own gate
    order (step 5, `app_github_authority.py`) refuses and merely pushes the
    due time -- it never double-executes."""
    from src.github_jit import pending as pending_mod, reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")

    pending_env.seed_dispatch("i-sent", due=PENDING_NOW - timedelta(seconds=1))
    store = pending_env.authority_store
    pending_mod.PendingStore(store._table, store._client).record_sent_generation(  # noqa: SLF001
        "i-sent", 1, expires_at=PENDING_NOW + timedelta(seconds=120)
    )
    row = pending_env.authority_store.read_pending("i-sent")
    assert row.get("sent_generation") == 1, "the row must actually carry a sent_generation, or this test proves nothing"

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert pending_env.invokes == [
        ("cloud-access-bot-github-authority", None),
        ("cloud-access-bot-slack-boundary", "live"),
    ]


def test_a_due_approval_row_nudges_the_followup_only(pending_env, monkeypatch):
    from src.github_jit import reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")

    pending_env.seed_approval("i2", due=PENDING_NOW - timedelta(seconds=1))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert pending_env.invokes == [("cloud-access-bot-slack-boundary", "live")]


def test_rows_not_yet_due_are_skipped_and_the_pass_is_idempotent(pending_env, monkeypatch):
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)

    pending_env.seed_dispatch("i3", due=PENDING_NOW + timedelta(minutes=5))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert pending_env.invokes == []


def test_a_stale_closed_index_read_is_skipped_with_no_invoke_and_no_nudge(pending_env, monkeypatch):
    """A `closed` Put omits both index attributes (`pending.py`'s module
    docstring), so an ordinary close already removes the row from the index.
    This pins the defensive branch for a `pending_query` implementation that
    -- like a real GSI under eventual consistency -- can still hand back a
    key for a row that has SINCE closed between the index read and this
    pass's consistent re-read."""
    from src.github_jit import followup_nudge, pending as pending_mod, reconcile

    nudged = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: nudged.append(intent_id) or True)

    pending_env.seed_dispatch("i4", due=PENDING_NOW - timedelta(seconds=1))
    # THE AUTHORITY-SIDE CLOSE (`PendingStore.close`), not `closed_put`: this
    # row is `phase=dispatch`, and `closed_put`'s "deny"/"expiry" conditions
    # both require a live `phase=approval` row -- neither applies here. The
    # authority's own dispatch-window-elapsed exit closes a dispatch-phase
    # row exactly this way (`pending_store.close(...)` in
    # `app_github_authority.py`), so this is the real closing path, not a
    # hand-rolled item.
    store = pending_env.authority_store
    pending_mod.PendingStore(store._table, store._client).close(  # noqa: SLF001 -- same-package test wiring
        "i4", reason="dispatch_expired", now=PENDING_NOW
    )

    def stale_query(now):
        yield "i4"

    kwargs = pending_env.kwargs(now=PENDING_NOW)
    kwargs["pending_query"] = stale_query
    reconcile.reconcile_pending_work(**kwargs)

    assert pending_env.invokes == []
    assert nudged == []


def test_the_pass_bounds_itself_to_a_page_cap_so_a_backlog_cannot_time_out_the_sweep(pending_env, monkeypatch):
    """CLAUDE.md/the brief: bound the pass (page/item cap per run). A
    `pending_query` that never terminates must not hang `reconcile_pending_work`
    forever -- it must stop after some fixed number of items."""
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)

    for i in range(reconcile.PENDING_PASS_ITEM_CAP + 25):
        pending_env.seed_approval(f"cap-{i}", due=PENDING_NOW - timedelta(seconds=1))

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result.processed == reconcile.PENDING_PASS_ITEM_CAP


def test_the_production_pager_follows_LastEvaluatedKey_across_two_pages(pending_env, monkeypatch):
    """`app_github_reconcile._pending_query`'s own pagination, proven directly
    rather than through `reconcile_pending_work` -- a mutation that turned
    `if not last_key: return` into an unconditional `return` survived every
    other test here, because none of them ever produced a SECOND page.

    Wraps the REAL (moto-backed) DynamoDB client's `query` so the FIRST call
    alone carries `Limit=1` -- forcing moto to genuinely truncate the result
    and hand back a REAL `LastEvaluatedKey` (not a hand-made stand-in, which
    moto's own key-comparison code rejects on the following query) -- and the
    second call is passed through unmodified. Proves both that a second page
    is actually fetched (both ids are yielded) AND that the EXACT key moto
    returned was forwarded as `ExclusiveStartKey` on that second call."""
    from src import app_github_reconcile

    pending_env.seed_dispatch("page-1", due=PENDING_NOW - timedelta(seconds=1))
    pending_env.seed_dispatch("page-2", due=PENDING_NOW - timedelta(seconds=1))

    real_client = boto3.client("dynamodb", region_name="us-east-1")
    calls = []
    first_page_key = {}

    class _OnePerPageFirstCallClient:
        def query(self, **kwargs):
            calls.append(kwargs)
            if "ExclusiveStartKey" not in kwargs:
                response = real_client.query(**kwargs, Limit=1)
                first_page_key.update(response["LastEvaluatedKey"])
                return response
            return real_client.query(**kwargs)

    # `_pending_query` does `import boto3` LOCALLY (this codebase's own
    # convention: construct clients where they are used, never at import
    # time) -- that local import still resolves to the SAME `boto3` module
    # object, so patching `boto3.client` globally (not
    # `app_github_reconcile.boto3`, which does not exist as a module
    # attribute) is what actually intercepts the call.
    monkeypatch.setattr(boto3, "client", lambda *a, **kw: _OnePerPageFirstCallClient())

    ids = sorted(app_github_reconcile._pending_query(PENDING_NOW))  # noqa: SLF001 -- pinning the pager directly

    assert ids == ["page-1", "page-2"], "both pages' ids must be yielded, not just the first page's"
    assert len(calls) == 2, "a mutated unconditional return would stop after exactly one call"
    assert "ExclusiveStartKey" not in calls[0]
    assert calls[1]["ExclusiveStartKey"] == first_page_key, (
        "the second call must forward the EXACT LastEvaluatedKey the first page returned"
    )


class _EmptySweep:
    observed_live = 0
    handed_off = 0
    failed_unattempted = 0
    enqueued = 0
    errors = 0


class _Ctx:
    aws_request_id = "req-1"


def test_the_pending_pass_failure_does_not_starve_the_existing_sweep(monkeypatch):
    """ORDER, not just "both ran": `order` records EACH stub's own entry, so
    this fails if a future edit ever let the pending pass run BEFORE the
    existing sweep (the whole point of the two separate `try` blocks in
    `lambda_handler`) -- the pending pass runs after AND raises, and the
    existing sweep must have already completed by then."""
    from src import app_github_reconcile

    order = []
    monkeypatch.setenv("GITHUB_REVOKE_QUEUE_URL", "https://sqs.example/q")
    monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", AUTHORITY_TABLE)
    monkeypatch.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", "cloud-access-bot-github-authority")
    # `entitlement_store` must be PRESENT even though `reconcile_due_work` is
    # stubbed below: `lambda_handler` also reaches into
    # `clients["entitlement_store"]` directly (Task 22b) to hand the SAME
    # store to the pending pass, which is stubbed here too and never
    # actually reads it -- but the key must exist or the handler KeyErrors
    # before it even gets to the (deliberately failing) pending pass this
    # test is exercising.
    monkeypatch.setattr(app_github_reconcile, "_build_clients", lambda: {"entitlement_store": None})
    monkeypatch.setattr(
        "src.github_jit.reconcile.reconcile_due_work", lambda **_: order.append("sweep") or _EmptySweep()
    )

    def _failing_pending_pass(**_kwargs):
        order.append("pending")
        raise RuntimeError("index backfilling")

    monkeypatch.setattr("src.github_jit.reconcile.reconcile_pending_work", _failing_pending_pass)

    with pytest.raises(RuntimeError):
        app_github_reconcile.lambda_handler({}, _Ctx())

    assert order == ["sweep", "pending"], "the pending pass must run, and it must run AFTER the existing sweep"


# ===========================================================================
# TASK 21 CARRY (progress.md): "a revocation that settles later via reconcile
# must nudge F (the worker only nudges its own `revoked`)." An administrator
# `verify` resolution applied by THIS sweep (`_apply_one_resolution`) is
# exactly such a settlement -- unlike the revoke worker's own nudge (Task 21),
# nothing here nudges F unless this sweep does it itself.
# ===========================================================================


def test_a_verified_resolution_that_settles_a_real_grant_nudges_the_followup(entitlements, dynamodb, monkeypatch):
    """The grant-bearing branch of `_apply_one_resolution`: an administrator's
    `verify` marker, applied against a LIVE (landed) grant whose lease has
    died, settles the operation to REVOKED -- and F must be nudged so the
    requester's own status view re-renders without waiting for its next
    unrelated interaction."""
    from src.github_jit import followup_nudge

    nudged = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: nudged.append(intent_id) or True)

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_g-intent-9",
        nonce="g-intent-9",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    announced = entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id="g-intent-9",
        role="write",
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    _land_grant(
        entitlements,
        ManagedGrant(grant_id="g-intent-9", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False),
        generation=announced.generation,
    )

    # A REAL REVOCATION IS OPENED against the now-ACTIVE entitlement -- the
    # same call `execute_revoke` itself makes (revoke.py's
    # `revoke_operation_nonce`) -- and its worker then dies before finishing,
    # leaving the operation `REVOCATION_PENDING` with a dead lease. That is
    # the shape `_apply_resolutions` requires before it will act at all.
    from src.github_jit.revoke import revoke_operation_nonce

    dead_lease_now = NOW + timedelta(minutes=10)
    opened = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{revoke_operation_nonce('g-intent-9')}",
        nonce=revoke_operation_nonce("g-intent-9"),
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-b",
        lease_expires_at=NOW + timedelta(seconds=30),
    )

    entitlements.record_resolution(
        KEY,
        resolution_id="res-1",
        action="verify",
        reason="confirmed revoked out of band",
        approver="U_ADMIN",
        expected_generation=opened.operation.generation,
        evidence_ref=None,
        now=dead_lease_now,
    )

    result, _alerts = _sweep(entitlements, now=dead_lease_now)

    assert nudged == ["intent-9"]
    assert result.errors == 0


def test_a_verified_resolution_that_settles_two_grants_nudges_both_intents(entitlements, monkeypatch):
    """THE LOOP ABOVE REVOKES EVERY GRANT IN `grants`, not just the last --
    design section 8's overlapping grants mean one entitlement can hold
    LIVE ACCESS FOR TWO DISTINCT INTENTS at once, and each one's own
    requester is owed a re-render, not only the one whose grant happened to
    resolve the operation. A fix that only nudged `grants[-1]` would silently
    strand the other requester's status view."""
    from src.github_jit import followup_nudge

    nudged = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: nudged.append(intent_id) or True)

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)

    # GRANT ONE lands through the ordinary GRANT_PENDING -> ACTIVE cycle.
    begun_1 = entitlements.begin_operation(
        KEY,
        operation_id="op_g-intent-a",
        nonce="g-intent-a",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    _land_grant(
        entitlements,
        ManagedGrant(grant_id="g-intent-a", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False),
        generation=begun_1.operation.generation,
    )

    # GRANT TWO overlaps it -- design section 8: "a new grant must be able to
    # start on an ACTIVE entitlement" -- through a SECOND GRANT_PENDING cycle
    # on the SAME operation row (its generation continues upward).
    begun_2 = entitlements.begin_operation(
        KEY,
        operation_id="op_g-intent-b",
        nonce="g-intent-b",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    _land_grant(
        entitlements,
        ManagedGrant(grant_id="g-intent-b", role="admin", granted_at=NOW, expires_at=_aware(4), revoked=False),
        generation=begun_2.operation.generation,
    )
    assert {g.grant_id for g in entitlements.read_active_grants_for_action(KEY) if not g.revoked} == {
        "g-intent-a",
        "g-intent-b",
    }, "both grants must be live simultaneously, or this test proves nothing about the multi-grant loop"

    # ONE revocation covers cleanup for BOTH -- the shape an SCIM
    # de-provision or an administrator's blanket revoke produces.
    from src.github_jit.revoke import revoke_operation_nonce

    dead_lease_now = NOW + timedelta(minutes=10)
    opened = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{revoke_operation_nonce('g-intent-b')}",
        nonce=revoke_operation_nonce("g-intent-b"),
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-r",
        lease_expires_at=NOW + timedelta(seconds=30),
    )

    entitlements.record_resolution(
        KEY,
        resolution_id="res-multi",
        action="verify",
        reason="confirmed both revoked out of band",
        approver="U_ADMIN",
        expected_generation=opened.operation.generation,
        evidence_ref=None,
        now=dead_lease_now,
    )

    result, _alerts = _sweep(entitlements, now=dead_lease_now)

    assert sorted(nudged) == ["intent-a", "intent-b"]
    assert result.errors == 0


def test_the_manual_review_shape_nudges_via_the_deterministic_operation_id(entitlements, monkeypatch):
    """`_verify_operation_only` -- the manual-review shape with no grant of
    its own. Its ONLY real producer (`_flag_for_review`, revoke.py) never
    opens a fresh operation: it only re-writes the row `execute_revoke`
    already opened via `begin_operation(operation_id=f"op_{revoke_operation_nonce(grant_id)}")`
    (revoke.py:312) -- so a REAL manual-review row's `operation_id` is always
    `f"op_revoke-{grant_id}"`. This test builds the row the same way, through
    `revoke_operation_nonce`, rather than a hand-picked id, so it fails if the
    deterministic derivation this fix relies on is wrong."""
    from src.github_jit import followup_nudge
    from src.github_jit.revoke import revoke_operation_nonce

    nudged = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: nudged.append(intent_id) or True)

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    grant_id = "g-intent-manual-1"
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{revoke_operation_nonce(grant_id)}",
        nonce=revoke_operation_nonce(grant_id),
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    # `_flag_for_review`'s own shape: an EXISTING REVOCATION_PENDING operation,
    # re-written with `manual_review=True` -- manual_review cannot coexist
    # with the row's initial write (`begin_operation` has no such kwarg).
    flagged = entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=NOW,
        manual_review=True,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )

    dead_lease_now = NOW + timedelta(minutes=10)
    entitlements.record_resolution(
        KEY,
        resolution_id="res-2",
        action="verify",
        reason="confirmed revoked out of band",
        approver="U_ADMIN",
        expected_generation=flagged.generation,
        evidence_ref=None,
        now=dead_lease_now,
    )

    result, _alerts = _sweep(entitlements, now=dead_lease_now)

    assert result.errors == 0
    assert nudged == ["intent-manual-1"]


def test_an_operation_id_matching_no_known_prefix_is_left_un_nudged(entitlements, monkeypatch):
    """An `operation_id` that does NOT start with `"op_revoke-g-"` names no
    known intent (unreachable via any real producer today, per this
    function's own docstring) -- the fix must not GUESS an intent id from an
    unrecognised shape, so no nudge fires and the resolution still settles
    cleanly (no crash, no error)."""
    from src.github_jit import followup_nudge

    nudged = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: nudged.append(intent_id) or True)

    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_manual-unrecognised-1",
        nonce="manual-unrecognised-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    flagged = entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=NOW,
        manual_review=True,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )

    dead_lease_now = NOW + timedelta(minutes=10)
    entitlements.record_resolution(
        KEY,
        resolution_id="res-3",
        action="verify",
        reason="confirmed revoked out of band",
        approver="U_ADMIN",
        expected_generation=flagged.generation,
        evidence_ref=None,
        now=dead_lease_now,
    )

    result, _alerts = _sweep(entitlements, now=dead_lease_now)

    assert result.errors == 0
    assert nudged == []


# ===========================================================================
# TASK 22b. Reliable operator alerts from durable state (spec 8.1), including
# the normal worker-refusal path (spec 7.2) -- an operation the authority
# NEVER re-observes as FAILED because it was left GRANT_PENDING/NOT_ATTEMPTED
# with a resolution_reason, and only THIS sweep's own NOT_ATTEMPTED->FAILED
# move (above) can ever alert on it.
# ===========================================================================


def _run_sweep(entitlements, *, now, alert) -> "SweepResult":  # noqa: F821 -- SweepResult imported below
    """`reconcile_due_work` with an explicit `alert`, reusing the same real
    queue/config shape `_sweep` above does -- a thin wrapper so the brief's
    own tests read exactly as written, over the SAME real store/queue
    plumbing rather than a second harness."""
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    return reconcile_due_work(
        entitlement_store=entitlements,
        sqs_client=FakeQueue(),
        revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/cloud-access-bot-github-revoke",
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        sweep_id="sweep-22b",
        now=now,
        alert=alert,
    )


def _record_refusal_reason(entitlements, reason: str, *, key: str = KEY, now: datetime = NOW) -> None:
    """Task 8's `record_refusal_reason`, applied to the operation
    `_grant_pending_with_lease` just opened -- the exact post-claim refusal
    write the worker's own refusal path makes (`grant.py`'s
    `_refused_after_claim`), reused here directly rather than re-deriving it
    from a full `execute_grant` run."""
    operation = entitlements.read_operation_for_action(key)
    entitlements.record_refusal_reason(
        key,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        reason=reason,
        now=now,
    )


def _mark_call_in_flight(entitlements, *, key: str = KEY, now: datetime = NOW, grant_id: str = "grant-1") -> None:
    """`record_call_in_flight` against the lease `_grant_pending_with_lease`
    just opened -- the exact write that makes an abandoned operation's
    outcome UNKNOWN rather than NOT_ATTEMPTED (see this module's own
    `test_a_DEAD_lease_over_an_issued_call_is_handed_off_and_alerted`)."""
    operation = entitlements.read_operation_for_action(key)
    entitlements.record_call_in_flight(
        key,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        grant_id=grant_id,
        role="write",
        now=now,
        lease_owner=operation.lease_owner,
        lease_expires_at=operation.lease_expires_at,
    )


@pytest.mark.parametrize("reason", ["baseline_unresolved", "entitlement_frozen"])
def test_an_abandoned_worker_refusal_is_failed_and_pages_grant_refused(entitlements, reason):
    """The normal worker-refusal path (spec 7.2): the authority never sees FAILED."""
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _record_refusal_reason(entitlements, reason)
    _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert entitlements.read_operation_for_action(KEY).state.value == "failed"
    assert delivered == ["github_grant_refused"]


def test_a_failed_refusal_page_delivery_is_retried_on_the_next_sweep(entitlements):
    """FINAL WAVE GROUP C, I2 (ruling T22b-R2): `advance_generation` used to
    COMMIT the FAILED state before `alert(...)` ran -- so once a refusal
    page's delivery failed, the operation was ALREADY terminal (removed from
    every due index) and no later sweep ever revisited it to re-page.
    `_undeliver` only reopened the incident CLAIM; nothing then acted on
    that reopened claim, because there is no due row left to re-find.

    With alert-before-advance, a failed delivery on sweep 1 must leave the
    operation UNCHANGED (still GRANT_PENDING, still due) so sweep 2 re-finds
    it, re-attempts the (now-reopened) incident claim, and pages exactly
    once for a delivery that then succeeds -- THEN advances to FAILED."""
    delivered = []

    def _flaky_alert(**fields):
        if len(delivered) == 0:
            delivered.append(fields.get("operator_reason"))
            raise RuntimeError("Slack outage")
        delivered.append(fields.get("operator_reason"))

    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _record_refusal_reason(entitlements, "baseline_unresolved")

    result_1 = _run_sweep(entitlements, now=NOW, alert=_flaky_alert)
    assert delivered == ["github_grant_refused"], "the alert must still be attempted on the first sweep"
    assert entitlements.read_operation_for_action(KEY).state.value == "grant_pending", (
        "a failed delivery must NOT advance the operation to FAILED -- otherwise no later sweep re-finds it"
    )
    assert result_1.errors == 1

    later = NOW + timedelta(minutes=5)
    result_2 = _run_sweep(entitlements, now=later, alert=_flaky_alert)
    assert delivered == ["github_grant_refused", "github_grant_refused"], (
        "the second sweep must re-attempt delivery for the same still-due operation"
    )
    assert entitlements.read_operation_for_action(KEY).state.value == "failed", (
        "once delivery succeeds, the operation must advance to FAILED"
    )
    assert result_2.failed_unattempted == 1


def test_a_successful_refusal_page_delivery_advances_in_the_same_sweep(entitlements):
    """Companion, positive direction: an ordinary (non-flaky) delivery still
    pages exactly once and still advances to FAILED in the SAME sweep --
    alert-before-advance must not turn every refusal into a two-pass
    operation when nothing ever fails."""
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _record_refusal_reason(entitlements, "baseline_unresolved")

    result = _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))

    assert delivered == ["github_grant_refused"]
    assert entitlements.read_operation_for_action(KEY).state.value == "failed"
    assert result.failed_unattempted == 1


def test_an_abandoned_refusal_for_another_reason_fails_without_a_grant_refused_page(entitlements):
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _record_refusal_reason(entitlements, "broker_unavailable")
    _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert "github_grant_refused" not in delivered


def test_a_reaped_refused_row_carries_the_workers_reason_in_the_alert(entitlements):
    """The generic abandoned-branch page used to say only
    ``abandoned_before_call``; the worker's own reason (here one that has no
    dedicated page) must reach the operator."""
    alerts = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _record_refusal_reason(entitlements, "corporate_identity_unknown")

    result = _run_sweep(entitlements, now=NOW, alert=lambda **f: alerts.append(f))

    assert result.failed_unattempted == 1
    assert [a["reason"] for a in alerts] == ["abandoned_before_call"]
    assert alerts[0]["resolution_reason"] == "corporate_identity_unknown"


def test_a_reaped_row_with_no_recorded_reason_carries_no_resolution_reason(entitlements):
    alerts = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))

    _run_sweep(entitlements, now=NOW, alert=lambda **f: alerts.append(f))

    assert [a["reason"] for a in alerts] == ["abandoned_before_call"]
    assert alerts[0].get("resolution_reason") is None


def test_the_default_alert_surfaces_the_resolution_reason_in_log_and_detail(monkeypatch, caplog):
    details = []
    monkeypatch.setattr(
        "src.services.ops_notify.notify_operators",
        lambda client, **kw: details.append(kw["detail"]) or True,
    )
    monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: object())
    from src.github_jit.reconcile import _default_alert

    with caplog.at_level("ERROR"):
        _default_alert(
            entitlement_key="k",
            grant_id="g",
            reason="abandoned_before_call",
            resolution_reason="corporate_identity_unknown",
        )
        _default_alert(entitlement_key="k", grant_id="g", reason="abandoned_before_call")

    assert "resolution_reason=corporate_identity_unknown" in details[0]
    assert "resolution_reason" not in details[1]
    assert "resolution_reason=corporate_identity_unknown" in caplog.text


def test_two_sequential_distinct_refusals_on_one_entitlement_each_page(entitlements):
    """Fix round 1 (reviewer, Important 2): the incident key must carry
    ``resolution_reason`` -- a ``baseline_unresolved`` refusal followed later
    by an ``entitlement_frozen`` refusal on the SAME entitlement are TWO
    DIFFERENT operator causes, and sharing the plain ``ABANDONED_BEFORE_CALL``
    incident key would let the first, already-delivered page silence the
    second."""
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1), grant_id="grant-1")
    _record_refusal_reason(entitlements, "baseline_unresolved")
    _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert delivered == ["github_grant_refused"]

    later = NOW + timedelta(minutes=10)
    _grant_pending_with_lease(
        entitlements, lease_expires_at=later - timedelta(minutes=1), now=later, grant_id="grant-2"
    )
    _record_refusal_reason(entitlements, "entitlement_frozen", now=later)
    _run_sweep(entitlements, now=later, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert delivered == ["github_grant_refused", "github_grant_refused"], (
        "a DIFFERENT resolution_reason on the same entitlement is a DIFFERENT incident and must page again"
    )


def test_an_earlier_plain_abandoned_incident_does_not_silence_a_later_refusal(entitlements):
    """Fix round 1 (reviewer, Important 2), the companion direction: an
    ORDINARY abandoned operation (no resolution_reason at all, the plain
    ``ABANDONED_BEFORE_CALL``/``github_reconcile_sweep`` incident) must not
    claim the incident key a LATER, genuine refusal on the same entitlement
    needs -- the two must never collide."""
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1), grant_id="grant-1")
    _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert delivered == [None]

    later = NOW + timedelta(minutes=10)
    _grant_pending_with_lease(
        entitlements, lease_expires_at=later - timedelta(minutes=1), now=later, grant_id="grant-2"
    )
    _record_refusal_reason(entitlements, "baseline_unresolved", now=later)
    _run_sweep(entitlements, now=later, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert delivered == [None, "github_grant_refused"], (
        "the earlier plain abandoned incident must not have silenced the later, distinct refusal page"
    )


def test_two_different_operations_refused_for_the_same_reason_each_page(entitlements):
    """Fix round 2 (reviewer, Important): the incident key must carry a
    PER-OPERATION discriminator, not just the resolution reason -- round 1's
    fix keyed on `(entitlement_key, "grant_refused:<reason>")` alone
    (`grant_id=None`), so a SECOND, unrelated requester refused for the SAME
    reason on the SAME entitlement would be silenced by the first,
    already-delivered page. `operation.operation_id` (mutation-killing: drop
    it and this test fails) is the discriminator -- two DIFFERENT operations
    (`grant-1` then, later, `grant-2`) refused with the identical
    `baseline_unresolved` reason must each page."""
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1), grant_id="grant-1")
    _record_refusal_reason(entitlements, "baseline_unresolved")
    _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert delivered == ["github_grant_refused"]

    later = NOW + timedelta(minutes=10)
    _grant_pending_with_lease(
        entitlements, lease_expires_at=later - timedelta(minutes=1), now=later, grant_id="grant-2"
    )
    _record_refusal_reason(entitlements, "baseline_unresolved", now=later)
    _run_sweep(entitlements, now=later, alert=lambda **f: delivered.append(f.get("operator_reason")))
    assert delivered == ["github_grant_refused", "github_grant_refused"], (
        "a DIFFERENT operation refused for the SAME reason on the same entitlement must page again, "
        "not be silenced by an unrelated earlier requester's already-delivered page"
    )


def test_the_same_operation_alerted_twice_still_dedupes_to_one_page(entitlements):
    """Fix round 2 companion: the reachable "same operation, twice" shape is
    NOT a second full sweep pass -- `advance_generation`'s own docstring
    says reaching FAILED (a terminal state) REMOVEs the due-index
    attributes, so a genuinely re-swept operation would never be found due
    a second time at all; a test built on two `_run_sweep` calls over the
    SAME operation would pass whether or not the discriminator worked,
    because the second sweep finds nothing to alert on regardless.

    WHAT THIS TEST ACTUALLY PROVES, stated narrowly (fix round 4 corrects an
    earlier version that still overclaimed): calling the real
    `_deduplicated` wrapper twice, with THE SAME `operation.operation_id`
    both times, delivers only ONCE. Nothing here makes a delivery FAIL, and
    nothing here ever runs the `_undeliver` rollback -- both calls succeed,
    and the second is simply the dedup path (`incident_still_open`), not a
    retry of a failed one.

    UPDATE (final wave, group C, I2/ruling T22b-R2 -- RESOLVED): the
    limitation this docstring used to describe here (a failed refusal page
    for `_handle_abandoned_grant`'s ABANDONED_BEFORE_CALL branch was lost
    forever, because `advance_generation` committed the terminal FAILED
    state BEFORE `alert(...)` ever ran, so no later sweep found the
    operation due again to retry it) is FIXED: that branch now alerts
    FIRST and only commits `advance_generation` once `_deduplicated`'s
    return value confirms the page is durably accounted for (delivered, or
    already open and being worked). A failed delivery there now leaves the
    operation GRANT_PENDING and still due, so the next sweep re-finds it and
    retries -- see
    `test_a_failed_refusal_page_delivery_is_retried_on_the_next_sweep`
    above, which drives that exact retry path end to end through
    `reconcile_due_work`, not through this wrapper directly.

    THIS TEST'S OWN SCOPE IS UNCHANGED BY THAT FIX: it still proves only the
    dedup mechanism (`_deduplicated`'s "second identical call, same
    incident key, delivers once" behaviour) directly, not the caller's own
    alert-before-advance ordering -- that is a property of
    `_handle_abandoned_grant`, not of `_deduplicated` itself, and belongs in
    the test named above."""
    from src.github_jit import reconcile

    delivered = []
    dynamodb_alert = reconcile._deduplicated(  # noqa: SLF001 -- exercising the real dedup wrapper directly
        lambda **f: delivered.append(f.get("operator_reason")),
        entitlement_store=entitlements,
        now=NOW,
    )

    begun = _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _record_refusal_reason(entitlements, "baseline_unresolved")
    operation = entitlements.read_operation_for_action(KEY)
    assert operation.operation_id == begun.operation.operation_id

    for _ in range(2):
        dynamodb_alert(
            entitlement_key=KEY,
            grant_id=operation.operation_id,
            reason=f"grant_refused:{operation.resolution_reason}",
            operator_reason="github_grant_refused",
        )

    assert delivered == ["github_grant_refused"], (
        "the identical operation_id must dedupe to ONE page across two identical alert calls"
    )


def test_two_different_operations_deliver_through_the_same_dedup_path(entitlements):
    """The companion direction, driven the same way as the test above (the
    real `_deduplicated` wrapper, not the full sweep) so both halves of the
    discriminator claim are proven against the SAME mechanism: two DIFFERENT
    `operation_id`s for the identical reason on the SAME entitlement each
    deliver."""
    from src.github_jit import reconcile

    delivered = []
    dynamodb_alert = reconcile._deduplicated(  # noqa: SLF001 -- exercising the real dedup wrapper directly
        lambda **f: delivered.append(f.get("operator_reason")),
        entitlement_store=entitlements,
        now=NOW,
    )

    dynamodb_alert(
        entitlement_key=KEY,
        grant_id="op_grant-1",
        reason="grant_refused:baseline_unresolved",
        operator_reason="github_grant_refused",
    )
    dynamodb_alert(
        entitlement_key=KEY,
        grant_id="op_grant-2",
        reason="grant_refused:baseline_unresolved",
        operator_reason="github_grant_refused",
    )

    assert delivered == ["github_grant_refused", "github_grant_refused"], (
        "two DIFFERENT operation_ids for the same reason must each deliver, never dedupe together"
    )



_CLAIM_DEADLINE = NOW + timedelta(milliseconds=25_000)  # ``_run``'s default invocation budget


def _refused_before_the_lease(harness, *, reason="operation_superseded", remaining_ms=25_000):  # noqa: F811
    harness.publish_snapshots()
    result = _run(
        harness,
        RouteOpener({}),
        lambda_client=FakeLambda({"outcome": "refused", "reason": reason}),
        remaining_ms=remaining_ms,
    )
    assert result.outcome == "refused"
    return harness.intent().entitlement_key()


def test_a_pre_lease_refusal_is_reaped_after_the_deadline_with_one_page(harness):  # noqa: F811
    """END-TO-END PROD REGRESSION: refusal, sweep after the deadline, one
    page, FAILED with the worker's reason kept, and the entitlement admits the
    next grant."""
    key = _refused_before_the_lease(harness)
    before = harness.entitlements.read_operation_for_action(key)
    assert before.state is OperationLifecycleState.GRANT_PENDING

    (result, alerts) = _sweep(harness.entitlements, now=_CLAIM_DEADLINE + timedelta(seconds=1))

    assert result.failed_unattempted == 1
    assert [(a["reason"], a["grant_id"]) for a in alerts] == [("abandoned_before_call", before.operation_id)]
    after = harness.entitlements.read_operation_for_action(key)
    assert after.state is OperationLifecycleState.FAILED
    assert after.outcome is ProviderOutcome.NOT_ATTEMPTED
    assert after.resolution_reason == "broker_operation_superseded", "the worker's recorded reason must survive"
    raw = harness.item(key, "OPERATION")
    assert not {"lease_owner", "lease_expires_at", "due_shard", "due_at", "due_kind"} & raw.keys()

    later = _CLAIM_DEADLINE + timedelta(minutes=5)
    (_, second_alerts) = _sweep(harness.entitlements, now=later, sweep_id="sweep-2")
    assert second_alerts == [], "the same abandonment must not page twice"

    follow_up = harness.entitlements.begin_operation(
        key,
        operation_id="op_next",
        nonce="next",
        state=OperationLifecycleState.GRANT_PENDING,
        now=later,
        lease_owner="worker-2",
        lease_expires_at=later + timedelta(seconds=40),
    )
    assert follow_up.created is True, "the entitlement must admit the next grant once the sweep has reaped the row"


def test_the_reap_log_line_names_the_operation_and_the_workers_reason(harness, caplog):  # noqa: F811
    key = _refused_before_the_lease(harness)
    operation = harness.entitlements.read_operation_for_action(key)

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        _sweep(harness.entitlements, now=_CLAIM_DEADLINE + timedelta(seconds=1))

    line = next(r.getMessage() for r in caplog.records if "reconcile.abandoned_before_call" in r.getMessage())
    assert f"operation_id={operation.operation_id}" in line
    assert "resolution_reason=broker_operation_superseded" in line


def test_the_sweep_never_touches_a_claimed_row_before_its_deadline(harness):  # noqa: F811
    """A live worker is protected BY CONSTRUCTION: the claim carries the real
    lease, which ``_lease_live`` already understands. The deadline carries a
    sub-second part so the whole-second index key makes the row due while its
    lease is still live (the only shape that reaches the observe-only branch;
    see ``test_a_LIVE_lease_is_observed_and_never_written``)."""
    key = _refused_before_the_lease(harness, remaining_ms=25_500)
    raw_before = harness.item(key, "OPERATION")
    sweep_at = NOW + timedelta(seconds=25)

    (result, alerts) = _sweep(harness.entitlements, now=sweep_at)

    assert result.observed_live == 1
    assert result.failed_unattempted == 0
    assert alerts == []
    assert harness.item(key, "OPERATION") == raw_before, "the sweep wrote against a live lease"
    operation = harness.entitlements.read_operation_for_action(key)
    # The worker's own next write (step 6) still wins its fence.
    advanced = harness.entitlements.advance_generation(
        key,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=sweep_at,
        lease_owner="worker-1",
        lease_expires_at=sweep_at + timedelta(seconds=40),
    )
    assert advanced.generation == operation.generation + 1


def test_baseline_unresolved_refusal_now_pages_grant_refused(harness):  # noqa: F811
    """``baseline_unresolved`` is refused at step 4, BEFORE the lease, so the
    documented ``grant_refused:*`` page was unreachable in production. With
    the claim holding the lease it is reachable end to end."""
    harness.publish_snapshots()
    unresolved_edge = {
        "permission": "READ",
        "permissionSources": [],
        "node": {"id": "U_kg1", "databaseId": int(_USER), "login": _LOGIN},
    }
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([unresolved_edge])],
    )
    result = _run(harness, opener)
    assert result.reason == "baseline_unresolved"

    (_, alerts) = _sweep(harness.entitlements, now=_CLAIM_DEADLINE + timedelta(seconds=1))

    assert [(a["reason"], a.get("operator_reason")) for a in alerts] == [
        ("grant_refused:baseline_unresolved", "github_grant_refused")
    ]


def test_two_abandoned_operations_on_one_entitlement_page_twice(entitlements):
    """The generic branch keyed its incident on ``grant_id=None``, i.e.
    ``(entitlement, "-", abandoned_before_call)``. Incidents close only on a
    verify resolution, so the first delivered page silenced EVERY later
    abandonment on that entitlement forever. Keyed on the operation id, a
    second distinct operation pages."""
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1), grant_id="grant-1")
    (_, first) = _sweep(entitlements, now=NOW)

    later = NOW + timedelta(minutes=10)
    _grant_pending_with_lease(
        entitlements, lease_expires_at=later - timedelta(minutes=1), now=later, grant_id="grant-2"
    )
    (_, second) = _sweep(entitlements, now=later, sweep_id="sweep-2")

    assert [(a["reason"], a["grant_id"]) for a in first] == [("abandoned_before_call", "op_grant-1")]
    assert [(a["reason"], a["grant_id"]) for a in second] == [("abandoned_before_call", "op_grant-2")]


def test_a_failed_alert_delivery_still_leaves_a_claim_leased_row_due(harness):  # noqa: F811
    """Alert BEFORE the terminal move (final wave, group C) must hold for the
    claim-leased row too: a failed delivery leaves it GRANT_PENDING and due,
    and the next sweep pages and reaps it."""
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    key = _refused_before_the_lease(harness)
    delivered = []

    def flaky(**fields):
        delivered.append(fields["reason"])
        if len(delivered) == 1:
            raise RuntimeError("Slack outage")

    def sweep(now):
        return reconcile_due_work(
            entitlement_store=harness.entitlements,
            sqs_client=FakeQueue(),
            revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/cloud-access-bot-github-revoke",
            config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
            sweep_id="sweep",
            now=now,
            alert=flaky,
        )

    first = sweep(_CLAIM_DEADLINE + timedelta(seconds=1))
    assert first.errors == 1
    assert harness.entitlements.read_operation_for_action(key).state is OperationLifecycleState.GRANT_PENDING
    assert harness.item(key, "OPERATION")["due_kind"] == "lease"

    second = sweep(_CLAIM_DEADLINE + timedelta(minutes=5))
    assert second.failed_unattempted == 1
    assert delivered == ["abandoned_before_call", "abandoned_before_call"]
    assert harness.entitlements.read_operation_for_action(key).state is OperationLifecycleState.FAILED


def test_the_same_abandoned_operation_pages_once_across_sweeps_when_the_fail_write_is_lost(
    harness,  # noqa: F811
    monkeypatch,
):
    """Same-operation dedup under the new per-operation key. The only way one
    operation is swept twice is a lost FAILED write (a terminal row leaves the
    due index), so that is the path driven here: the page is delivered, the
    FAILED move throttles, and the next sweep re-handles the SAME operation
    through the real ``_deduplicated`` wrapper and must not page again."""
    key = _refused_before_the_lease(harness)
    real = EntitlementStore.advance_generation
    state = {"tripped": False}

    def throttle_the_fail_once(self, *args, **kwargs):
        if kwargs.get("state") is OperationLifecycleState.FAILED and not state["tripped"]:
            state["tripped"] = True
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "UpdateItem")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(EntitlementStore, "advance_generation", throttle_the_fail_once)

    (first, first_alerts) = _sweep(harness.entitlements, now=_CLAIM_DEADLINE + timedelta(seconds=1))
    assert state["tripped"]
    assert first.errors == 1
    assert [a["reason"] for a in first_alerts] == ["abandoned_before_call"]
    assert harness.entitlements.read_operation_for_action(key).state is OperationLifecycleState.GRANT_PENDING

    (second, second_alerts) = _sweep(
        harness.entitlements, now=_CLAIM_DEADLINE + timedelta(minutes=5), sweep_id="sweep-2"
    )

    assert second_alerts == [], "the same operation must not page twice"
    assert second.failed_unattempted == 1
    assert harness.entitlements.read_operation_for_action(key).state is OperationLifecycleState.FAILED


def test_an_unknown_outcome_quarantine_pages_grant_unresolved_once(entitlements):
    delivered = []
    _grant_pending_with_lease(entitlements, lease_expires_at=NOW - timedelta(minutes=1))
    _mark_call_in_flight(entitlements)
    _run_sweep(entitlements, now=NOW, alert=lambda **f: delivered.append(f.get("operator_reason")))
    _run_sweep(
        entitlements, now=NOW + timedelta(minutes=5), alert=lambda **f: delivered.append(f.get("operator_reason"))
    )
    assert delivered.count("github_grant_unresolved") == 1


def test_the_default_alert_uses_the_operator_reason_it_is_given(monkeypatch):
    sent = []
    monkeypatch.setattr(
        "src.services.ops_notify.notify_operators", lambda client, **kw: sent.append(kw["reason"]) or True
    )
    monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: object())
    from src.github_jit.reconcile import _default_alert

    _default_alert(entitlement_key="k", grant_id="g", reason="x", operator_reason="github_grant_unresolved")
    _default_alert(entitlement_key="k", grant_id="g", reason="x")
    assert sent == ["github_grant_unresolved", "github_reconcile_sweep"]


# ---------------------------------------------------------------------------
# The pending pass's own two new open-row conditions.
# ---------------------------------------------------------------------------


def test_a_missing_approval_prompt_pages_once_and_a_failed_delivery_is_retried(pending_env):
    """R10: through _deduplicated, never an at-most-once marker."""
    from src.github_jit import reconcile

    pending_env.seed_intent("i4")
    pending_env.seed_approval("i4", due=NOW - timedelta(seconds=1), submitted_at=NOW - timedelta(minutes=11))
    pending_env.seed_submission_evidence("i4", submitted_at=NOW - timedelta(minutes=11))
    pending_env.alert_fails_once()
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=10)))
    assert pending_env.delivered_reasons == ["github_approval_post_failed"]


def test_an_open_dispatch_row_waiting_on_configuration_pages_once(pending_env):
    from src.github_jit import reconcile

    pending_env.seed_intent("i5")
    pending_env.seed_dispatch("i5", due=NOW - timedelta(seconds=1), last_reason="installation_unconfigured")
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert pending_env.delivered_reasons == ["github_dispatch_failed"]


def test_organization_not_configured_pages_like_the_installation_refusals(pending_env):
    from src.github_jit import reconcile

    assert "organization_not_configured" in reconcile._DISPATCH_CONFIGURATION_REFUSAL_REASONS  # noqa: SLF001
    pending_env.seed_intent("i5b")
    pending_env.seed_dispatch("i5b", due=NOW - timedelta(seconds=1), last_reason="organization_not_configured")
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert pending_env.delivered_reasons == ["github_dispatch_failed"]


def test_a_sent_dispatch_row_does_not_page(pending_env):
    from src.github_jit import reconcile

    pending_env.seed_intent("i6")
    pending_env.seed_dispatch("i6", due=NOW - timedelta(seconds=1), last_reason="sent")
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert pending_env.delivered_reasons == []


def test_a_transient_authority_error_dispatch_row_does_not_page(pending_env):
    """Fix round 1 (reviewer, Important 1): `last_reason="authority_error"`
    (Task 19b's own transient-fault backoff, `AUTHORITY_ERROR_BACKOFF`) is NOT
    a configuration refusal -- a DynamoDB blip retried a few minutes later is
    not an operator incident, and paging on every non-safe value (the old
    deny-list's shape) would duplicate existing alarms."""
    from src.github_jit import reconcile

    pending_env.seed_intent("i6b")
    pending_env.seed_dispatch("i6b", due=NOW - timedelta(seconds=1), last_reason="authority_error")
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert pending_env.delivered_reasons == []


def test_an_authority_error_page_cannot_silence_a_later_configuration_page(pending_env):
    """Fix round 1 (reviewer, Important 1): the two reasons must not share
    one incident key. `authority_error` never pages at all (see the test
    above), so this proves the STRONGER property directly relevant to the
    reviewer's concern: it never even OPENS an incident that a later, genuine
    configuration refusal on the SAME intent could then find already-claimed
    and silenced."""
    from src.github_jit import reconcile
    from src.github_jit import pending as pending_mod

    pending_env.seed_intent("i6c")
    pending_env.seed_dispatch("i6c", due=NOW - timedelta(seconds=1), last_reason="authority_error")
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert pending_env.delivered_reasons == []

    store = pending_env.authority_store
    pending_mod.PendingStore(store._table, pending_env._client).push_due(  # noqa: SLF001
        "i6c", NOW + timedelta(minutes=5), last_reason="installation_unconfigured"
    )
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert pending_env.delivered_reasons == ["github_dispatch_failed"], (
        "a prior authority_error row must not have claimed an incident that silences the real config page"
    )


def test_two_distinct_configuration_refusal_reasons_on_one_intent_each_page(pending_env):
    """Fix round 1 (reviewer, Important 1): `last_reason` rides in the
    incident `reason`, so an installation_unconfigured page followed by a
    LATER installation_organization_mismatch page on the SAME intent are
    different incidents -- sharing one key would let the first delivered
    page silence the second, distinct operator cause."""
    from src.github_jit import reconcile
    from src.github_jit import pending as pending_mod

    pending_env.seed_intent("i6d")
    pending_env.seed_dispatch("i6d", due=NOW - timedelta(seconds=1), last_reason="installation_unconfigured")
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert pending_env.delivered_reasons == ["github_dispatch_failed"]

    store = pending_env.authority_store
    pending_mod.PendingStore(store._table, pending_env._client).push_due(  # noqa: SLF001
        "i6d", NOW + timedelta(minutes=5), last_reason="installation_organization_mismatch"
    )
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert pending_env.delivered_reasons == ["github_dispatch_failed", "github_dispatch_failed"], (
        "a different last_reason on the same intent is a DIFFERENT incident and must page again"
    )


def test_a_nine_minute_old_submission_does_not_page(pending_env):
    """Fix round 1 (reviewer, Important 3): the `APPROVAL_POST_ALERT_AFTER`
    (10 minute) guard is load-bearing on its own -- a row 9 minutes past
    submission must not page, proven directly rather than only through the
    11-minute positive case above (which a deleted guard would also pass)."""
    from src.github_jit import reconcile

    pending_env.seed_intent("i7")
    pending_env.seed_approval("i7", due=NOW - timedelta(seconds=1), submitted_at=NOW - timedelta(minutes=9))
    pending_env.seed_submission_evidence("i7", submitted_at=NOW - timedelta(minutes=9))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert pending_env.delivered_reasons == []


def test_a_prompt_already_posted_does_not_page(pending_env):
    """Fix round 1 (reviewer, Important 3): the `EVIDENCE#slack_approval`
    guard is load-bearing on its own -- a row well past the 10-minute window
    whose prompt WAS successfully posted and confirmed must not page, proven
    directly (a deleted guard passed all 61 tests before this one was added)."""
    from src.github_jit import reconcile

    pending_env.seed_intent("i8")
    pending_env.seed_approval("i8", due=NOW - timedelta(seconds=1), submitted_at=NOW - timedelta(minutes=11))
    pending_env.seed_submission_evidence("i8", submitted_at=NOW - timedelta(minutes=11))
    pending_env.seed_slack_approval_evidence("i8", now=NOW - timedelta(minutes=10))
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert pending_env.delivered_reasons == []


# ---------------------------------------------------------------------------
# Fix round 1 (reviewer, Important 5, Task 22a CARRY): per-row isolation and
# head-of-line starvation detection.
# ---------------------------------------------------------------------------


def test_a_poisoned_row_does_not_abort_the_pass_and_is_counted_as_an_error(pending_env, monkeypatch):
    """A genuinely poisoned row (a `submission` evidence whose `submitted_at`
    is not a parseable ISO datetime, making `_alert_if_approval_post_missing`
    raise `ValueError`) must not abort the whole pass -- a healthy row queued
    AFTER it must still be processed (invoked/nudged) in the SAME pass."""
    from src.github_jit import followup_nudge, reconcile

    nudged = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: nudged.append(intent_id) or True)

    pending_env.seed_intent("i9")
    pending_env.seed_approval("i9", due=NOW - timedelta(seconds=1), submitted_at=NOW - timedelta(minutes=11))
    pending_env.seed_poisoned_submission_evidence("i9", now=NOW - timedelta(minutes=11))

    pending_env.seed_intent("i10")
    pending_env.seed_dispatch("i10", due=NOW - timedelta(seconds=1))

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))

    assert "i10" in nudged, "the healthy row queued behind the poisoned one must still be processed"
    assert result.errors >= 1, "the poisoned row must be counted as an error, not silently dropped"
    assert result.processed == 2


def test_a_capped_pass_does_not_page_on_its_own_first_occurrence(pending_env, monkeypatch):
    """The FIRST capped pass has nothing published to compare its head
    against -- it must not page (there is no evidence of starvation yet,
    only that the backlog is large, which an ordinary healthy backlog does
    too)."""
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)

    for i in range(reconcile.PENDING_PASS_ITEM_CAP + 5):
        pending_env.seed_intent(f"cap-{i}")
        pending_env.seed_approval(f"cap-{i}", due=NOW - timedelta(seconds=1))

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))

    assert "github_pending_pass_starved" not in pending_env.delivered_reasons


def test_two_consecutive_capped_passes_with_an_unmoved_head_page_starvation(pending_env, monkeypatch):
    """The SECOND consecutive capped pass, with the SAME head row at the
    SAME `pending_due_at` (nothing ahead of it ever cleared between the two
    passes), pages `github_pending_pass_starved` exactly once."""
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)

    for i in range(reconcile.PENDING_PASS_ITEM_CAP + 5):
        pending_env.seed_intent(f"cap-{i}")
        pending_env.seed_approval(f"cap-{i}", due=NOW - timedelta(seconds=1))

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert "github_pending_pass_starved" not in pending_env.delivered_reasons

    # A SECOND PASS OVER THE SAME UNCHANGED ROWS: none of them advanced their
    # own `pending_due_at` between passes (this fixture's `pending_query`
    # re-pages the SAME index every call, exactly like a real GSI would if
    # nothing behind the head ever re-drove it forward), so the head is
    # identical both times.
    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert pending_env.delivered_reasons.count("github_pending_pass_starved") == 1


def test_a_healthy_draining_backlog_hitting_the_cap_twice_does_not_page(pending_env, monkeypatch):
    """The property this whole mechanism must NOT flag: an ordinary large
    backlog whose head row DOES advance between two capped passes (its
    `pending_due_at` moved forward, because something ahead of it was
    genuinely cleared) is healthy, not starved, even though both passes hit
    the cap."""
    from src.github_jit import followup_nudge, pending as pending_mod, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)

    for i in range(reconcile.PENDING_PASS_ITEM_CAP + 5):
        pending_env.seed_intent(f"cap-{i}")
        pending_env.seed_approval(f"cap-{i}", due=NOW - timedelta(seconds=1))

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert "github_pending_pass_starved" not in pending_env.delivered_reasons

    # ADVANCE THE HEAD: push the very first row (whichever `pending_query`
    # yields first, deterministically the lexicographically-smallest
    # `pending_due_at`/id under this fixture's real GSI ordering) further out,
    # simulating it having been genuinely re-driven forward since the last
    # pass -- a different row is now the head, at a DIFFERENT due time.
    store = pending_env.authority_store
    first_id = next(iter(pending_env.pending_query(NOW)))
    pending_mod.PendingStore(store._table, pending_env._client).push_due(  # noqa: SLF001
        first_id, NOW + timedelta(hours=1), last_reason="dispatch_test_advance"
    )

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert "github_pending_pass_starved" not in pending_env.delivered_reasons


def test_a_head_row_that_stays_first_but_whose_due_time_moved_does_not_page(pending_env, monkeypatch):
    """Fix round 3 (reviewer re-review): round 2's version of this test was
    VACUOUS -- every row shared the identical `due=NOW - 1s`, and pushing
    the head to `NOW + 1s` made it LATER than every other row, so it
    silently became the LAST due row rather than staying first. The
    published head id therefore changed anyway (`cap-0` -> `cap-1`), and a
    mutation collapsing the comparison in `_alert_if_pending_head_starved`
    to `head_intent_id` alone (dropping `head_pending_due_at`) still passed
    all 76 tests, because the id itself already differed for an unrelated
    reason.

    FIXED: `cap-0` is seeded 9 SECONDS EARLIER than every other row, and
    then pushed only 5 SECONDS LATER than its own original due time --
    still comfortably earlier than every other row's `due`, so it remains
    the head on BOTH passes while its OWN `pending_due_at` genuinely
    changes. This is what actually pins the comparison as
    `(head_intent_id, head_pending_due_at)` together, not `head_intent_id`
    alone (an id-only comparison would wrongly call THIS shape starved,
    because the id is identical across both passes)."""
    from src.github_jit import followup_nudge, pending as pending_mod, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)

    pending_env.seed_intent("cap-0")
    pending_env.seed_approval("cap-0", due=NOW - timedelta(seconds=10))
    for i in range(1, reconcile.PENDING_PASS_ITEM_CAP + 5):
        pending_env.seed_intent(f"cap-{i}")
        pending_env.seed_approval(f"cap-{i}", due=NOW - timedelta(seconds=1))

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))
    assert "github_pending_pass_starved" not in pending_env.delivered_reasons

    # THE PUBLISHED HEAD, not just the pager's own ordering -- this is the
    # durable row `_alert_if_pending_head_starved`/`publish_pending_head_status`
    # actually compare, so asserting on it (rather than only on
    # `pending_query`'s first id) is what proves cap-0 was genuinely
    # recorded as the head after the FIRST capped pass.
    published_before = pending_env.entitlement_store.read_pending_head_status()
    assert published_before is not None
    assert published_before.head_intent_id == "cap-0", (
        "the test's own premise -- cap-0 must genuinely be the published head before the push"
    )

    store = pending_env.authority_store
    # PUSH cap-0's OWN DUE TIME 5 SECONDS LATER THAN ITS ORIGINAL -- still 6
    # seconds earlier than every OTHER seeded row's `due` (NOW - 1s), so
    # `cap-0` remains the head on the next pass, but its `pending_due_at` is
    # no longer the value this pass published.
    pending_mod.PendingStore(store._table, pending_env._client).push_due(  # noqa: SLF001
        "cap-0", NOW - timedelta(seconds=5), last_reason="dispatch_test_advance"
    )

    second_head = next(iter(pending_env.pending_query(NOW + timedelta(minutes=5))))
    assert second_head == "cap-0", "cap-0 must STILL be the head after the push, or this test proves nothing"

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW + timedelta(minutes=5)))
    assert "github_pending_pass_starved" not in pending_env.delivered_reasons

    published_after = pending_env.entitlement_store.read_pending_head_status()
    assert published_after is not None
    assert published_after.head_intent_id == "cap-0", (
        "the published head must still be cap-0 after the second pass -- the same row, a moved due time"
    )
    assert published_after.head_pending_due_at != published_before.head_pending_due_at, (
        "the whole point of this test is that the due time GENUINELY CHANGED between the two publishes"
    )


def _capped_env(pending_env, monkeypatch):
    """Shared arrangement for the two head-status-isolation tests below: a
    genuinely capped pass (so the head-status block is reached at all), with
    `followup_nudge.nudge` stubbed so the per-row work itself never raises."""
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    for i in range(reconcile.PENDING_PASS_ITEM_CAP + 5):
        pending_env.seed_intent(f"cap-{i}")
        pending_env.seed_approval(f"cap-{i}", due=NOW - timedelta(seconds=1))
    return pending_env


def test_a_failed_head_status_read_does_not_raise_out_of_the_pass(pending_env, monkeypatch, caplog):
    """Fix round 3 (reviewer re-review, item 2): `_alert_if_pending_head_starved`
    reads `entitlement_store.read_pending_head_status()` -- a raise there
    (a throttle, a transient DynamoDB fault) must be caught by the
    surrounding try/except (`reconcile.py` ~:1382-1401), counted into
    `errors`, and logged, NEVER propagated out of `reconcile_pending_work`
    (whose caller, `app_github_reconcile.lambda_handler`, treats any
    exception from this function as "the whole pending pass failed")."""
    from src.github_jit import reconcile

    _capped_env(pending_env, monkeypatch)

    def _boom():
        raise RuntimeError("simulated DynamoDB throttle")

    monkeypatch.setattr(pending_env.entitlement_store, "read_pending_head_status", _boom)

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))

    assert result.errors >= 1, "the failed head-status read must be counted as an error"
    assert "github_jit.reconcile.pending_head_status_failed" in caplog.text
    assert "exception_class=RuntimeError" in caplog.text


def test_a_failed_head_status_publish_does_not_raise_out_of_the_pass(pending_env, monkeypatch, caplog):
    """Fix round 3 (reviewer re-review, item 2), the companion path:
    `entitlement_store.publish_pending_head_status(...)` -- reached only
    AFTER `_alert_if_pending_head_starved` returns normally -- must be
    caught by the SAME try/except when IT raises, not just when the read
    above does."""
    from src.github_jit import reconcile

    _capped_env(pending_env, monkeypatch)

    def _boom(**_kwargs):
        raise RuntimeError("simulated DynamoDB throttle")

    monkeypatch.setattr(pending_env.entitlement_store, "publish_pending_head_status", _boom)

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=NOW))

    assert result.errors >= 1, "the failed head-status publish must be counted as an error"
    assert "github_jit.reconcile.pending_head_status_failed" in caplog.text
    assert "exception_class=RuntimeError" in caplog.text


# ---------------------------------------------------------------------------
# THE STUCK IN-FLIGHT DETECTOR. The due index cannot find an in-flight row
# that carries no due attributes, so the sweep also Scans the base table for
# them. These tests drive the real store through moto; rows are produced by
# the same store calls production makes, never by writing attributes.
# ---------------------------------------------------------------------------

_LEGACY_AGE = timedelta(days=4)


def _legacy_leaseless_grant_row(entitlements, dynamodb, *, key: str = KEY, now: datetime = NOW - _LEGACY_AGE):
    """EXACTLY the prod row shape (ENT#81000001/840000001/85000001): generation
    7, GRANT_PENDING/NOT_ATTEMPTED, ``resolution_reason=
    broker_operation_superseded``, and NO lease or due attributes -- reached
    the way production reached it, through ``begin_operation``'s REUSE path
    (which REMOVEs the lease attributes when none is passed)."""
    for index in range(3):
        begun = entitlements.begin_operation(
            key,
            operation_id=f"op_n_{index}",
            nonce=f"n-{index}",
            state=OperationLifecycleState.GRANT_PENDING,
            now=now,
        )
        entitlements.advance_generation(
            key,
            operation_id=begun.operation.operation_id,
            expected_generation=begun.operation.generation,
            state=OperationLifecycleState.FAILED,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=now,
        )
    begun = entitlements.begin_operation(
        key, operation_id="op_n_e321747e", nonce="n-final", state=OperationLifecycleState.GRANT_PENDING, now=now
    )
    entitlements.record_refusal_reason(
        key,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        reason="broker_operation_superseded",
        now=now,
    )
    raw = _raw_operation(dynamodb, key)
    assert raw["generation"]["N"] == "7"
    assert not {"lease_owner", "lease_expires_at", "due_shard", "due_at", "due_kind"} & raw.keys()
    assert entitlements.find_due(DueKind.LEASE, now=NOW + timedelta(days=30)) == []
    return begun.operation


def _invitation_style_row(entitlements, *, now: datetime):
    """grant.py's invitation path: GRANT_PENDING / UNKNOWN / manual_review,
    written with NO lease, so ``advance_generation`` REMOVEs the due attrs."""
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_n_invite",
        nonce="n-invite",
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner="worker-a",
        lease_expires_at=now + timedelta(seconds=30),
    )
    return entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=now,
        manual_review=True,
    )


def test_the_sweep_reaps_the_legacy_leaseless_row(entitlements, dynamodb):
    operation = _legacy_leaseless_grant_row(entitlements, dynamodb)

    (result, alerts) = _sweep(entitlements, now=NOW)

    assert [(a["reason"], a["grant_id"]) for a in alerts] == [("abandoned_before_call", operation.operation_id)]
    assert result.failed_unattempted == 1
    reaped = entitlements.read_operation_for_action(KEY)
    assert reaped.state is OperationLifecycleState.FAILED
    assert reaped.outcome is ProviderOutcome.NOT_ATTEMPTED
    assert reaped.resolution_reason == "broker_operation_superseded", "the worker's recorded reason must survive"
    assert reaped.generation == 8

    (second_result, second_alerts) = _sweep(entitlements, now=NOW + timedelta(minutes=5), sweep_id="sweep-2")

    assert second_alerts == []
    assert second_result.failed_unattempted == 0
    assert entitlements.scan_in_flight_operation_keys() == []


def test_the_detector_flags_an_invitation_row_without_writing(entitlements, dynamodb, caplog):
    stuck = _invitation_style_row(entitlements, now=NOW - timedelta(minutes=20))
    raw_before = _raw_operation(dynamodb)
    assert "due_at" not in raw_before, "precondition: the row is invisible to the due index"

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        (result, alerts) = _sweep(entitlements, now=NOW)

    assert [(a["reason"], a["grant_id"]) for a in alerts] == [("stuck_in_flight", stuck.operation_id)]
    assert result.errors == 1
    assert _raw_operation(dynamodb) == raw_before, "an UNKNOWN / manual-review row must never be written by the sweep"
    line = next(r.getMessage() for r in caplog.records if "reconcile.operation_stuck" in r.getMessage())
    assert f"entitlement_key={KEY}" in line
    assert f"operation_id={stuck.operation_id}" in line
    assert "manual_review=True" in line

    (_, second_alerts) = _sweep(entitlements, now=NOW + timedelta(minutes=5), sweep_id="sweep-2")
    assert second_alerts == [], "the same stuck operation must page once, not every pass"


def test_the_detector_ignores_a_fresh_or_live_row(entitlements, dynamodb):
    other_key = "org-1/repo-1/gh-2"
    # (a) lease-less and only two minutes old: an old-version worker mid-flight
    entitlements.begin_operation(
        KEY,
        operation_id="op_fresh",
        nonce="fresh",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW - timedelta(minutes=2),
    )
    # (b) a LIVE lease on a row last transitioned two hours ago
    entitlements.begin_operation(
        other_key,
        operation_id="op_live",
        nonce="live",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW - timedelta(hours=2),
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    raw_before = (_raw_operation(dynamodb), _raw_operation(dynamodb, other_key))

    (result, alerts) = _sweep(entitlements, now=NOW)

    assert alerts == []
    assert result.errors == 0
    assert (_raw_operation(dynamodb), _raw_operation(dynamodb, other_key)) == raw_before


def test_the_detector_does_not_double_process_a_lease_stream_row(entitlements):
    """A row the LEASE stream already handled this pass must not be handled
    again by the Scan. The alert FAILS here so the row stays GRANT_PENDING with
    a dead lease and an old ``updated_at``: re-processing it would page a
    second time (and attempt a second reap)."""
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    _grant_pending_with_lease(
        entitlements, lease_expires_at=NOW - timedelta(minutes=30), now=NOW - timedelta(minutes=40)
    )
    calls = []

    def failing_alert(**fields):
        calls.append(fields["reason"])
        raise RuntimeError("Slack outage")

    result = reconcile_due_work(
        entitlement_store=entitlements,
        sqs_client=FakeQueue(),
        revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/cloud-access-bot-github-revoke",
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        sweep_id="sweep-1",
        now=NOW,
        alert=failing_alert,
    )

    assert calls == ["abandoned_before_call"], "the LEASE pass handles it; the detector must skip a seen key"
    assert result.errors == 1


def test_a_scan_failure_is_counted_not_fatal(entitlements, monkeypatch, caplog):
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    grant = ManagedGrant(grant_id="grant-1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    _land_grant(entitlements, grant, generation=begun.operation.generation)

    def _throttled():
        raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "Scan")

    monkeypatch.setattr(entitlements, "scan_in_flight_operation_keys", _throttled)
    published = []
    real_publish = entitlements.publish_cleanup_status
    monkeypatch.setattr(
        entitlements,
        "publish_cleanup_status",
        lambda **kwargs: published.append(kwargs) or real_publish(**kwargs),
    )
    queue = FakeQueue()

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        (result, alerts) = _sweep(entitlements, now=_aware(5), queue=queue)

    assert result.errors >= 1
    assert any("reconcile.stuck_scan_failed" in r.getMessage() for r in caplog.records)
    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "grant-1"}], "the EXPIRY stream must still run"
    assert [a["reason"] for a in alerts] == ["overdue_expiry"]
    assert len(published) == 1, "the pass must still publish its cleanup status"


def test_the_detector_reaps_only_a_leaseless_not_attempted_non_manual_review_grant(entitlements):
    """The reap is narrow: an UNKNOWN outcome must never be auto-failed, so a
    lease-less, stale GRANT_PENDING row with a recorded call stays alert-only."""
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_unknown",
        nonce="n-unknown",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW - timedelta(hours=1),
        lease_owner="worker-a",
        lease_expires_at=NOW - timedelta(minutes=50),
    )
    entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=NOW - timedelta(hours=1),
    )

    (_, alerts) = _sweep(entitlements, now=NOW)

    assert [a["reason"] for a in alerts] == ["stuck_in_flight"]
    operation = entitlements.read_operation_for_action(KEY)
    assert operation.state is OperationLifecycleState.GRANT_PENDING
    assert operation.outcome is ProviderOutcome.UNKNOWN


def test_the_detector_never_reaps_a_revocation(entitlements, dynamodb):
    """The reap is for GRANT_PENDING only: a stale revocation is a human's call."""
    entitlements.begin_operation(
        KEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW - timedelta(minutes=20),
    )
    raw_before = _raw_operation(dynamodb)

    (result, alerts) = _sweep(entitlements, now=NOW)

    assert [a["reason"] for a in alerts] == ["stuck_in_flight"]
    assert result.failed_unattempted == 0
    assert _raw_operation(dynamodb) == raw_before


def test_the_detector_never_reaps_a_manual_review_not_attempted_grant(entitlements, dynamodb):
    """A held-for-review row is a human's decision even when no call was issued."""
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_held",
        nonce="n-held",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW - timedelta(minutes=20),
        lease_owner="worker-a",
        lease_expires_at=NOW - timedelta(minutes=19),
    )
    entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW - timedelta(minutes=20),
        manual_review=True,
    )
    raw_before = _raw_operation(dynamodb)
    assert "due_at" not in raw_before, "precondition: the row is invisible to the due index"

    (result, alerts) = _sweep(entitlements, now=NOW)

    assert [a["reason"] for a in alerts] == ["stuck_in_flight"]
    assert result.failed_unattempted == 0
    assert _raw_operation(dynamodb) == raw_before


def test_a_corrupt_stuck_row_is_counted_not_fatal(entitlements, monkeypatch, caplog):
    """One row that cannot be deserialised must not abort the pass."""
    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_grant-1",
        nonce="grant-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=_aware(1),
    )
    grant = ManagedGrant(grant_id="grant-1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    entitlements.save_first_baseline(KEY, _absent_baseline(), now=NOW)
    _land_grant(entitlements, grant, generation=begun.operation.generation)

    monkeypatch.setattr(entitlements, "scan_in_flight_operation_keys", lambda: ["org-1/repo-1/gh-corrupt"])

    real_read = entitlements.read_operation_for_action

    def _corrupt(key):
        if key == "org-1/repo-1/gh-corrupt":
            raise ValueError("unparseable timestamp")
        return real_read(key)

    monkeypatch.setattr(entitlements, "read_operation_for_action", _corrupt)
    published = []
    real_publish = entitlements.publish_cleanup_status
    monkeypatch.setattr(
        entitlements,
        "publish_cleanup_status",
        lambda **kwargs: published.append(kwargs) or real_publish(**kwargs),
    )
    queue = FakeQueue()

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        (result, alerts) = _sweep(entitlements, now=_aware(5), queue=queue)

    assert result.errors >= 1
    assert any(
        "reconcile.stuck_row_failed" in r.getMessage() and "entitlement_key=org-1/repo-1/gh-corrupt" in r.getMessage()
        for r in caplog.records
    )
    assert queue.sent == [{"entitlement_key": KEY, "grant_id": "grant-1"}], "the EXPIRY stream must still run"
    assert [a["reason"] for a in alerts] == ["overdue_expiry"]
    assert len(published) == 1, "the pass must still publish its cleanup status"


def test_the_handler_logs_pass_degraded_only_when_the_backlog_is_nonzero(monkeypatch, caplog):
    from src import app_github_reconcile
    from src.github_jit.team_reconcile import TeamSweepResult

    class _Degraded(_EmptySweep):
        errors = 1

    class _Enqueued(_EmptySweep):
        enqueued = 2

    monkeypatch.setenv("GITHUB_REVOKE_QUEUE_URL", "https://sqs.example/q")
    monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", AUTHORITY_TABLE)
    monkeypatch.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", "cloud-access-bot-github-authority")
    monkeypatch.setattr(app_github_reconcile, "_build_clients", lambda: {"entitlement_store": None})
    monkeypatch.setattr(
        "src.github_jit.reconcile.reconcile_pending_work",
        lambda **_: type(
            "Pending", (), {"processed": 0, "dispatched": 0, "nudged": 0, "skipped": 0, "errors": 0, "unsupported": 0}
        )(),
    )
    # The team pass is not what this test is about, and it logs the same token.
    monkeypatch.setattr(app_github_reconcile, "_build_team_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.team_reconcile.sweep_team_grants", lambda **_: TeamSweepResult())

    def _degraded_lines(result):
        caplog.clear()
        monkeypatch.setattr("src.github_jit.reconcile.reconcile_due_work", lambda **_: result())
        with caplog.at_level(logging.INFO):
            app_github_reconcile.lambda_handler({}, _Ctx())
        return [r for r in caplog.records if "github_jit.reconcile.pass_degraded" in r.getMessage()]

    assert _degraded_lines(_EmptySweep) == []
    for result in (_Degraded, _Enqueued):
        records = _degraded_lines(result)
        assert len(records) == 1
        assert records[0].levelno == logging.ERROR, "the metric filter is only useful on a line operators already read"
    assert "errors=1 enqueued=0" in _degraded_lines(_Degraded)[0].getMessage()


# ---------------------------------------------------------------------------
# ROWS OF AN UNKNOWN KIND. A newer release that was rolled back may leave some.
# ---------------------------------------------------------------------------


def _mark_kind(env, intent_id: str, kind: str = "not-a-kind") -> None:
    from src.github_jit import pending as pending_mod

    env._client.update_item(  # noqa: SLF001
        TableName=AUTHORITY_TABLE,
        Key={"pk": {"S": f"INTENT#{intent_id}"}, "sk": {"S": pending_mod.PENDING_SK}},
        UpdateExpression="SET target_kind = :kind",
        ExpressionAttributeValues={":kind": {"S": kind}},
    )


def _small_cap(monkeypatch, cap: int = 3) -> int:
    from src.github_jit import reconcile

    monkeypatch.setattr(reconcile, "PENDING_PASS_ITEM_CAP", cap)
    return cap


def _count_pending_reads(env, monkeypatch) -> list[str]:
    reads: list[str] = []
    real = env.authority_store.read_pending

    def counting(intent_id):
        reads.append(intent_id)
        return real(intent_id)

    monkeypatch.setattr(env.authority_store, "read_pending", counting)
    return reads


@pytest.mark.parametrize("kind", ["not-a-kind", "Team"])
@pytest.mark.parametrize("phase", ["approval", "dispatch"])
def test_a_due_row_of_an_unknown_kind_is_skipped_quietly(pending_env, monkeypatch, phase, kind):
    """Each row is seeded so that handling it as a repository row WOULD alert:
    an old unposted approval prompt, or a configuration refusal."""
    from src.github_jit import reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    due = PENDING_NOW - timedelta(seconds=1)
    if phase == "approval":
        old = PENDING_NOW - timedelta(minutes=11)
        pending_env.seed_approval("t1", due=due, submitted_at=old)
        pending_env.seed_submission_evidence("t1", submitted_at=old)
    else:
        pending_env.seed_dispatch("t1", due=due, last_reason="installation_unconfigured")
    _mark_kind(pending_env, "t1", kind)

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result == reconcile.PendingSweepResult(unsupported=1)
    assert pending_env.invokes == []
    assert pending_env.delivered_reasons == []


def test_a_backlog_of_unknown_rows_does_not_delay_repository_rows(pending_env, monkeypatch):
    from src.github_jit import reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    cap = _small_cap(monkeypatch)
    for i in range(cap):
        pending_env.seed_dispatch(f"unknown-{i}", due=PENDING_NOW - timedelta(minutes=10, seconds=-i))
        _mark_kind(pending_env, f"unknown-{i}")
    pending_env.seed_dispatch("repo", due=PENDING_NOW - timedelta(seconds=1))

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result == reconcile.PendingSweepResult(processed=1, dispatched=1, nudged=1, unsupported=cap)
    assert pending_env.invokes == [
        ("cloud-access-bot-github-authority", None),
        ("cloud-access-bot-slack-boundary", "live"),
    ]


def test_an_unknown_row_at_the_head_never_pages_as_starved(pending_env, monkeypatch):
    """The repository head moves between the two capped passes, so only an unknown
    row wrongly taken as head could look starved."""
    from src.github_jit import followup_nudge, pending as pending_mod, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    cap = _small_cap(monkeypatch)
    pending_env.seed_approval("unknown", due=PENDING_NOW - timedelta(minutes=10))
    _mark_kind(pending_env, "unknown")
    for i in range(cap + 2):
        pending_env.seed_intent(f"repo-{i}")
        pending_env.seed_approval(f"repo-{i}", due=PENDING_NOW - timedelta(minutes=5, seconds=-i))

    first = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))
    assert pending_env.entitlement_store.read_pending_head_status().head_intent_id == "repo-0"

    store = pending_env.authority_store
    pending_mod.PendingStore(store._table, pending_env._client).push_due(  # noqa: SLF001
        "repo-0", PENDING_NOW + timedelta(hours=1), last_reason="dispatch_test_advance"
    )
    second = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW + timedelta(minutes=5)))

    assert (first.processed, second.processed) == (cap, cap)
    assert (first.errors, second.errors) == (0, 0)
    assert pending_env.entitlement_store.read_pending_head_status().head_intent_id == "repo-1"
    assert "github_pending_pass_starved" not in pending_env.delivered_reasons


def test_the_pass_stops_after_twice_the_cap_in_rows_read(pending_env, monkeypatch, caplog):
    from src.github_jit import reconcile

    cap = _small_cap(monkeypatch)
    for i in range(3 * cap):
        pending_env.seed_approval(f"unknown-{i}", due=PENDING_NOW - timedelta(minutes=10, seconds=-i))
        _mark_kind(pending_env, f"unknown-{i}")
    reads = _count_pending_reads(pending_env, monkeypatch)

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert len(reads) == 2 * cap
    assert result == reconcile.PendingSweepResult(unsupported=2 * cap, errors=1)
    assert pending_env.invokes == []
    logged = [r for r in caplog.records if "github_jit.reconcile.unsupported_backlog" in r.getMessage()]
    assert [r.levelno for r in logged] == [logging.ERROR]


def test_exactly_twice_the_cap_in_unknown_rows_is_not_a_backlog_error(pending_env, monkeypatch, caplog):
    from src.github_jit import reconcile

    cap = _small_cap(monkeypatch)
    for i in range(2 * cap):
        pending_env.seed_approval(f"unknown-{i}", due=PENDING_NOW - timedelta(minutes=10, seconds=-i))
        _mark_kind(pending_env, f"unknown-{i}")

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result == reconcile.PendingSweepResult(unsupported=2 * cap)
    assert "unsupported_backlog" not in caplog.text


def test_a_row_whose_read_raises_is_counted_and_does_not_stop_the_pass(pending_env, monkeypatch):
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    pending_env.seed_approval("bad", due=PENDING_NOW - timedelta(minutes=2))
    pending_env.seed_approval("good", due=PENDING_NOW - timedelta(minutes=1))
    real = pending_env.authority_store.read_pending

    def read_pending(intent_id):
        if intent_id == "bad":
            raise RuntimeError("simulated throttle")
        return real(intent_id)

    monkeypatch.setattr(pending_env.authority_store, "read_pending", read_pending)

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result == reconcile.PendingSweepResult(processed=2, nudged=1, errors=1)


def test_a_repository_row_is_read_once_per_pass(pending_env, monkeypatch):
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    pending_env.seed_approval("a", due=PENDING_NOW - timedelta(minutes=2))
    pending_env.seed_approval("b", due=PENDING_NOW - timedelta(minutes=1))
    reads = _count_pending_reads(pending_env, monkeypatch)

    reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert reads == ["a", "b"]


# ---------------------------------------------------------------------------
# TEAM ROWS are handled like repository rows.
# ---------------------------------------------------------------------------


def test_team_rows_are_dispatched_and_nudged(pending_env, monkeypatch):
    from src.github_jit import reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    pending_env.seed_dispatch("t-dispatch", due=PENDING_NOW - timedelta(minutes=2), target_kind="team")
    pending_env.seed_approval("t-approval", due=PENDING_NOW - timedelta(minutes=1), target_kind="team")

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result == reconcile.PendingSweepResult(processed=2, dispatched=1, nudged=2, unsupported=0)
    assert pending_env.invokes == [
        ("cloud-access-bot-github-authority", None),
        ("cloud-access-bot-slack-boundary", "live"),
        ("cloud-access-bot-slack-boundary", "live"),
    ]


def test_an_unknown_kind_is_counted_and_reported(pending_env, monkeypatch, caplog):
    from src import app_github_reconcile
    from src.github_jit.team_reconcile import TeamSweepResult

    pending_env.seed_approval("u1", due=datetime.now(UTC) - timedelta(minutes=1))
    _mark_kind(pending_env, "u1")
    monkeypatch.setattr(
        app_github_reconcile, "_build_clients", lambda: {"entitlement_store": pending_env.entitlement_store}
    )
    monkeypatch.setattr("src.github_jit.reconcile.reconcile_due_work", lambda **_: _EmptySweep())
    clients = pending_env.kwargs(now=PENDING_NOW)
    del clients["now"], clients["entitlement_store"]
    monkeypatch.setattr(app_github_reconcile, "_build_pending_clients", lambda: clients)
    monkeypatch.setattr(app_github_reconcile, "_build_team_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.team_reconcile.sweep_team_grants", lambda **_: TeamSweepResult())

    with caplog.at_level(logging.INFO):
        returned = app_github_reconcile.lambda_handler({}, _Ctx())

    assert returned["pending_unsupported"] == 1
    lines = [r.getMessage() for r in caplog.records if "pending_pass_complete" in r.getMessage()]
    assert lines == [
        "github_jit.reconcile.pending_pass_complete processed=0 dispatched=0 nudged=0 skipped=0 errors=0 unsupported=1"
    ]
    assert "github_jit.reconcile.pass_degraded" not in caplog.text, "one unknown row is not a backlog"


def test_an_unsupported_backlog_still_reports_a_starved_head(pending_env, monkeypatch, caplog):
    """The stuck row is the oldest due, so it is read before the unknown rows
    use up the read limit. A row behind them is never read and cannot be head."""
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    pending_env.seed_intent("stuck")
    pending_env.seed_approval("stuck", due=PENDING_NOW - timedelta(minutes=30))
    for i in range(2 * reconcile.PENDING_PASS_ITEM_CAP):
        pending_env.seed_approval(f"unknown-{i}", due=PENDING_NOW - timedelta(minutes=10))
        _mark_kind(pending_env, f"unknown-{i}")

    with caplog.at_level(logging.ERROR, logger="src.github_jit.reconcile"):
        first = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))
        assert pending_env.delivered_reasons == []
        reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW + timedelta(minutes=5)))

    assert first.errors == 1
    assert pending_env.delivered_reasons == ["github_pending_pass_starved"]
    assert pending_env.entitlement_store.read_pending_head_status().head_intent_id == "stuck"
    degraded = [r for r in caplog.records if "github_jit.reconcile.pass_degraded" in r.getMessage()]
    assert [r.levelno for r in degraded] == [logging.ERROR, logging.ERROR]


def test_a_failed_read_takes_the_head_slot_without_a_due_time(pending_env, monkeypatch):
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    cap = _small_cap(monkeypatch)
    pending_env.seed_approval("bad", due=PENDING_NOW - timedelta(minutes=10))
    for i in range(cap):
        pending_env.seed_approval(f"good-{i}", due=PENDING_NOW - timedelta(minutes=5, seconds=-i))
    real = pending_env.authority_store.read_pending

    def read_pending(intent_id):
        if intent_id == "bad":
            raise RuntimeError("simulated throttle")
        return real(intent_id)

    monkeypatch.setattr(pending_env.authority_store, "read_pending", read_pending)

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert result == reconcile.PendingSweepResult(processed=cap, nudged=cap - 1, errors=1)
    assert pending_env.entitlement_store.read_pending_head_status() is None


def test_a_team_list_push_back_does_not_page_here(pending_env, monkeypatch):
    from src.github_jit import reconcile

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    pending_env.seed_team_intent("t1")
    pending_env.seed_dispatch(
        "t1", due=PENDING_NOW - timedelta(seconds=1), last_reason="team_unavailable", target_kind="team"
    )

    result = reconcile.reconcile_pending_work(**pending_env.kwargs(now=PENDING_NOW))

    assert pending_env.delivered_reasons == []
    assert result == reconcile.PendingSweepResult(processed=1, dispatched=1, nudged=1)
    assert pending_env.invokes[0] == ("cloud-access-bot-github-authority", None)


def test_the_starvation_alert_names_a_team_row(pending_env, monkeypatch):
    from src.github_jit import followup_nudge, reconcile

    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_kw: True)
    cap = _small_cap(monkeypatch)
    key = pending_env.seed_team_intent("t0")
    for i in range(cap + 1):
        pending_env.seed_approval(f"t{i}", due=PENDING_NOW - timedelta(minutes=5, seconds=-i), target_kind="team")
    alerts: list[dict] = []
    kwargs = pending_env.kwargs(now=PENDING_NOW) | {"alert": lambda **fields: alerts.append(fields)}

    reconcile.reconcile_pending_work(**kwargs)
    reconcile.reconcile_pending_work(**kwargs | {"now": PENDING_NOW + timedelta(minutes=5)})

    assert [(a["entitlement_key"], a["grant_id"], a["operator_reason"]) for a in alerts] == [
        (key, "t0", "github_pending_pass_starved")
    ]


def test_the_handler_builds_a_store_that_reads_team_requests(pending_env, monkeypatch):
    """Every alert names the request's entitlement, so the sweep's own store
    must be able to read a team request."""
    from src import app_github_reconcile

    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", "cloud-access-bot-github-authority")
    key = pending_env.seed_team_intent("t1")

    store = app_github_reconcile._build_pending_clients()["authority_store"]  # noqa: SLF001

    assert store.read_intent_for_action("t1").intent.entitlement_key() == key


# ---------------------------------------------------------------------------
# A RESERVATION WHOSE GRANT WILL NEVER LAND LEAVES THE DUE INDEX
# ---------------------------------------------------------------------------

_PAST_GRANT_DEADLINE = NOW + timedelta(hours=4, minutes=5)


def _refused_at_the_write(harness, kind):  # noqa: F811
    harness.publish_snapshots()
    if kind == "rejected":
        opener = RouteOpener(
            {_repo_route(): _repo_payload(), _put_route(): _json(422, {"message": "Validation Failed"})},
            graphql=[_saml_page(), _baseline_absent(), _baseline_absent()],
        )
    else:
        opener = RouteOpener(
            {_repo_route(): _repo_payload()},
            graphql=[_saml_page(), _baseline_absent(), _collaborators_page([_direct_edge("admin")])],
        )
    _run(harness, opener)
    assert _put_route() in opener.calls if kind == "rejected" else _put_route() not in opener.calls
    return harness.intent().entitlement_key()


@pytest.mark.parametrize("kind", ["rejected", "drifted"])
def test_a_refused_grants_reservation_stops_counting_once_it_falls_due(harness, kind):  # noqa: F811
    key = _refused_at_the_write(harness, kind)
    reservation = f"SCHEDULE#{grant_id_for(INTENT_ID)}"
    assert "due_at" in harness.item(key, reservation)

    (first, _) = _sweep(harness.entitlements, now=_PAST_GRANT_DEADLINE)
    (second, alerts) = _sweep(harness.entitlements, now=_PAST_GRANT_DEADLINE + timedelta(minutes=5))

    assert (first.errors, first.enqueued) == (0, 0)
    assert (second.errors, second.enqueued, alerts) == (0, 0, [])
    row = harness.item(key, reservation)
    assert not {"due_shard", "due_at", "due_kind"} & row.keys()
    assert row["grant_id"] == grant_id_for(INTENT_ID), "the record of the reservation stays"


def test_a_refused_requests_reservation_is_released_while_a_retry_is_active(harness):  # noqa: F811
    """Four hours refused, then eight hours granted on the same entitlement."""
    key = _refused_at_the_write(harness, "rejected")
    retry = harness.authorize(harness.intent(intent_id="intent-2", duration_hours=8))
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            f"GET /repos/{_ORG}/{REPO_NAME}/collaborators/{_LOGIN}/permission": _json(
                200, {"permission": "write", "role_name": "write"}
            ),
        },
        # The baseline is already stored, so there is no capture read.
        graphql=[_saml_page(), _baseline_absent(), _collaborators_page([_direct_edge("write")])],
    )
    assert _run(harness, opener, token=retry).outcome == "active"
    assert harness.entitlements.read_operation_for_action(key).state is OperationLifecycleState.ACTIVE

    (result, alerts) = _sweep(harness.entitlements, now=_PAST_GRANT_DEADLINE)

    assert (result.errors, result.enqueued, alerts) == (0, 0, [])
    assert "due_at" not in harness.item(key, f"SCHEDULE#{grant_id_for(INTENT_ID)}")
    assert "due_at" in harness.item(key, f"GRANT#{grant_id_for('intent-2')}")


def test_a_reservation_beside_an_unresolved_call_stays_due(harness):  # noqa: F811
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): _repo_payload(),
            _put_route(): _json(201, {"id": 7}),
            f"DELETE /repos/{_ORG}/{REPO_NAME}/invitations/7": (204, b""),
        },
        graphql=[_saml_page(), _baseline_absent(), _baseline_absent()],
    )
    assert _run(harness, opener).reason == "invitation_created"
    key = harness.intent().entitlement_key()

    (result, _) = _sweep(harness.entitlements, now=_PAST_GRANT_DEADLINE)

    assert result.errors >= 1
    assert "due_at" in harness.item(key, f"SCHEDULE#{grant_id_for(INTENT_ID)}")
