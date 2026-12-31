"""The GitHub JIT ENTITLEMENT store: verified baselines, active managed
grants, operation generations/leases, and the sharded due-time index the
recovery sweeps read (plan Task 4; design sections 3 and 6).

The other half of the authorization boundary. Everything here is state that
a compromised public handler must be unable to write -- baseline, expiry,
lease, revocation -- and the Terraform IAM in
infrastructure/terraform/github_jit.tf is what makes that structural.

Four properties are enforced by DynamoDB rather than by application code,
because in each case a local check would be defeated by the concurrency it
exists to survive:

1. FIRST-BASELINE EXCLUSIVITY. ``save_first_baseline`` is conditional on the
   baseline item not existing. Two concurrent first grants each observe the
   repository and try to save what they saw; the loser is TOLD (with the
   stored value attached) rather than overwriting. A baseline is what a
   later expiry restores, so the wrong one being saved is how this system
   deletes somebody's permanent role.
2. GENERATION FENCING. Every mutation carries
   ``ConditionExpression="generation = :expected"``. A slow predecessor
   cannot write once a successor has advanced past it. Design section 6 is
   explicit that DynamoDB fencing does not stop GitHub's own API call, which
   is why the caller must also quarantine ambiguous writes -- but the store
   at minimum refuses to record a conflicting outcome.
3. NONCE IDEMPOTENCE. ``begin_operation`` writes the operation and its nonce
   marker in ONE ``transact_write_items``. Design section 4 step 3: "Replay
   is idempotent, not a new grant." A replay returns the ORIGINAL operation
   at its CURRENT state -- it never rolls an ACTIVE entitlement back to
   GRANT_PENDING, which would re-enqueue a grant that already happened.
4. STRONGLY CONSISTENT READS BEFORE ACTION. Every ``*_for_action`` method
   passes ``ConsistentRead=True``. The due-time GSI is KEYS_ONLY precisely
   so that it CANNOT be acted on: a sweep gets an identity to re-read, never
   a role or a state to act on, because GSIs are eventually consistent.

THE TRI-STATE. ``DirectBaseline`` has three states and a missing DynamoDB
attribute reads back as absent -- which is exactly how UNKNOWN silently
becomes ABSENT and a permanent role gets deleted at expiry. So
``baseline_state`` is ALWAYS written explicitly, and a stored item lacking
it raises ``CorruptBaselineItem`` rather than defaulting to anything.

TTL. No ``ttl`` attribute is written anywhere in this module, and the
entitlement table declares no TTL at all. Expiry is driven by EventBridge
schedules and the reconciliation sweep (Tasks 16/19/20); DynamoDB TTL is
best-effort and up to 48 hours late.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError

from src.github_jit.models import (
    TERMINAL_STATES,
    DirectBaseline,
    ManagedGrant,
    Operation,
    OperationLifecycleState,
    ProviderOutcome,
)

logger = logging.getLogger(__name__)

#: The in-flight scan is a full-table filtered Scan, so its cost grows with the
#: table, not with the matches. A quarter of the reconcile function's 240 s
#: timeout is where it starts to matter.
IN_FLIGHT_SCAN_SLOW_SECONDS = 60.0

#: The only states in which a provider call may still be in flight, and so
#: the only ones that block a new operation for the same entitlement. Notably
#: NOT ACTIVE: overlapping grants are required by design sections 6 and 8.
_IN_FLIGHT_STATES = frozenset(
    {
        OperationLifecycleState.GRANT_PENDING,
        OperationLifecycleState.REVOCATION_PENDING,
    }
)

_BASELINE_SK = "BASELINE"
_OPERATION_SK = "OPERATION"

#: The append-only audit row an administrator baseline import writes, in the
#: SAME transaction as the baseline itself. One fixed key per entitlement,
#: for the same reason the authority's cancellation evidence is one fixed key:
#: DynamoDB cannot ``ConditionCheck`` a prefix, and a second import attempt
#: must be rejected by the condition rather than appending a second row that
#: claims a write which did not happen.
_IMPORT_AUDIT_SK = "IMPORT_AUDIT"
_GRANT_SK_PREFIX = "GRANT#"
_NONCE_SK_PREFIX = "NONCE#"

#: One audit row per unfreeze, written in the same transaction as the clear.
_UNFREEZE_SK_PREFIX = "UNFREEZE#"

#: TASK 16. THE EXPIRY RESERVATION: the row that makes "we can always take it
#: back" true BEFORE any GitHub write happens. Its own item type, deliberately
#: NOT the ``GRANT#`` row, for three independent reasons:
#:
#: 1. ``record_active_grant`` writes ``GRANT#`` under
#:    ``attribute_not_exists`` (expiry is anchored once) and detects replay
#:    from that row's existence. A pre-created ``GRANT#`` would send every
#:    FIRST grant down the replay/InvalidOperationState path.
#: 2. A ``GRANT#`` row deserializes as a live ``ManagedGrant``, so a
#:    pre-landed one would inflate ``desired_direct_role`` -- the system
#:    would believe GitHub holds a role nobody has asked for yet.
#: 3. It keeps this task additive: no existing item type changes meaning.
#:
#: ONE RESERVATION PER GRANT, keyed by grant id like the grant row itself,
#: because overlapping grants are required by design sections 6 and 8 and a
#: shared row would let the second grant's write destroy the first's
#: deadline -- the exact defect the DueKind due-attribute split was a
#: Critical fix for.
_RESERVATION_SK_PREFIX = "SCHEDULE#"

#: TASK 20. AN OPEN OPERATOR INCIDENT, one row per distinct incident, written
#: by ``open_incident`` under ``attribute_not_exists`` so that exactly one
#: sweep is ever told it opened it. Keyed by incident rather than by
#: entitlement: a dedup key that collapsed every incident on an entitlement
#: into one row would silence a genuinely new problem while an unrelated one
#: stayed open.
_INCIDENT_SK_PREFIX = "INCIDENT#"

#: TASK 20. AN ADMINISTRATOR RESOLUTION AWAITING APPLICATION. The authority
#: records it; the sweep applies it, because only the sweep may transition an
#: operation (the authority holds no UpdateItem on this table, and Tasks 18/19
#: made the sweep -- not a second writer -- safe against live workers).
_RESOLUTION_SK_PREFIX = "RESOLUTION#"

#: TASK 20. THE CLEANUP STATUS ROW, on its OWN partition rather than an
#: entitlement's: it describes the system rather than any one entitlement, and
#: hanging it off an entitlement partition would tie the feature's admission
#: gate to the lifetime of an unrelated row.
_CLEANUP_STATUS_PK = "CLEANUP#status"
_CLEANUP_STATUS_SK = "STATUS"

#: TASK 22b (fix round 1, Important 5). THE PENDING PASS'S OWN HEAD-OF-LINE
#: MARKER, same shape as the cleanup status row above and for the same
#: reason: this state must survive across separate Lambda invocations (one
#: scheduled pass to the next), and the pending pass and the entitlement
#: table's own sweep already share this store -- a second table, or a second
#: IAM grant, would be an unearned widening for what is otherwise the exact
#: pattern `publish_cleanup_status`/`read_cleanup_status` already established.
#: ITS OWN PARTITION, not the authority table's: this pass holds no write
#: grant there at all (module docstring, CLAUDE.md's binding on this task),
#: and the entitlement table is where every other reconcile-owned durable
#: fact already lives.
_PENDING_HEAD_STATUS_PK = "PENDING_HEAD#status"
_PENDING_HEAD_STATUS_SK = "STATUS"

#: Default number of shards the due-time index is spread over. Sharding
#: exists because a single-partition GSI keyed on a constant would hot-spot
#: every expiry in the system onto one partition; the sweep fans out across
#: all shards, so this value may only be CHANGED alongside a migration
#: (a row written under shard N stays under shard N).
DEFAULT_DUE_SHARD_COUNT = 8


class EntitlementStoreError(Exception):
    """Base for every failure this store raises."""


class BaselineConflict(EntitlementStoreError):
    """A first-baseline save lost the conditional write to a DIFFERENT
    stored observation. Carries the stored baseline: the caller must refuse
    the mutation and surface it, never retry with its own value."""

    def __init__(self, message: str, stored: DirectBaseline | None = None) -> None:
        super().__init__(message)
        self.stored = stored


class CorruptBaselineItem(EntitlementStoreError):
    """A stored baseline item is missing its explicit state attribute.

    This is a LOUD failure by design. Defaulting a missing ``baseline_state``
    to ABSENT is the exact tri-state collapse this module exists to prevent:
    it would tell a later expiry that the user had no permanent direct role
    and that the bot's grant is safe to delete outright.
    """


class StaleGeneration(EntitlementStoreError):
    """A conditional write was refused because the stored generation had
    already moved past the one the caller expected."""


class OperationInFlight(StaleGeneration):
    """``begin_operation`` refused because another operation is still in
    flight for the entitlement. Carries the BLOCKING operation, so a caller
    that never got a claim (and so never learned the entitlement key's row)
    can tell a normal serialization from a stranded row nothing will release.

    A ``StaleGeneration`` subclass on purpose: every existing handler that
    catches ``StaleGeneration`` or ``EntitlementStoreError`` keeps matching,
    so this adds information and changes no behaviour.
    """

    def __init__(self, message: str, current: StoredOperation) -> None:
        super().__init__(message)
        self.current = current


class GrantConflict(EntitlementStoreError):
    """A grant redelivery carried DIFFERENT field values than the stored
    grant row. Carries the stored grant: never retry with your own values --
    the stored row is what expiry acts on."""

    def __init__(self, message: str, stored: ManagedGrant | None = None) -> None:
        super().__init__(message)
        self.stored = stored


class InvalidOperationState(EntitlementStoreError):
    """A write was refused because the operation was in the wrong lifecycle
    state for it, independently of its generation. Distinct from
    StaleGeneration: the caller is not behind, it is calling the wrong
    method for where the entitlement actually is."""


class OperationNotFound(EntitlementStoreError):
    """No operation row exists for that entitlement."""


class GrantStillInForce(EntitlementStoreError):
    """``unfreeze_entitlement`` refused: a grant of this entitlement is not
    revoked, or its row cannot be read. The live role may be the bot's own
    temporary one, and saving it as the baseline would make it permanent.
    """


class StaleObservation(EntitlementStoreError):
    """``unfreeze_entitlement`` refused: GitHub was not read after the
    operation last changed (or the reading is dated in the future), so it may
    show a role that has since been taken back.
    """


class GrantAdmissionRefused(EntitlementStoreError):
    """TASK 19. A NEW GRANT was refused for a reason that has nothing to do
    with serialization: the entitlement is not in a fit state to take on more
    managed access.

    Deliberately a distinct branch of the hierarchy from ``StaleGeneration``
    (which ``begin_operation`` already raises when an operation is in
    flight). A caller that collapsed the two would report "operation in
    flight" for a frozen entitlement, and an operator would wait for an
    in-flight call that does not exist.

    BOTH SUBCLASSES REFUSE **GRANTS ONLY**. Refusing a REVOCATION_PENDING
    begin would strand the very access the refusal is worried about -- an
    entitlement under manual reconciliation whose managed grants could never
    be cleaned up.
    """


class EntitlementFrozen(GrantAdmissionRefused):
    """Spec section 6: "Known unexpected direct-access changes suspend new
    grants for the entitlement and enter urgent manual reconciliation instead
    of clobbering another administrator's change."

    Cleared only by ``EntitlementStore.unfreeze_entitlement``, called by
    ``scripts/github_jit_unfreeze.py`` -- never by the passage of time and
    never by a worker, because nothing automated can establish that a human's
    out-of-band change was understood.
    """


class ExpiredWorkUndrained(GrantAdmissionRefused):
    """TASK 19. The brief: "Drain expired work before new grants."

    An unrevoked grant past its deadline means managed access is live that
    should already be gone. Stacking a new grant on top makes the restore
    target ambiguous (the overdue grant still counts toward
    ``desired_direct_role``) and hides the overdue one behind a fresh
    deadline, so the sweep's alert reads as an ordinary active entitlement.
    """


class ExpiryDeliveryNotReady(EntitlementStoreError):
    """TASK 16. A grant was refused because durable expiry delivery for it is
    not proven ready -- there is no reservation row, it has not been marked
    ready, or its anchored deadline is not the one the grant claims.

    This is the invariant the whole task exists for, and it is enforced by
    DYNAMODB (a ConditionExpression inside ``record_active_grant``'s
    transaction), not by a caller's earlier read. A caller that forgot to
    reserve, or read a reservation that a concurrent writer then changed,
    still cannot land a grant: if the grant lands and the schedule does not,
    access never expires.
    """


class DueKind(str, enum.Enum):
    """The logical stream a due-time row belongs to.

    ONE physical GSI serves both (AWS allows only one GSI creation per
    apply, and later tasks must reuse this index rather than adding more).
    The GSI is attribute-driven and table-wide, so the two streams live on
    DIFFERENT ITEM TYPES rather than competing for one slot:

    * EXPIRY due attributes live on each ``GRANT#<id>`` item.
    * LEASE due attributes live on the ``OPERATION`` item.

    They shared the operation item in an earlier cut, and each write
    destroyed the other: taking a revoke lease erased the expiry row, and a
    second overlapping grant erased the first grant's deadline entirely.

    * ``EXPIRY`` -- a managed grant's absolute deadline. Task 16 verifies
      durable expiry delivery against it; Task 19's five-minute
      reconciliation sweep finds overdue grants whose EventBridge schedule
      was lost.
    * ``LEASE`` -- an in-flight operation's worker lease deadline. Task 20
      recovers operations whose worker died mid-call, and the quarantine
      window for ambiguous writes is measured against the same rows.
    """

    EXPIRY = "expiry"
    LEASE = "lease"


@dataclasses.dataclass(frozen=True)
class DueItem:
    """One row the sweep must re-read.

    Deliberately carries NOTHING but identity and the due time. The GSI is
    KEYS_ONLY, so there is no role, state or outcome to hand over even if
    someone wanted to -- which is the structural form of "authoritative
    reads before action": a caller cannot decide a GitHub mutation from this
    object, it can only go and read the item consistently.
    """

    entitlement_key: str
    kind: DueKind
    due_at: datetime
    #: Set for EXPIRY rows (which live on GRANT items), None for LEASE rows
    #: (which live on the OPERATION item). This is the identity Task 19 needs
    #: to re-read the specific grant that is overdue -- with overlapping
    #: grants, "this entitlement is overdue" is not actionable on its own.
    grant_id: str | None = None
    #: TASK 16. True when the overdue row is an expiry RESERVATION whose
    #: grant never landed, rather than a landed grant's own deadline. The two
    #: need different recovery -- an unlanded reservation means fail the
    #: operation and delete the schedule, NOT revoke access that may never
    #: have been granted. Which one it is must still be re-read consistently
    #: before acting; this only tells a sweep which item to read.
    reservation_pending: bool = False


@dataclasses.dataclass(frozen=True)
class StoredOperation:
    """The operation row's current state, including its fencing generation."""

    entitlement_key: str
    operation_id: str
    state: OperationLifecycleState
    outcome: ProviderOutcome
    generation: int
    manual_review: bool
    lease_owner: str | None
    lease_expires_at: datetime | None
    updated_at: datetime
    #: TASK 19. New grants are suspended for this entitlement pending manual
    #: reconciliation. NOT a lifecycle state and NOT ``manual_review``: a
    #: review flag says "an operator must look at this operation", while
    #: ``frozen`` says "admit no further managed access here" and outlives
    #: the operation that set it. Defaulted so every pre-Task-19 construction
    #: site and every row written before this attribute existed reads as
    #: not-frozen rather than raising.
    frozen: bool = False
    #: TASK 19. The grant id and role of a provider call that was ISSUED and
    #: whose outcome is not established -- written by ``record_call_in_flight``
    #: before the mutation, and the only place the sweep can learn WHICH grant
    #: an abandoned worker was creating (the operation's own nonce is
    #: authorization-derived, the grant id intent-derived, so the two cannot
    #: be computed from one another). ``None`` on any row where no call was
    #: ever announced.
    call_grant_id: str | None = None
    call_role: str | None = None
    #: TASK 19. The nonce this operation was begun under. For a REVOCATION it
    #: is ``revoke_operation_nonce(grant_id)``, which names the exact grant
    #: the cleanup is for -- the only authoritative source once overlapping
    #: grants exist, because ``call_grant_id`` records whichever grant a CALL
    #: was last creating and is not cleared when that grant lands.
    nonce: str | None = None
    #: TASK 8 (Ruling P2). WHY this operation resolved -- ``FAILED`` +
    #: ``NOT_ATTEMPTED`` alone cannot distinguish "already had sufficient
    #: access" from a refusal, and the boundary/authority need that
    #: distinction to say "no change" instead of "Not granted". Also set,
    #: WITHOUT resolving the operation, by ``record_refusal_reason`` on a
    #: post-claim refusal. Such a row is reaped by the sweep, which moves it
    #: to ``FAILED`` and keeps this reason, only because the claim took the
    #: worker's lease (see ``record_refusal_reason``). Defaulted and read with
    #: ``.get`` so every pre-Task-8 row reads as ``None`` rather than raising.
    resolution_reason: str | None = None
    #: Why and when new grants were last suspended. Kept after an unfreeze as
    #: history; ``frozen_at`` is what tells one freeze from the next.
    frozen_reason: str | None = None
    frozen_at: datetime | None = None


#: How long an in-flight operation may sit WITHOUT A LIVE LEASE before the
#: reconcile sweep's detector treats it as stuck. It must exceed every
#: lifetime a legitimate holder can have after its last transition: the
#: grant/revoke worker timeout, the ambiguous-call quarantine window, and the
#: sweep's own interval (two passes, to survive one failed alert delivery).
#: ``tests/terraform/test_github_jit.py`` pins the relation, so a timeout
#: increase cannot quietly make the detector reap a possibly-live holder.
STUCK_IN_FLIGHT_AGE = timedelta(minutes=15)

#: ``blocked_by_stale`` floors. A lease-less blocker must be older than the
#: longest worker lifetime plus slack (an old-version worker mid-flight during
#: a rollout holds a lease-less row for up to its 40 s timeout); a blocker
#: whose lease has expired must have been past it for two sweep intervals, so
#: a row the sweep is about to reap in its normal cycle does not page.
BLOCKER_LEASELESS_FLOOR = timedelta(seconds=60)
BLOCKER_LEASE_EXPIRED_FLOOR = timedelta(minutes=10)


def lease_live(operation: StoredOperation, now: datetime) -> bool:
    """True only for an UNEXPIRED lease. An ABSENT lease is neither live nor
    dead; conflating it with live would treat a lease-less row as held.

    The same expression as ``reconcile._lease_live``, restated here because
    reconcile pulls in ``policy``/``ops_notify`` and grant/revoke must never
    import it.
    """
    return operation.lease_expires_at is not None and operation.lease_expires_at > now


def is_stuck_in_flight(operation: StoredOperation, now: datetime) -> bool:
    """An in-flight operation with no live lease and no transition for longer
    than ``STUCK_IN_FLIGHT_AGE``. ``updated_at`` is the clock: every real
    transition sets it and ``record_refusal_reason`` does not."""
    return (
        operation.state in _IN_FLIGHT_STATES
        and not lease_live(operation, now)
        and now - operation.updated_at > STUCK_IN_FLIGHT_AGE
    )


def blocked_by_stale(current: StoredOperation, now: datetime) -> bool:
    """Whether the operation blocking a new one is one nothing will release
    soon: no live lease AND either lease-less for over a minute or expired for
    over ten. Pure observability for the first blocked request."""
    if lease_live(current, now):
        return False
    if current.lease_expires_at is None:
        return now - current.updated_at > BLOCKER_LEASELESS_FLOOR
    return now - current.lease_expires_at > BLOCKER_LEASE_EXPIRED_FLOOR


@dataclasses.dataclass(frozen=True)
class BegunOperation:
    """The operation ``begin_operation`` settled on, plus WHO settled it.

    ``created`` is the fact only this method can know, and the reason it is
    returned rather than reconstructed by the caller. A caller that reads the
    entitlement BEFORE calling and infers "it was absent, so I must have
    created it" is wrong under concurrency: two first deliveries both read
    absent, one creates and one receives the existing row, and both conclude
    they created it. Here the answer comes from which branch actually ran --
    the transaction completed, or it failed its condition and the existing
    nonce marker was found.

    ``created=False`` means OBSERVE: the operation already existed and this
    delivery is a redelivery or a loser of a race. It never means failure.
    """

    operation: StoredOperation
    created: bool


@dataclasses.dataclass(frozen=True)
class CleanupStatus:
    """What the most recent reconciliation sweep found.

    Carries ``last_sweep_at`` as well as the backlog because a STALE status is
    a different failure from a non-empty one, and the two need different
    operator responses: a stale row means the sweep itself has stopped, which
    a zero backlog would otherwise report as perfect health.
    """

    overdue_count: int
    last_sweep_at: datetime
    #: Entitlements whose removal is stalled; admission reads this one.
    stalled_count: int = 0


@dataclasses.dataclass(frozen=True)
class PendingHeadStatus:
    """TASK 22b (fix round 1, Important 5). What the PENDING pass's own
    head-of-line row looked like at the end of the pass that hit
    `PENDING_PASS_ITEM_CAP`.

    `head_intent_id`/`head_pending_due_at` are the FIRST row `pending_query`
    yielded on the capped pass (the GSI range key sorts by `pending_due_at`
    ascending, so this is genuinely the oldest due row, not an arbitrary
    one). A NEXT capped pass comparing its own head against this one is what
    detects "the backlog is not draining": if the head is UNCHANGED across
    two consecutive capped passes, nothing ahead of it ever got any further
    due, which can only mean every re-drive of it failed identically both
    times -- a poisoned row wedged at the front, not an ordinary busy period
    (an ordinary cap just means "the backlog is large", and the head moves
    forward every pass as items are processed and re-driven).

    THE ROW IS NEVER DELETED, only ever overwritten (this role holds no
    ``DeleteItem`` on the entitlement table, and none is needed): a stale
    row left over from an OLDER capped pass is still safe to compare a
    later capped pass's head against, because a head that genuinely moved
    on simply will not match it -- the comparison is only ever a FALSE
    starvation signal if the head is unchanged for a reason OTHER than
    starvation, and nothing else holds a due row motionless at the front
    of the index indefinitely.
    """

    head_intent_id: str
    head_pending_due_at: str


@dataclasses.dataclass(frozen=True)
class ImportedBaseline:
    """The outcome of an administrator baseline import.

    A refusal is a RESULT, not an exception, because both refusal reasons are
    ordinary races rather than programming errors: another writer proved the
    baseline first, or the same import was already recorded. ``baseline``
    carries whatever is actually stored, so a caller never has to re-read to
    find out what it lost to.
    """

    blocked_reason: str | None
    baseline: DirectBaseline | None


@dataclasses.dataclass(frozen=True)
class StoredReservation:
    """TASK 16. One grant's durable expiry reservation, as stored.

    ``expiry_delivery_ready`` is the state a grant REQUIRES: it means a
    verified EventBridge one-shot to the revoke queue exists for exactly this
    deadline. It is NEVER inferred from ``schedule_arn`` being set -- a
    schedule that was created but whose read-back never completed leaves an
    ARN and no proof, and "a schedule that might exist is not a schedule that
    does".

    ``due_at`` is ``None`` once the grant has landed: the reservation hands
    its due row over to the ``GRANT#`` row in one transaction, so exactly one
    expiry row per grant is in the index at any instant.
    """

    entitlement_key: str
    grant_id: str
    intent_id: str
    organization_id: str
    granted_at: datetime
    expires_at: datetime
    authorization_generation: int
    expiry_delivery_ready: bool
    schedule_name: str | None
    schedule_arn: str | None
    due_at: datetime | None


def _isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _epoch(value: datetime) -> int:
    return int(value.astimezone(UTC).timestamp())


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise CorruptBaselineItem(f"stored datetime is not timezone-aware: {value!r}")
    return parsed


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def _is_transaction_cancelled(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "TransactionCanceledException"


class EntitlementStore:
    """The grant/revoke/reconciliation workers' view of entitlement state."""

    def __init__(
        self,
        *,
        table_name: str,
        region_name: str | None = None,
        dynamodb_resource: Any = None,
        dynamodb_client: Any = None,
        due_shard_count: int = DEFAULT_DUE_SHARD_COUNT,
    ) -> None:
        if due_shard_count < 1:
            raise ValueError(f"due_shard_count must be at least 1, got {due_shard_count}")
        resource = dynamodb_resource or boto3.resource("dynamodb", region_name=region_name)
        self._table = resource.Table(table_name)
        # A SEPARATE low-level client, not `table.meta.client`: the resource
        # layer's client applies its own serializer, so handing it the
        # attribute-value JSON that transact_write_items requires would
        # double-wrap every value. transact_write_items has no resource-layer
        # equivalent, so the two clients coexist by necessity. Injectable for
        # the same reason the resource is -- building it unconditionally
        # ignored an injected fake and would reach real AWS outside moto's
        # global patch.
        self._client = dynamodb_client or boto3.client("dynamodb", region_name=region_name)
        self._table_name = table_name
        self._due_shard_count = due_shard_count

    # -- baseline ---------------------------------------------------------

    def save_first_baseline(self, entitlement_key: str, baseline: DirectBaseline, *, now: datetime) -> None:
        """Save the verified direct baseline, once and only once.

        Conditional on the baseline item not existing. On collision the
        stored baseline is re-read consistently: an IDENTICAL observation is
        idempotent success (duplicate delivery of the same first grant), any
        DIFFERENT one raises ``BaselineConflict``.

        A stored UNKNOWN does NOT count as "no baseline yet" that a later
        PRESENT observation may quietly fill in. Resolving an UNKNOWN is a
        deliberate, provenance-carrying operation (design section 6's
        "independently verified administrative baseline import"), not a side
        effect of whichever worker happened to run next.
        """
        item = {
            "pk": self._pk(entitlement_key),
            "sk": _BASELINE_SK,
            "entitlement_key": entitlement_key,
            **self._baseline_attributes(baseline),
            "saved_at": _isoformat(now),
        }
        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            stored = self.read_baseline_for_action(entitlement_key)
            if stored is None:  # pragma: no cover - only on a concurrent delete
                raise BaselineConflict(f"baseline for {entitlement_key} vanished between put and read") from error
            if not self._same_baseline(stored, baseline):
                raise BaselineConflict(
                    f"a different baseline is already saved for {entitlement_key}: "
                    f"stored state={stored.state.value}, offered state={baseline.state.value}. "
                    "The saved baseline is what expiry restores; it is never overwritten.",
                    stored=stored,
                ) from error
            logger.info("github_jit.entitlement.baseline_replay entitlement_key=%s", entitlement_key)

    def read_baseline_for_action(self, entitlement_key: str) -> DirectBaseline | None:
        """Strongly consistent. Returns None when NOTHING is saved -- which
        is a legitimate state (no history) and must stay distinguishable
        from a saved UNKNOWN, whose ``.direct_role`` raises."""
        response = self._table.get_item(
            Key={"pk": self._pk(entitlement_key), "sk": _BASELINE_SK},
            ConsistentRead=True,
        )
        item = response.get("Item")
        if item is None:
            return None
        return self._deserialize_baseline(item, entitlement_key)

    def refresh_baseline(
        self,
        entitlement_key: str,
        *,
        stored_baseline: DirectBaseline,
        observed_baseline: DirectBaseline,
        expected_generation: int,
        now: datetime,
    ) -> None:
        """Replace a stored baseline that GitHub no longer supports.

        The caller is the grant worker, holding the operation: it has read a
        weaker direct role live and found every grant revoked. One transaction,
        refused if the operation has moved past ``expected_generation`` or is
        frozen (``StaleGeneration``), or if the stored baseline is no longer the
        one the caller read (``BaselineConflict``).

        Every write that creates or reopens a grant row moves the generation,
        so the caller's grant check needs no condition of its own here.
        """
        if not (stored_baseline.known and observed_baseline.known):
            raise ValueError("baseline_unresolved")
        pk = self._pk(entitlement_key)
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "ConditionCheck": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": pk, "sk": _OPERATION_SK}),
                            "ConditionExpression": (
                                "generation = :expected AND (attribute_not_exists(frozen) OR frozen = :false)"
                            ),
                            "ExpressionAttributeValues": self._to_wire(
                                {":expected": expected_generation, ":false": False}
                            ),
                        }
                    },
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(
                                {
                                    "pk": pk,
                                    "sk": _BASELINE_SK,
                                    "entitlement_key": entitlement_key,
                                    **self._baseline_attributes(observed_baseline),
                                    "saved_at": _isoformat(now),
                                }
                            ),
                            "ConditionExpression": (
                                "baseline_state = :old_state AND baseline_observed_at = :old_observed_at"
                            ),
                            "ExpressionAttributeValues": self._to_wire(
                                {
                                    ":old_state": stored_baseline.state.value,
                                    ":old_observed_at": _isoformat(stored_baseline.observed_at),
                                }
                            ),
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            if self._condition_failed_at(error, index=1):
                raise BaselineConflict(
                    f"the baseline for {entitlement_key} changed after it was read; nothing was written"
                ) from error
            raise StaleGeneration(
                f"could not refresh the baseline for {entitlement_key} at generation {expected_generation}"
            ) from error
        logger.warning("github_jit.entitlement.baseline_refreshed entitlement_key=%s", entitlement_key)

    def import_baseline(
        self, entitlement_key: str, baseline: DirectBaseline, *, audit_event: dict, now: datetime
    ) -> ImportedBaseline:
        """Record an independently verified ADMINISTRATOR baseline import
        (design section 6), with its audit row, in ONE transaction.

        NEVER REPLACES A PROVEN BASELINE. The condition is "no baseline row
        exists, OR the stored one is UNKNOWN" -- so an import may fill a gap
        or resolve an unresolved observation, and may never overwrite a
        PRESENT/ABSENT state that a live source-specific read established.
        That is enforced by DynamoDB rather than by a local read-then-write,
        because the case it exists for is precisely a concurrent live
        observation landing between the two.

        The audit row shares the transaction's fate for both directions: an
        imported baseline with no audit trail is unaccountable, and an audit
        row claiming an import that did not land is a false record. Its
        condition also makes a second import attempt fail here rather than
        silently re-attesting.

        ``Put`` (not ``Update``) so the item is written whole and no stale
        attribute from an UNKNOWN row -- notably ``baseline_reason`` -- can
        survive underneath a now-known state.
        """
        baseline_item = {
            "pk": self._pk(entitlement_key),
            "sk": _BASELINE_SK,
            "entitlement_key": entitlement_key,
            **self._baseline_attributes(baseline),
            "saved_at": _isoformat(now),
            "imported_at": _isoformat(now),
        }
        audit_item = {
            "pk": self._pk(entitlement_key),
            "sk": _IMPORT_AUDIT_SK,
            "entitlement_key": entitlement_key,
            "event": audit_event,
            "recorded_at": _isoformat(now),
        }
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(baseline_item),
                            "ConditionExpression": ("attribute_not_exists(pk) OR baseline_state = :unknown"),
                            "ExpressionAttributeValues": {":unknown": {"S": DirectBaseline.State.UNKNOWN.value}},
                        }
                    },
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(audit_item),
                            "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            # A TransactionCanceledException is NOT always a lost conditional
            # write -- a TransactionConflict or a throttle cancels one too.
            # Reporting either as `baseline_already_proven` would turn an
            # UNKNOWN outcome into a definite verdict, which is the exact
            # defect class this whole module exists to prevent.
            self._reraise_unexpected_cancellation(error)
            stored = self.read_baseline_for_action(entitlement_key)
            if stored is not None and stored.known:
                logger.warning(
                    "github_jit.entitlement.import_refused_proven_baseline entitlement_key=%s state=%s",
                    entitlement_key,
                    stored.state.value,
                )
                return ImportedBaseline(blocked_reason="baseline_already_proven", baseline=stored)
            # The baseline condition held, so the AUDIT row's condition is
            # what failed: this entitlement has already been imported once.
            logger.warning("github_jit.entitlement.import_already_recorded entitlement_key=%s", entitlement_key)
            return ImportedBaseline(blocked_reason="import_already_recorded", baseline=stored)
        logger.info("github_jit.entitlement.baseline_imported entitlement_key=%s", entitlement_key)
        return ImportedBaseline(blocked_reason=None, baseline=baseline)

    # -- operations, generations and nonces --------------------------------

    def begin_operation(
        self,
        entitlement_key: str,
        *,
        operation_id: str,
        nonce: str,
        state: OperationLifecycleState,
        now: datetime,
        lease_owner: str | None = None,
        lease_expires_at: datetime | None = None,
    ) -> BegunOperation:
        """Start an operation, or return the existing one for a replayed nonce.

        Returns a :class:`BegunOperation` so the caller learns whether it
        CREATED the operation or merely observed one. That fact is knowable
        only here -- see the class docstring for why a caller's own
        before-read cannot substitute for it.

        The operation row and its nonce marker are written in ONE
        transaction, both conditional on not already existing. Splitting
        them would allow a marker without an operation -- after which a
        redelivery would find the marker, assume the work was done, and
        never make the grant that in fact never happened.

        On a replay the CURRENT operation is returned unchanged: no
        generation bump, no state rewind. Design section 4 step 3.
        """
        marker_key = {"pk": self._pk(entitlement_key), "sk": f"{_NONCE_SK_PREFIX}{nonce}"}
        operation_item = {
            "pk": self._pk(entitlement_key),
            "sk": _OPERATION_SK,
            "entitlement_key": entitlement_key,
            "operation_id": operation_id,
            "state": state.value,
            "outcome": ProviderOutcome.NOT_ATTEMPTED.value,
            "generation": 1,
            "manual_review": False,
            "nonce": nonce,
            "updated_at": _isoformat(now),
        }
        operation_item.update(self._lease_attributes(lease_owner, lease_expires_at, entitlement_key))

        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(operation_item),
                            "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)",
                        }
                    },
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(
                                {
                                    **marker_key,
                                    "entitlement_key": entitlement_key,
                                    "operation_id": operation_id,
                                    "nonce": nonce,
                                    "created_at": _isoformat(now),
                                }
                            ),
                            "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            existing_marker = self._table.get_item(Key=marker_key, ConsistentRead=True).get("Item")
            if existing_marker is None:
                # This nonce is NEW, so the collision was on the operation
                # row: one already exists for this entitlement.
                current = self.read_operation_for_action(entitlement_key)
                if current is None:  # pragma: no cover - only on a concurrent delete
                    raise OperationNotFound(
                        f"operation row for {entitlement_key} vanished between transaction and read"
                    ) from error
                if current.state in _IN_FLIGHT_STATES:
                    # Design section 6: "Serialize grant and revoke
                    # operations per entitlement." A second operation must
                    # not start while one may still have a GitHub call in
                    # flight -- the predecessor's outcome is not yet known.
                    #
                    # Only those two states mean "a provider call may be in
                    # flight". ACTIVE does NOT: section 6 computes the
                    # managed role as "the maximum of ... unexpired managed
                    # grants" and section 8 requires overlapping
                    # roles/durations to work, so a new grant must be able
                    # to start on an ACTIVE entitlement.
                    raise OperationInFlight(
                        f"an operation is already in flight for {entitlement_key} "
                        f"(operation_id={current.operation_id}, state={current.state.value}); "
                        "operations are serialized per entitlement",
                        current,
                    ) from error
                # TASK 19. ADMISSION, and it applies ONLY TO A GRANT.
                #
                # This is the one place a NEW operation can start on an
                # entitlement that already has a history, so it is the one
                # place "drain expired work before new grants" and "drift
                # suspends new grants" can be enforced. Both are read from
                # the row this method just fetched, so no extra round trip.
                #
                # GATED ON THE REQUESTED STATE, deliberately: a frozen or
                # overdue entitlement must still be able to begin a
                # REVOCATION_PENDING operation, or its cleanup deadlocks and
                # the overdue access these checks exist to worry about
                # becomes permanent.
                if state is OperationLifecycleState.GRANT_PENDING:
                    self._refuse_grant_admission(entitlement_key, current, now)
                # No provider call is in flight, so this entitlement is
                # free to start a new operation (either the previous one
                # resolved, or it is ACTIVE and this is an overlapping
                # grant). The operation row is reused (one row per
                # entitlement) and its generation continues upward rather
                # than restarting at 1 -- a generation that reset would let
                # a stale predecessor's fencing token match again.
                # A NEW operation on a free entitlement: this caller created it.
                return BegunOperation(
                    operation=self._start_next_operation(
                        entitlement_key,
                        operation_id=operation_id,
                        nonce=nonce,
                        state=state,
                        now=now,
                        previous_generation=current.generation,
                        lease_owner=lease_owner,
                        lease_expires_at=lease_expires_at,
                    ),
                    created=True,
                )
            replayed = self.read_operation_for_action(entitlement_key)
            if replayed is None:  # pragma: no cover - marker without operation is the case the transaction prevents
                raise OperationNotFound(
                    f"nonce {nonce} was already consumed for {entitlement_key} but no operation row exists"
                ) from error
            logger.info(
                "github_jit.entitlement.nonce_replay entitlement_key=%s nonce=%s operation_id=%s",
                entitlement_key,
                nonce,
                replayed.operation_id,
            )
            # THE NONCE MARKER ALREADY EXISTED, so this delivery did not
            # create anything -- redelivery, or the loser of a race.
            return BegunOperation(operation=replayed, created=False)

        # The transaction completed: both the operation row and its nonce
        # marker are this caller's own writes.
        return BegunOperation(operation=self.read_operation_for_action(entitlement_key), created=True)

    def hand_off_to_revocation(
        self,
        entitlement_key: str,
        *,
        grant_id: str,
        expected_generation: int,
        now: datetime,
        quarantine_until: datetime,
        owner: str,
        adopt_role: str | None = None,
    ) -> StoredOperation:
        """TASK 19. Move an ABANDONED in-flight operation into the revoke
        lane, re-lease it for the quarantine window, and ADOPT the grant its
        uncertain call may have created.

        ONE TRANSACTION, TWO ITEMS, AND NEITHER IS OPTIONAL:

        * the fenced Update to ``REVOCATION_PENDING`` with outcome
          ``UNKNOWN``. Only that state admits UNKNOWN, and UNKNOWN is the
          honest record: a worker that died mid-PUT issued a call whose
          effect is not established.
        * the Put of ``NONCE#<revoke_operation_nonce(grant_id)>``.

        THE MARKER IS WHAT MAKES THE HAND-OFF REACHABLE. ``execute_revoke``
        starts with ``begin_operation`` under that deterministic nonce, and
        its resume path -- the only path that can adopt an operation another
        process opened -- runs only when the nonce REPLAYS. Move the state
        without the marker and the revoke worker presents a NEW nonce against
        an in-flight state, which ``begin_operation`` refuses: every delivery
        forever returns ``operation_in_flight`` and the cleanup can never
        run. Splitting the two writes has the same failure whenever the
        second one is the one that is lost.

        THE QUARANTINE WINDOW IS THE LEASE, not a separate attribute.
        ``advance_generation`` REMOVEs the due-index attributes when no lease
        is passed, so a bare quarantine attribute would drop the row out of
        ``find_due(LEASE)`` and no sweep would ever see it again. Carrying it
        as the lease keeps the row sweepable and makes the existing
        ``lease_live``/``lease_dead`` predicates the quarantine test: while
        the lease is live every successor observes and does not act; once it
        is dead the operation is resumable and the sweep re-drives cleanup.

        The ``operation_id`` becomes the one ``execute_revoke`` derives
        (``op_<nonce>``), because that is the id the replay path will return
        and every later fenced write will name.

        ADOPTION (``adopt_role``) IS HOW THE UNCERTAIN GRANT BECOMES
        CONVERGEABLE, and it is the spec's own instruction: "Expiry arriving
        during create records revocation intent and removes any late grant
        once its outcome is resolved" (section 6). THE ``GRANT#`` ROW IS THAT
        RECORD. Rather than teach the revoke lane a second entry shape for a
        grant that never landed, the hand-off SYNTHESISES the row the
        uncertain call may have produced -- carrying the role the call was
        making, and dated ``expires_at = now`` so it is DUE IMMEDIATELY.

        ``execute_revoke`` then converges it with NO NEW CODE, and both real
        outcomes are already covered by tested paths:

        * the late PUT DID land -- the pre-write read observes the granted
          role, which is exactly ``expected_live`` for this adopted grant, so
          the ordinary restore-baseline / delete-on-proven-absence write runs
          and is independently verified.
        * it NEVER landed -- the pre-write read already equals the target, so
          ``already_at_target`` settles the operation without touching
          GitHub. That branch exists precisely because "a PUT would be a
          no-op and a DELETE would be catastrophic".

        Dating the row at ``now`` rather than at the intended deadline is
        load-bearing: a future-dated row would sit unrevoked and unswept for
        the whole grant duration, leaving an unknown mutation live. It is
        also what makes "drain expired work before new grants" true for this
        case without a separate rule -- the row is unrevoked and past due, so
        ``_refuse_grant_admission`` blocks new grants until cleanup finishes.

        ``adopt_role=None`` skips adoption, for an abandoned operation that
        provably issued no call (outcome NOT_ATTEMPTED): synthesising a grant
        there would manufacture cleanup for access that never existed.
        """
        from src.github_jit.operation_ids import revoke_operation_nonce

        nonce = revoke_operation_nonce(grant_id)
        operation_id = f"op_{nonce}"
        state = OperationLifecycleState.REVOCATION_PENDING
        outcome = ProviderOutcome.UNKNOWN

        self._validate_transition(entitlement_key, operation_id, state, outcome, False, now, owner, quarantine_until)

        set_parts = [
            "operation_id = :operation_id",
            "#state = :state",
            "outcome = :outcome",
            "generation = :next_generation",
            "manual_review = :manual_review",
            "nonce = :nonce",
            "updated_at = :now",
        ]
        values = {
            ":operation_id": operation_id,
            ":state": state.value,
            ":outcome": outcome.value,
            ":expected": expected_generation,
            ":next_generation": expected_generation + 1,
            # NOT flagged for review by the hand-off itself. The hand-off is
            # the system RESOLVING the situation automatically; flagging here
            # would page an operator for every ordinary worker crash. The
            # sweep alerts separately, and a cleanup that then FAILS sets the
            # flag through revoke.py's own path.
            ":manual_review": False,
            ":nonce": nonce,
            ":now": _isoformat(now),
            ":grant_pending": OperationLifecycleState.GRANT_PENDING.value,
        }
        for name, value in self._lease_attributes(owner, quarantine_until, entitlement_key).items():
            set_parts.append(f"{name} = :{name}")
            values[f":{name}"] = value

        adoption_items: list[dict] = []
        if adopt_role is not None:
            # VALIDATED THROUGH THE DOMAIN MODEL, not by an ad hoc role
            # check: ManagedGrant.__post_init__ owns the legal-role and
            # aware-datetime rules, so an adopted row cannot be written in a
            # shape the readers would then refuse to deserialize.
            adopted = ManagedGrant(
                grant_id=grant_id,
                role=adopt_role,
                granted_at=now,
                expires_at=now,
                revoked=False,
            )
            # AN UPDATE, NOT A PUT, and the difference is a stuck-lease bug.
            #
            # Task 16 DESIGNS a retry that reuses the same intent-derived
            # grant id: the worker that reserved, died, and "came back
            # re-authorized at a NEW generation after the envelope's 120s
            # TTL" (see ``grant.grant_id_for``). So a SECOND uncertain call
            # can arrive for a grant id whose first adoption has ALREADY
            # converged -- leaving a ``GRANT#`` row with ``revoked=True``.
            #
            # Conditioned on ``attribute_not_exists`` alone, that second
            # hand-off could never succeed: the transaction failed on every
            # sweep pass, the operation stayed GRANT_PENDING with an UNKNOWN
            # outcome forever, and the access the retry may have created was
            # live with nothing pointing at it.
            #
            # ``attribute_not_exists(pk) OR revoked = :false_guard`` admits
            # exactly two shapes -- no row at all, or a CONVERGED one -- and
            # re-arms the converged row as due-now so ``revoke_grant``'s own
            # ``revoked = :false`` condition passes again. A row that is
            # unrevoked and LIVE is still refused, because overwriting a
            # legitimate grant's deadline is the thing the original condition
            # existed to prevent.
            #
            # This is what makes the brief's "repeated late changes continue
            # cleanup" literally true rather than aspirational.
            adoption_items.append(
                {
                    "Update": {
                        "TableName": self._table_name,
                        "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{grant_id}"}),
                        "UpdateExpression": (
                            "SET entitlement_key = :entitlement_key, grant_id = :grant_id, "
                            "#role = :role, granted_at = :granted_at, expires_at = :expires_at, "
                            "revoked = :false_guard, due_shard = :due_shard, due_at = :due_at, "
                            "due_kind = :due_kind, adopted_from_uncertain_call = :true "
                            "REMOVE revoked_at, revoked_reason"
                        ),
                        "ConditionExpression": "attribute_not_exists(pk) OR revoked = :true_guard",
                        "ExpressionAttributeNames": {"#role": "role"},
                        "ExpressionAttributeValues": self._to_wire(
                            {
                                ":entitlement_key": entitlement_key,
                                ":grant_id": adopted.grant_id,
                                ":role": adopted.role,
                                ":granted_at": _isoformat(adopted.granted_at),
                                # DUE IMMEDIATELY -- see the docstring. A
                                # future deadline would leave an unknown
                                # mutation live and unswept until it passed.
                                ":expires_at": _isoformat(adopted.expires_at),
                                ":false_guard": adopted.revoked,
                                ":true_guard": True,
                                ":due_shard": self._due_shard(DueKind.EXPIRY, entitlement_key),
                                ":due_at": _epoch(adopted.expires_at),
                                ":due_kind": DueKind.EXPIRY.value,
                                # PROVENANCE. This row records an UNCERTAIN
                                # call, not an observed grant -- an auditor
                                # must be able to tell the two apart, and
                                # Task 20's resolve_review needs to know the
                                # access it describes may never have existed.
                                #
                                # IF THE GRANT ACTUALLY LANDED, its real row
                                # is already here, unrevoked and live, and is
                                # authoritative: it carries the true deadline
                                # and the verified role. The condition above
                                # refuses that shape, so the adoption YIELDS
                                # and the whole transaction fails rather than
                                # move a legitimate grant's expiry.
                                ":true": True,
                            }
                        ),
                    }
                }
            )
            # HAND THE RESERVATION'S DUE ROW OVER, exactly as
            # ``record_active_grant`` does when a grant lands properly.
            #
            # WITHOUT THIS the SCHEDULE# row keeps its own EXPIRY due
            # attributes, dated at the grant's ORIGINAL deadline. The adopted
            # GRANT# row converges and leaves the index, but the reservation
            # stays -- so from the original deadline onwards every single
            # sweep pass finds it and alerts ``overdue_expiry`` about work
            # that was finished hours ago. An operator paged forever about
            # resolved work stops reading the alert, which is the failure
            # mode section 7's "deduplicate ongoing incidents" is about.
            #
            # ``grant_landed_at`` is deliberately NOT set: it never landed,
            # and claiming otherwise would make the reservation assert a
            # verified grant that may never have existed.
            #
            # ONLY WHEN A RESERVATION ACTUALLY EXISTS. A worker that died
            # BEFORE reserving leaves none, and a transaction item
            # conditioned on ``attribute_exists`` would then fail the WHOLE
            # hand-off -- turning the commonest early-crash case into a
            # permanently un-handed-off operation. Read first, and include
            # the item only if there is something to hand over; a lost race
            # here costs one spurious alert, not a stuck lease.
            if self.read_reservation_for_action(entitlement_key, grant_id) is not None:
                adoption_items.append(
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire(
                                {"pk": self._pk(entitlement_key), "sk": self._reservation_sk(grant_id)}
                            ),
                            "UpdateExpression": (
                                "SET adopted_from_uncertain_call = :true, updated_at = :now "
                                "REMOVE due_shard, due_at, due_kind"
                            ),
                            "ConditionExpression": "attribute_exists(pk)",
                            "ExpressionAttributeValues": self._to_wire({":true": True, ":now": _isoformat(now)}),
                        }
                    }
                )

        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": _OPERATION_SK}),
                            # REMOVE resolution_reason: this starts a NEW
                            # operation (REVOCATION_PENDING) on the SAME row --
                            # exactly the reuse ``_start_next_operation``
                            # already has to clear it for, one layer down. A
                            # dead worker's abandoned GRANT_PENDING operation
                            # may carry a reason from a post-claim refusal
                            # that has nothing to do with the hand-off; left
                            # in place it would misdescribe the hand-off's own
                            # eventual resolution (Ruling P2's hazard again).
                            "UpdateExpression": "SET " + ", ".join(set_parts) + " REMOVE resolution_reason",
                            # THE STATE IS PART OF THE CONDITION, not just the
                            # generation. A hand-off is meaningful only for an
                            # abandoned GRANT: an operation the ordinary expiry
                            # path already moved to REVOCATION_PENDING has its
                            # own nonce marker and its own worker, and
                            # re-leasing it here would quarantine a cleanup
                            # that is already under way. Enforced by DynamoDB
                            # so two sweeps cannot disagree about it.
                            "ConditionExpression": "generation = :expected AND #state = :grant_pending",
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": self._to_wire(values),
                        }
                    },
                    *adoption_items,
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(
                                {
                                    "pk": self._pk(entitlement_key),
                                    "sk": f"{_NONCE_SK_PREFIX}{nonce}",
                                    "entitlement_key": entitlement_key,
                                    "operation_id": operation_id,
                                    "nonce": nonce,
                                    "created_at": _isoformat(now),
                                }
                            ),
                            # NOT conditional on absence. The same grant can
                            # be handed off, cleaned up part-way, and handed
                            # off again; a second hand-off re-writing an
                            # identical marker is idempotent, whereas
                            # refusing it would make the operation
                            # permanently un-resumable on the retry that
                            # matters most.
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            current = self.read_operation_for_action(entitlement_key)
            if current is not None and current.state is not OperationLifecycleState.GRANT_PENDING:
                raise InvalidOperationState(
                    f"cannot hand {entitlement_key} to the revoke lane from state "
                    f"{current.state.value!r}: only an abandoned GRANT_PENDING operation is handed off"
                ) from error
            raise StaleGeneration(
                f"could not hand {entitlement_key} to the revoke lane: expected generation "
                f"{expected_generation}, stored {current.generation if current else 'missing'}"
            ) from error
        return self.read_operation_for_action(entitlement_key)

    def record_call_in_flight(
        self,
        entitlement_key: str,
        *,
        operation_id: str,
        expected_generation: int,
        grant_id: str,
        role: str,
        now: datetime,
        lease_owner: str,
        lease_expires_at: datetime,
    ) -> StoredOperation:
        """TASK 19. THE ACTIVE-CALL RECORD -- written IMMEDIATELY BEFORE a
        provider mutation is issued, never after.

        WHAT IT MAKES POSSIBLE. A ``GRANT_PENDING`` operation whose lease has
        died is ambiguous between two situations needing OPPOSITE handling:
        the worker died BEFORE issuing the PUT (nothing was mutated -- fail
        the operation, because manufacturing cleanup for access that never
        existed is its own harm), or it died DURING the PUT (a mutation is
        outstanding whose fate cannot be established locally -- quarantine,
        then converge). Nothing in the row distinguished them, because a
        timed-out grant left the outcome at ``NOT_ATTEMPTED`` -- which by
        ``ProviderOutcome``'s own definition claims "no provider call has
        happened for this operation at all", an innocence a timed-out call
        has not earned.

        THE ORDER IS THE WHOLE MECHANISM. Written after the call, this record
        is exactly useless for the case it exists for: a worker that dies
        during the PUT never reaches it. A caller must therefore treat a
        refusal here as FATAL and issue no call at all.

        ``grant_id`` and ``role`` ride along because the sweep cannot
        recompute them: the grant id is derived from the INTENT (see
        ``grant.grant_id_for``) while the operation's nonce is
        authorization-derived and changes on every re-authorization, so
        neither can be computed from the other.

        The lease is PASSED THROUGH, not released: releasing it would REMOVE
        the operation's lease due-row and hide the very call this record
        announces from every sweep.
        """
        self._validate_transition(
            entitlement_key,
            operation_id,
            OperationLifecycleState.GRANT_PENDING,
            ProviderOutcome.UNKNOWN,
            False,
            now,
            lease_owner,
            lease_expires_at,
        )
        set_parts = [
            "outcome = :outcome",
            "generation = :next_generation",
            "call_grant_id = :grant_id",
            "call_role = :role",
            "call_started_at = :now",
            "updated_at = :now",
        ]
        values = {
            ":outcome": ProviderOutcome.UNKNOWN.value,
            ":expected": expected_generation,
            ":next_generation": expected_generation + 1,
            ":grant_id": grant_id,
            ":role": role,
            ":now": _isoformat(now),
            ":grant_pending": OperationLifecycleState.GRANT_PENDING.value,
        }
        for name, value in self._lease_attributes(lease_owner, lease_expires_at, entitlement_key).items():
            set_parts.append(f"{name} = :{name}")
            values[f":{name}"] = value

        try:
            response = self._table.update_item(
                Key={"pk": self._pk(entitlement_key), "sk": _OPERATION_SK},
                UpdateExpression="SET " + ", ".join(set_parts),
                ConditionExpression="generation = :expected AND #state = :grant_pending",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=values,
                ReturnValues="ALL_NEW",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            current = self.read_operation_for_action(entitlement_key)
            if current is None:
                raise OperationNotFound(f"no operation to record a call against for {entitlement_key}") from error
            raise StaleGeneration(
                f"could not record an in-flight call for {entitlement_key}: expected generation "
                f"{expected_generation} and state grant_pending, stored generation "
                f"{current.generation} in state {current.state.value!r}"
            ) from error
        return self._deserialize_operation(response["Attributes"])

    def freeze_entitlement(
        self,
        entitlement_key: str,
        *,
        expected_generation: int,
        now: datetime,
        reason: str,
    ) -> StoredOperation:
        """TASK 19. Suspend NEW GRANTS for this entitlement pending manual
        reconciliation (spec section 6).

        SETS ``frozen`` AND NOT ``manual_review``, and the separation is
        forced by the domain model rather than chosen: ``manual_review``
        marks THIS OPERATION unresolved and
        ``Operation.__post_init__`` REFUSES it alongside any terminal state
        ("terminal means resolved"). A freeze is routinely recorded against
        an entitlement whose operation has already finished -- a sweep
        finding an overdue grant under an EXPIRED operation is the ordinary
        case -- so setting both here would persist a row that the model
        cannot reconstruct, and every later reader (Task 20's
        ``resolve_review`` above all) would raise on it. This method writes
        with ``update_item`` and so bypasses ``_validate_transition``, which
        is exactly why the rule has to be honoured by hand here.

        ``frozen`` is a fact about the ENTITLEMENT and outlives any single
        operation. The per-operation review flag is still set, where it
        belongs, by ``revoke.py``'s ``_flag_for_review`` on a
        REVOCATION_PENDING row.

        WRITTEN ON THE OPERATION ITEM, and that placement is checked rather
        than convenient: ``_start_next_operation`` reuses this row with an
        UPDATE whose SET/REMOVE lists never name ``frozen``, and
        ``advance_generation`` likewise -- so the flag survives every
        subsequent operation. Only ``unfreeze_entitlement``, called by
        ``scripts/github_jit_unfreeze.py``, clears it, because no automated
        actor can establish that a human's out-of-band change was understood.

        The generation is NOT advanced. This does not resolve or move the
        operation -- it records a fact about the entitlement -- and bumping
        it would fence out a live worker's own settle.
        """
        try:
            response = self._table.update_item(
                Key={"pk": self._pk(entitlement_key), "sk": _OPERATION_SK},
                UpdateExpression=("SET frozen = :frozen, frozen_reason = :reason, frozen_at = :now, updated_at = :now"),
                ConditionExpression="generation = :expected",
                ExpressionAttributeValues={
                    ":frozen": True,
                    ":reason": reason,
                    ":now": _isoformat(now),
                    ":expected": expected_generation,
                },
                ReturnValues="ALL_NEW",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            current = self.read_operation_for_action(entitlement_key)
            if current is None:
                raise OperationNotFound(f"no operation to freeze for {entitlement_key}") from error
            raise StaleGeneration(
                f"expected generation {expected_generation} for {entitlement_key} "
                f"but the stored generation is {current.generation}"
            ) from error
        logger.error(
            "github_jit.entitlement.frozen entitlement_key=%s reason=%s",
            entitlement_key,
            reason,
        )
        return self._deserialize_operation(response["Attributes"])

    def unfreeze_entitlement(
        self,
        entitlement_key: str,
        *,
        operation: StoredOperation,
        stored_baseline: DirectBaseline,
        observed_baseline: DirectBaseline,
        unfreeze_id: str,
        actor: str,
        reason: str,
        now: datetime,
    ) -> StoredOperation:
        """Clear a freeze, re-record the direct baseline and audit both, in ONE
        transaction. An operator's action: no Lambda calls this.

        REQUIRED ORDER: read the operation, then read GitHub, then call this.
        ``observed_baseline`` must be dated after ``operation.updated_at`` and
        not after ``now`` (``StaleObservation``), or a role read while a grant
        was live could be saved after its revoke. This catches misuse; it is
        not proof. ``updated_at`` is the writer's own ``now``, which a worker
        takes when it starts, so it can precede the GitHub change it records.

        ``operation`` and ``stored_baseline`` are what the operator was shown.
        The write is refused if either has moved: a different generation or
        freeze, an operation that is not terminal (``StaleGeneration``), or a
        baseline with another state or observation time (``BaselineConflict``).
        A freeze alone does not advance the generation, hence ``frozen_at``.

        EVERY GRANT MUST BE REVOKED (``GrantStillInForce``). A terminal
        operation can sit beside an earlier grant that is still unrevoked, and
        the observed role is then the bot's own temporary one. A grant past
        its deadline counts until it is revoked.

        That read needs no condition in the transaction:
        ``record_active_grant`` and ``hand_off_to_revocation`` are the only
        writes that create a grant row or make a revoked one active again, and
        both move the generation in the same transaction.

        Returns ``operation`` with ``frozen`` cleared, which the conditions
        prove is the stored row: a read after the commit could only fail.

        ``generation`` and ``updated_at`` are left alone: nothing is in flight
        to fence. ``frozen_reason`` and ``frozen_at`` stay as history.
        ``INCIDENT#`` rows are keyed by grant or operation id, so a later
        freeze still pages.
        """
        if not (stored_baseline.known and observed_baseline.known):
            raise ValueError("baseline_unresolved")
        if not (actor.strip() and reason.strip()):
            raise ValueError("actor_and_reason_required")
        if not operation.updated_at < observed_baseline.observed_at <= now:
            raise StaleObservation(
                f"GitHub was read at {_isoformat(observed_baseline.observed_at)}; it must be after the last change "
                f"to {entitlement_key} ({_isoformat(operation.updated_at)}) and not in the future; nothing was written"
            )
        self.refuse_unrevoked_grants(entitlement_key)

        pk = self._pk(entitlement_key)
        baseline_key = self._to_wire({"pk": pk, "sk": _BASELINE_SK})
        baseline_unmoved = {
            "ConditionExpression": "baseline_state = :old_state AND baseline_observed_at = :old_observed_at",
            "ExpressionAttributeValues": self._to_wire(
                {
                    ":old_state": stored_baseline.state.value,
                    ":old_observed_at": _isoformat(stored_baseline.observed_at),
                }
            ),
        }
        if (observed_baseline.state, observed_baseline._direct_role) == (
            stored_baseline.state,
            stored_baseline._direct_role,
        ):
            baseline_item = {"ConditionCheck": {"TableName": self._table_name, "Key": baseline_key, **baseline_unmoved}}
        else:
            baseline_item = {
                "Put": {
                    "TableName": self._table_name,
                    "Item": self._to_wire(
                        {
                            "pk": pk,
                            "sk": _BASELINE_SK,
                            "entitlement_key": entitlement_key,
                            **self._baseline_attributes(observed_baseline),
                            "saved_at": _isoformat(now),
                        }
                    ),
                    **baseline_unmoved,
                }
            }

        frozen_at = None if operation.frozen_at is None else _isoformat(operation.frozen_at)
        terminal = {f":terminal{index}": state for index, state in enumerate(sorted(s.value for s in TERMINAL_STATES))}
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": pk, "sk": _OPERATION_SK}),
                            "UpdateExpression": "SET frozen = :false, unfrozen_at = :now, unfrozen_by = :actor",
                            "ConditionExpression": (
                                "generation = :seen AND frozen = :true AND frozen_at = :seen_frozen_at "
                                f"AND #state IN ({', '.join(terminal)})"
                            ),
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": self._to_wire(
                                {
                                    ":false": False,
                                    ":true": True,
                                    ":now": _isoformat(now),
                                    ":actor": actor,
                                    ":seen": operation.generation,
                                    ":seen_frozen_at": frozen_at,
                                    **terminal,
                                }
                            ),
                        }
                    },
                    baseline_item,
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(
                                {
                                    "pk": pk,
                                    "sk": f"{_UNFREEZE_SK_PREFIX}{unfreeze_id}",
                                    "entitlement_key": entitlement_key,
                                    "actor": actor,
                                    "reason": reason,
                                    "recorded_at": _isoformat(now),
                                    "generation": operation.generation,
                                    "frozen_reason": operation.frozen_reason,
                                    "frozen_at": frozen_at,
                                    "previous_baseline": self._baseline_attributes(stored_baseline),
                                    "observed_baseline": self._baseline_attributes(observed_baseline),
                                }
                            ),
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            if self._condition_failed_at(error, index=1):
                raise BaselineConflict(
                    f"the baseline for {entitlement_key} changed after it was read; nothing was written",
                    stored=self.read_baseline_for_action(entitlement_key),
                ) from error
            raise StaleGeneration(
                f"could not unfreeze {entitlement_key}: the operation or its freeze is no longer as read "
                f"at generation {operation.generation}, or unfreeze id {unfreeze_id} is already used; "
                "nothing was written"
            ) from error
        logger.warning(
            "github_jit.entitlement.unfrozen entitlement_key=%s unfreeze_id=%s", entitlement_key, unfreeze_id
        )
        return dataclasses.replace(operation, frozen=False)

    def refuse_unrevoked_grants(self, entitlement_key: str) -> None:
        """Pass only if every grant row reads cleanly and is revoked.

        Public because the operator's dry run applies the same rule.

        ``revoked`` is checked on the raw item: ``_deserialize_grant`` coerces
        it with ``bool``, which would read the string ``"false"`` as revoked.
        """
        for item in self._grant_items(entitlement_key):
            try:
                self._deserialize_grant(item)
            except (KeyError, TypeError, ValueError, CorruptBaselineItem) as error:
                raise GrantStillInForce(
                    f"{entitlement_key} has an unreadable grant row {item['sk']}; nothing was written"
                ) from error
            if item["revoked"] is not True:
                raise GrantStillInForce(
                    f"{entitlement_key} still has an unrevoked grant {item['grant_id']}; nothing was written"
                )

    def _refuse_grant_admission(self, entitlement_key: str, current: StoredOperation, now: datetime) -> None:
        """TASK 19. The two conditions under which an entitlement may not
        take on MORE managed access.

        CALLED ONLY FOR A GRANT. Applying either to a REVOCATION_PENDING
        begin would strand exactly the access these conditions worry about:
        a frozen or overdue entitlement whose cleanup can never start.
        """
        if current.frozen:
            raise EntitlementFrozen(
                f"{entitlement_key} is frozen pending manual reconciliation: new grants are suspended "
                "until an administrator resolves the recorded drift"
            )
        overdue = [
            grant
            for grant in self.read_active_grants_for_action(entitlement_key)
            if not grant.revoked and grant.expires_at <= now
        ]
        if overdue:
            raise ExpiredWorkUndrained(
                f"expired_work_undrained: {entitlement_key} has {len(overdue)} unrevoked grant(s) past "
                f"their deadline ({', '.join(sorted(grant.grant_id for grant in overdue))}); "
                "cleanup must drain before new managed access is added"
            )

    def _start_next_operation(
        self,
        entitlement_key: str,
        *,
        operation_id: str,
        nonce: str,
        state: OperationLifecycleState,
        now: datetime,
        previous_generation: int,
        lease_owner: str | None,
        lease_expires_at: datetime | None,
    ) -> StoredOperation:
        """Reuse a RESOLVED entitlement's operation row for a new operation.

        Still one transaction with the nonce marker, and still fenced: the
        operation update is conditional on the generation the caller just
        observed, so if a concurrent writer starts a different operation
        first, this one loses rather than clobbering it.

        ``resolution_reason`` IS REMOVED here, unlike ``advance_generation``'s
        REMOVE lists. The PREVIOUS operation's reason is not a fact about
        THIS one, and leaving it would misclassify a brand-new operation:
        begin op N (``already_sufficient``), then op N+1 dies before any
        refusal is ever recorded and reconcile later fails it
        NOT_ATTEMPTED -> FAILED with no reason of its own -- without this
        REMOVE the row would read FAILED + ``"already_sufficient"`` under
        op N+1's nonce, and Task 9's classifier would call that "no change"
        for a request that was never even attempted. This is Ruling P2's own
        hazard, one layer down.
        """
        self._validate_transition(
            entitlement_key,
            operation_id,
            state,
            ProviderOutcome.NOT_ATTEMPTED,
            False,
            now,
            lease_owner,
            lease_expires_at,
        )
        set_parts = [
            "operation_id = :operation_id",
            "#state = :state",
            "outcome = :outcome",
            "generation = :next_generation",
            "manual_review = :manual_review",
            "nonce = :nonce",
            "updated_at = :now",
        ]
        values = {
            ":operation_id": operation_id,
            ":state": state.value,
            ":outcome": ProviderOutcome.NOT_ATTEMPTED.value,
            ":expected": previous_generation,
            ":next_generation": previous_generation + 1,
            ":manual_review": False,
            ":nonce": nonce,
            ":now": _isoformat(now),
        }
        remove_parts: list[str] = ["resolution_reason"]
        lease_attributes = self._lease_attributes(lease_owner, lease_expires_at, entitlement_key)
        if lease_attributes:
            for name, value in lease_attributes.items():
                set_parts.append(f"{name} = :{name}")
                values[f":{name}"] = value
        else:
            remove_parts.extend(["lease_owner", "lease_expires_at", "due_shard", "due_at", "due_kind"])

        expression = "SET " + ", ".join(set_parts)
        if remove_parts:
            expression += " REMOVE " + ", ".join(remove_parts)

        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": _OPERATION_SK}),
                            "UpdateExpression": expression,
                            "ConditionExpression": "generation = :expected",
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": self._to_wire(values),
                        }
                    },
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(
                                {
                                    "pk": self._pk(entitlement_key),
                                    "sk": f"{_NONCE_SK_PREFIX}{nonce}",
                                    "entitlement_key": entitlement_key,
                                    "operation_id": operation_id,
                                    "nonce": nonce,
                                    "created_at": _isoformat(now),
                                }
                            ),
                            "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            current = self.read_operation_for_action(entitlement_key)
            raise StaleGeneration(
                f"could not start a new operation for {entitlement_key}: expected generation "
                f"{previous_generation}, stored {current.generation if current else 'missing'}"
            ) from error
        return self.read_operation_for_action(entitlement_key)

    def advance_generation(
        self,
        entitlement_key: str,
        *,
        operation_id: str,
        expected_generation: int,
        state: OperationLifecycleState,
        outcome: ProviderOutcome,
        now: datetime,
        manual_review: bool = False,
        lease_owner: str | None = None,
        lease_expires_at: datetime | None = None,
        resolution_reason: str | None = None,
    ) -> StoredOperation:
        """Transition the operation, fencing on the stored generation.

        The generation is set to ``expected_generation + 1`` under a
        ``generation = :expected`` condition, so it advances strictly
        monotonically and a stale writer is refused BY DYNAMODB. A caller
        passing a lower generation than the stored one is refused for the
        same reason -- the store never trusts the caller's number over its
        own.

        Reaching a TERMINAL state REMOVEs the due-index attributes so the
        row drops out of every subsequent sweep. They are removed, never
        blanked: DynamoDB rejects an empty string on an index key attribute,
        and a sparse index is the only way a finished entitlement stops
        being re-alerted forever.

        ``resolution_reason``, WHEN PASSED, is written in this SAME
        ``UpdateItem`` -- never a follow-up write that could land only half.
        When omitted it is left ALONE: never ``REMOVE``d. The reconcile
        sweep's own NOT_ATTEMPTED -> FAILED transition passes no reason, and
        that must not blank a reason a post-claim refusal already recorded
        (Ruling P2) -- the row's WHY has to survive into whichever state
        finally becomes definitive.
        """
        if state is OperationLifecycleState.ACTIVE:
            # THE INVARIANT: ACTIVE <=> at least one grant item is in the due
            # index. Now that the EXPIRY due-row lives on the GRANT item, an
            # ACTIVE transition that creates no grant creates no due row --
            # a live entitlement invisible to every sweep, i.e. silent
            # permanent access. So ACTIVE is reachable only through
            # record_active_grant, which writes both halves in one
            # transaction. (Task 18 owns the return-to-ACTIVE path after a
            # partial revoke of overlapping grants; the correct shape there
            # is a transaction carrying a ConditionCheck on a caller-named
            # surviving grant.)
            raise InvalidOperationState(
                f"cannot advance {entitlement_key} to ACTIVE through advance_generation: "
                "ACTIVE is entered only via record_active_grant, which writes the grant and its "
                "expiry due-row in the same transaction"
            )

        # Validate the state/outcome pairing through the domain model before
        # writing, so an illegal combination cannot be persisted and then
        # explode on the way back out.
        self._validate_transition(
            entitlement_key, operation_id, state, outcome, manual_review, now, lease_owner, lease_expires_at
        )

        set_parts = [
            "operation_id = :operation_id",
            "#state = :state",
            "outcome = :outcome",
            "generation = :next_generation",
            "manual_review = :manual_review",
            "updated_at = :now",
        ]
        remove_parts = []
        values = {
            ":operation_id": operation_id,
            ":state": state.value,
            ":outcome": outcome.value,
            ":expected": expected_generation,
            ":next_generation": expected_generation + 1,
            ":manual_review": manual_review,
            ":now": _isoformat(now),
        }
        if resolution_reason is not None:
            set_parts.append("resolution_reason = :resolution_reason")
            values[":resolution_reason"] = resolution_reason

        lease_attributes = self._lease_attributes(lease_owner, lease_expires_at, entitlement_key)
        terminal = state in TERMINAL_STATES
        if terminal:
            # Terminal for the OPERATION: its lease and lease due-row go.
            #
            # Grant items are deliberately NOT touched. This is a
            # single-item update and cannot clear them, and clearing them
            # would be the wrong direction anyway: a REVOKED operation whose
            # grant was never revoked is exactly the inconsistency the sweep
            # exists to find. Dropping the grant from the index would hide
            # live access instead. Callers revoke grants explicitly through
            # revoke_grant.
            remove_parts.extend(["due_shard", "due_at", "due_kind", "lease_owner", "lease_expires_at"])
        elif lease_attributes:
            for name, value in lease_attributes.items():
                set_parts.append(f"{name} = :{name}")
                values[f":{name}"] = value
        else:
            # No lease held: clear the lease and its lease due-row. The
            # entitlement's EXPIRY due-rows are unaffected -- they live on
            # the grant items now, so releasing a lease can no longer
            # destroy them. That destruction was the root cause behind three
            # separate lost-expiry paths.
            remove_parts.extend(["lease_owner", "lease_expires_at", "due_shard", "due_at", "due_kind"])

        expression = "SET " + ", ".join(set_parts)
        if remove_parts:
            expression += " REMOVE " + ", ".join(remove_parts)

        try:
            response = self._table.update_item(
                Key={"pk": self._pk(entitlement_key), "sk": _OPERATION_SK},
                UpdateExpression=expression,
                ConditionExpression="generation = :expected",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=values,
                ReturnValues="ALL_NEW",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            current = self.read_operation_for_action(entitlement_key)
            if current is None:
                raise OperationNotFound(f"no operation to advance for {entitlement_key}") from error
            raise StaleGeneration(
                f"expected generation {expected_generation} for {entitlement_key} "
                f"but the stored generation is {current.generation}; a concurrent writer moved past this one"
            ) from error
        return self._deserialize_operation(response["Attributes"])

    def record_refusal_reason(
        self,
        entitlement_key: str,
        *,
        operation_id: str,
        expected_generation: int,
        reason: str,
        now: datetime,
    ) -> bool:
        """Record WHY a post-claim refusal happened, WITHOUT resolving it.

        Task 8 / Ruling P2. A post-claim refusal (a fresh check blocks the
        write, an expiry reservation fails, a pre-write drift is caught) is
        deliberately left ``grant_pending``/``not_attempted`` -- nothing was
        resolved and the row must remain visible to whatever tries again or
        quarantines it. But that leaves nowhere to record WHY this attempt
        stopped, and without it a later definitive resolution (or the
        reconcile sweep's own NOT_ATTEMPTED -> FAILED move) carries no reason
        at all. This writes the reason alone, conditioned on the operation
        still being exactly that shape.

        "VISIBLE" HOLDS ONLY BECAUSE THE CLAIM TAKES THE LEASE. The sweep
        finds a row through the due index, which only a lease populates, and
        ``authority.consume_authorization`` begins the operation under the
        worker's lease and invocation deadline. A row left here therefore
        becomes due when that deadline passes and is then paged and moved to
        FAILED by the sweep, with this reason kept. Without that lease the
        row would be invisible to the sweep and would block every later
        operation on the entitlement.

        BEST EFFORT ON A LOSING RACE, NOT EXCEPTION-FREE: a stale generation
        or an operation already resolved to something else is a CONDITIONAL
        failure, and that alone returns ``False`` rather than raising --
        the refusal this accompanies is correct either way, only the
        annotation is lost. Any OTHER ``ClientError`` (throttling, an
        AWS-side fault) is re-raised, by the same store convention every
        other conditional write in this module follows; the caller decides
        whether to swallow that too. The generation is deliberately NOT
        advanced: this is not a state transition, and bumping it would fence
        out whatever legitimately resolves the operation next.
        """
        try:
            self._table.update_item(
                Key={"pk": self._pk(entitlement_key), "sk": _OPERATION_SK},
                UpdateExpression="SET resolution_reason = :reason",
                ConditionExpression=(
                    "operation_id = :operation_id AND generation = :expected "
                    "AND #state = :grant_pending AND outcome = :not_attempted"
                ),
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues={
                    ":reason": reason,
                    ":operation_id": operation_id,
                    ":expected": expected_generation,
                    ":grant_pending": OperationLifecycleState.GRANT_PENDING.value,
                    ":not_attempted": ProviderOutcome.NOT_ATTEMPTED.value,
                },
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            return False
        return True

    def scan_in_flight_operation_keys(self) -> list[str]:
        """Entitlement keys whose OPERATION row is GRANT_PENDING or
        REVOCATION_PENDING, found by a Scan of the base table.

        The due index cannot find a row with no due attributes, which is the
        shape the stuck-operation detector exists for, so this is the one
        place a Scan is right. EVENTUALLY CONSISTENT, and a filtered Scan can
        return EMPTY pages with a ``LastEvaluatedKey`` (the filter runs after
        the read), so it pages until the key is absent. KEYS ONLY: the caller
        must re-read each with ``read_operation_for_action`` before deciding
        anything, the same rule as the KEYS_ONLY due index.
        """
        keys: list[str] = []
        kwargs: dict[str, Any] = {
            "FilterExpression": Attr("sk").eq(_OPERATION_SK)
            & Attr("state").is_in([state.value for state in sorted(_IN_FLIGHT_STATES, key=lambda s: s.value)]),
            "ProjectionExpression": "entitlement_key",
        }
        started = time.monotonic()
        pages = 0
        scanned = 0
        while True:
            response = self._table.scan(**kwargs)
            pages += 1
            scanned += int(response.get("ScannedCount", 0))
            keys.extend(item["entitlement_key"] for item in response.get("Items", []))
            last_key = response.get("LastEvaluatedKey")
            if not last_key:
                break
            kwargs["ExclusiveStartKey"] = last_key
        seconds = time.monotonic() - started
        logger.info(
            "github_jit.reconcile.in_flight_scan pages=%d scanned=%d matched=%d seconds=%.1f",
            pages,
            scanned,
            len(keys),
            seconds,
        )
        if seconds >= IN_FLIGHT_SCAN_SLOW_SECONDS:
            logger.warning(
                "github_jit.reconcile.in_flight_scan_slow pages=%d scanned=%d matched=%d seconds=%.1f",
                pages,
                scanned,
                len(keys),
                seconds,
            )
        return keys

    def read_operation_for_action(self, entitlement_key: str) -> StoredOperation | None:
        """Strongly consistent read of the operation row -- the read every
        worker must do before deciding to call GitHub."""
        response = self._table.get_item(
            Key={"pk": self._pk(entitlement_key), "sk": _OPERATION_SK},
            ConsistentRead=True,
        )
        item = response.get("Item")
        return None if item is None else self._deserialize_operation(item)

    # -- active grants -----------------------------------------------------

    # -- expiry reservation (Task 16) --------------------------------------

    def reserve_expiry(
        self,
        entitlement_key: str,
        *,
        grant_id: str,
        intent_id: str,
        organization_id: str,
        granted_at: datetime,
        expires_at: datetime,
        authorization_generation: int,
        expected_generation: int,
        now: datetime,
    ) -> StoredReservation:
        """Persist ONE absolute start/deadline plus its due-index entry, in a
        transaction fenced on the operation's generation.

        This is step one of "expiry is durable before any permission is
        granted", and NOTHING here creates a schedule or marks delivery
        ready: after this call the deadline and the due row survive a crash,
        so a sweep can find an entitlement whose grant never landed, and
        ``record_active_grant`` still refuses because the row is not ready.

        THE DEADLINE IS ANCHORED ONCE, with ``if_not_exists`` on both
        ``granted_at`` and ``expires_at``. A redelivery therefore keeps the
        ORIGINAL deadline even if the caller passes a fresher one -- design
        section 6: "Queue delays and retries never extend expiry." The
        returned reservation is re-read, so the caller is TOLD the anchored
        values rather than believing its own.

        Fenced on the operation generation for the same reason every other
        mutation here is: a predecessor that comes back to life must not
        reserve expiry under a generation a successor has already passed.
        """
        due_at = _epoch(expires_at)
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire(
                                {"pk": self._pk(entitlement_key), "sk": self._reservation_sk(grant_id)}
                            ),
                            "UpdateExpression": (
                                "SET entitlement_key = :entitlement_key, grant_id = :grant_id, "
                                "intent_id = :intent_id, organization_id = :organization_id, "
                                # ANCHORED, like the deadline itself, and for
                                # a concrete failure: a worker that created
                                # the schedule (payload naming generation 1)
                                # and died before marking ready would, on a
                                # redelivery after the envelope's 120s TTL,
                                # be re-authorized at generation 2. An
                                # unconditional SET here would then make the
                                # payload say 2 while the existing schedule
                                # says 1 -- ScheduleMismatch forever, the
                                # operation stranded in GRANT_PENDING. The
                                # reservation records the authorization it
                                # was RESERVED under, once.
                                "authorization_generation = "
                                "if_not_exists(authorization_generation, :authorization_generation), "
                                "granted_at = if_not_exists(granted_at, :granted_at), "
                                "expires_at = if_not_exists(expires_at, :expires_at), "
                                "expiry_delivery_ready = if_not_exists(expiry_delivery_ready, :false), "
                                # ANCHORED TOO -- and this is not symmetry for
                                # its own sake. due_at is derived from the
                                # CALLER's expires_at, so leaving it
                                # unconditional while anchoring expires_at let
                                # the two halves of one deadline disagree: the
                                # row would keep the original time while the
                                # sweep-facing index moved to whatever a
                                # redelivery passed. "The row, the index and
                                # the schedule cannot disagree" has to be true
                                # at the STORE, not only for the one caller
                                # that happens to pass an already-anchored
                                # value.
                                "due_shard = if_not_exists(due_shard, :due_shard), "
                                "due_at = if_not_exists(due_at, :due_at), "
                                "due_kind = if_not_exists(due_kind, :due_kind), "
                                "updated_at = :now"
                            ),
                            # A LANDED RESERVATION IS NOT RE-RESERVABLE. Once
                            # record_active_grant hands the due row over it
                            # sets grant_landed_at and REMOVEs the due
                            # attributes; re-reserving would add them back
                            # beside the GRANT# row's, giving one grant TWO
                            # expiry rows in the index. Reachable only if a
                            # caller reuses a grant_id under a new operation,
                            # which Task 17 must not do -- but "must not" is
                            # not a guarantee, and this is.
                            "ConditionExpression": "attribute_not_exists(grant_landed_at)",
                            "ExpressionAttributeValues": self._to_wire(
                                {
                                    ":entitlement_key": entitlement_key,
                                    ":grant_id": grant_id,
                                    ":intent_id": intent_id,
                                    ":organization_id": organization_id,
                                    ":authorization_generation": authorization_generation,
                                    ":granted_at": _isoformat(granted_at),
                                    ":expires_at": _isoformat(expires_at),
                                    ":false": False,
                                    ":due_shard": self._due_shard(DueKind.EXPIRY, entitlement_key),
                                    ":due_at": due_at,
                                    ":due_kind": DueKind.EXPIRY.value,
                                    ":now": _isoformat(now),
                                }
                            ),
                        }
                    },
                    {
                        # The operation must still be the one this caller
                        # observed, and must still be mid-grant. A
                        # ConditionCheck rather than an Update: reserving
                        # expiry is not a lifecycle transition and must not
                        # consume a generation -- the grant itself does that.
                        "ConditionCheck": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": _OPERATION_SK}),
                            "ConditionExpression": "generation = :expected AND #state = :grant_pending",
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": self._to_wire(
                                {
                                    ":expected": expected_generation,
                                    ":grant_pending": OperationLifecycleState.GRANT_PENDING.value,
                                }
                            ),
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            # Checked FIRST: this one is a caller bug (a reused grant id), not
            # a concurrency loss, and reporting it as a stale generation would
            # send an operator hunting a race that never happened.
            landed = self.read_reservation_for_action(entitlement_key, grant_id)
            if landed is not None and landed.due_at is None and landed.expiry_delivery_ready:
                raise GrantConflict(
                    f"grant {grant_id} for {entitlement_key} has already landed; its expiry reservation is "
                    "not re-reservable (re-adding its due attributes would give one grant two rows in the "
                    "expiry index). Mint a fresh grant id per operation."
                ) from error
            current = self.read_operation_for_action(entitlement_key)
            if current is None:
                raise OperationNotFound(
                    f"cannot reserve expiry for {entitlement_key}: no operation exists (start one with begin_operation)"
                ) from error
            if current.generation != expected_generation:
                raise StaleGeneration(
                    f"expected generation {expected_generation} for {entitlement_key} "
                    f"but the stored generation is {current.generation}"
                ) from error
            raise InvalidOperationState(
                f"cannot reserve expiry for {entitlement_key} while the operation is "
                f"{current.state.value!r}; expiry is reserved only from "
                f"{OperationLifecycleState.GRANT_PENDING.value!r}"
            ) from error
        reserved = self.read_reservation_for_action(entitlement_key, grant_id)
        if reserved is None:  # pragma: no cover - the transaction just wrote it
            raise OperationNotFound(
                f"reservation for {entitlement_key}/{grant_id} vanished between transaction and read"
            )
        return reserved

    def release_reservation_due(
        self, entitlement_key: str, *, grant_id: str, expected_generation: int, now: datetime
    ) -> None:
        """Take a reservation whose grant will never land out of the due index.

        The row stays as the record of what was reserved. Refused if the
        operation has moved past ``expected_generation`` since the caller read
        it, or if the grant has landed after all (``StaleGeneration``). A later
        ``reserve_expiry`` for the same grant id puts the due attributes back.
        """
        pk = self._pk(entitlement_key)
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "ConditionCheck": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": pk, "sk": _OPERATION_SK}),
                            "ConditionExpression": "generation = :expected",
                            "ExpressionAttributeValues": self._to_wire({":expected": expected_generation}),
                        }
                    },
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"pk": pk, "sk": self._reservation_sk(grant_id)}),
                            "UpdateExpression": "SET updated_at = :now REMOVE due_shard, due_at, due_kind",
                            "ConditionExpression": "attribute_exists(pk) AND attribute_not_exists(grant_landed_at)",
                            "ExpressionAttributeValues": self._to_wire({":now": _isoformat(now)}),
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            raise StaleGeneration(
                f"could not release the reservation {entitlement_key}/{grant_id}: it changed after it was read"
            ) from error

    def mark_expiry_delivery_ready(
        self,
        entitlement_key: str,
        *,
        grant_id: str,
        expires_at: datetime,
        schedule_name: str,
        schedule_arn: str,
        now: datetime,
    ) -> StoredReservation:
        """The LAST step, and the one a grant's precondition reads.

        Conditional on the stored ``expires_at`` still being the deadline
        that was actually SCHEDULED. Marking ready against a deadline the
        schedule does not fire at is how a grant ends up with a durable row
        claiming a time nothing enforces, so the two are tied together by
        DynamoDB rather than by call ordering.
        """
        try:
            self._table.update_item(
                Key={"pk": self._pk(entitlement_key), "sk": self._reservation_sk(grant_id)},
                UpdateExpression=(
                    "SET expiry_delivery_ready = :true, schedule_name = :schedule_name, "
                    "schedule_arn = :schedule_arn, expiry_delivery_ready_at = :now, updated_at = :now"
                ),
                ConditionExpression="attribute_exists(pk) AND expires_at = :expires_at",
                ExpressionAttributeValues={
                    ":true": True,
                    ":schedule_name": schedule_name,
                    ":schedule_arn": schedule_arn,
                    ":expires_at": _isoformat(expires_at),
                    ":now": _isoformat(now),
                },
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            stored = self.read_reservation_for_action(entitlement_key, grant_id)
            raise ExpiryDeliveryNotReady(
                f"cannot mark expiry delivery ready for {entitlement_key}/{grant_id} at {expires_at.isoformat()}: "
                f"stored deadline is {None if stored is None else stored.expires_at}"
            ) from error
        marked = self.read_reservation_for_action(entitlement_key, grant_id)
        if marked is None:  # pragma: no cover - the update just wrote it
            raise OperationNotFound(f"reservation for {entitlement_key}/{grant_id} vanished after marking ready")
        return marked

    def read_reservation_for_action(self, entitlement_key: str, grant_id: str) -> StoredReservation | None:
        """Strongly consistent, like every read that decides a mutation."""
        item = self._table.get_item(
            Key={"pk": self._pk(entitlement_key), "sk": self._reservation_sk(grant_id)},
            ConsistentRead=True,
        ).get("Item")
        if item is None:
            return None
        due_at = item.get("due_at")
        return StoredReservation(
            entitlement_key=item["entitlement_key"],
            grant_id=item["grant_id"],
            intent_id=item["intent_id"],
            organization_id=item["organization_id"],
            granted_at=_parse_datetime(item["granted_at"]),
            expires_at=_parse_datetime(item["expires_at"]),
            # DynamoDB returns N attributes as Decimal.
            authorization_generation=int(item["authorization_generation"]),
            expiry_delivery_ready=bool(item["expiry_delivery_ready"]),
            schedule_name=item.get("schedule_name"),
            schedule_arn=item.get("schedule_arn"),
            due_at=None if due_at is None else datetime.fromtimestamp(int(due_at), tz=UTC),
        )

    def record_active_grant(
        self,
        entitlement_key: str,
        grant: ManagedGrant,
        *,
        expected_generation: int,
        now: datetime,
    ) -> StoredOperation:
        """Record a landed grant and move the operation to ACTIVE atomically.

        Both writes go in ONE transaction fenced on the SAME generation: a
        grant row landing without its matching operation transition would
        leave access live with the operation still claiming GRANT_PENDING,
        and a concurrent revoke holding the old generation must lose to it.

        ``expires_at`` is anchored ONCE. A retried delivery of the same
        grant id keeps the ORIGINAL deadline -- design section 6: "Queue
        delays and retries never extend expiry."

        TASK 16 PRECONDITION, ENFORCED IN THIS TRANSACTION: a reservation row
        for this grant must exist, be marked ``expiry_delivery_ready``, and
        carry EXACTLY ``grant.expires_at``. Otherwise ``ExpiryDeliveryNotReady``
        is raised and no grant row lands. Reserve first with
        ``reserve_expiry``, then create and verify the schedule, then
        ``mark_expiry_delivery_ready`` -- ``src/github_jit/scheduling.py``
        does all three in order and is the only production caller. The check
        is a ConditionExpression rather than a caller-side read because a
        caller that forgets, or whose earlier read went stale, would
        otherwise leave GitHub access that never expires.

        The same transaction item also HANDS THE DUE ROW OVER: the
        reservation's due attributes are removed as this grant row's are
        written, so exactly one expiry row per grant is in the index.
        """
        grant_item = {
            "pk": self._pk(entitlement_key),
            "sk": f"{_GRANT_SK_PREFIX}{grant.grant_id}",
            "entitlement_key": entitlement_key,
            "grant_id": grant.grant_id,
            "role": grant.role,
            "granted_at": _isoformat(grant.granted_at),
            "expires_at": _isoformat(grant.expires_at),
            "revoked": grant.revoked,
            # THE EXPIRY DUE-ROW LIVES HERE, on the grant item -- not on the
            # operation item, where it shared one slot with the lease stream
            # and was destroyed by every lease write and every overlapping
            # grant. One due row per grant also makes "the earliest
            # unexpired deadline" fall out for free: the sweep simply finds
            # whichever grant rows are past due.
            "due_shard": self._due_shard(DueKind.EXPIRY, entitlement_key),
            "due_at": _epoch(grant.expires_at),
            "due_kind": DueKind.EXPIRY.value,
        }
        operation_update = {
            "TableName": self._table_name,
            "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": _OPERATION_SK}),
            # The operation row no longer carries due attributes for the
            # expiry stream; it keeps only its own lease, which this
            # transition releases.
            "UpdateExpression": (
                "SET #state = :state, outcome = :outcome, generation = :next_generation, "
                "updated_at = :now REMOVE lease_owner, lease_expires_at, due_shard, due_at, due_kind, "
                # TASK 19. THE CALL IS NO LONGER OUTSTANDING -- it landed, and
                # this transaction is the proof. Left in place, call_grant_id
                # would go on naming this grant after it expired and after
                # later grants landed, so a sweep reading it would re-drive
                # the WRONG grant and strand the right one.
                "call_grant_id, call_role, call_started_at"
            ),
            # Fenced on the generation AND the state. Generation alone let a
            # second grant land on an already-ACTIVE entitlement with no
            # begin_operation at all, which made begin_operation's in-flight
            # serialization decorative. A grant lands only from
            # GRANT_PENDING; its mirror, revoke_grant, only from
            # REVOCATION_PENDING.
            "ConditionExpression": "generation = :expected AND #state = :grant_pending",
            "ExpressionAttributeNames": {"#state": "state"},
            "ExpressionAttributeValues": self._to_wire(
                {
                    ":state": OperationLifecycleState.ACTIVE.value,
                    ":outcome": ProviderOutcome.OBSERVED_SUCCESS.value,
                    ":expected": expected_generation,
                    ":next_generation": expected_generation + 1,
                    ":now": _isoformat(now),
                    ":grant_pending": OperationLifecycleState.GRANT_PENDING.value,
                }
            ),
        }
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(grant_item),
                            # A retried delivery must not rewrite the row --
                            # above all not expires_at, which is anchored once.
                            "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)",
                        }
                    },
                    {"Update": operation_update},
                    # TASK 16. THE ORDERING GUARANTEE, AS A CONDITION.
                    # Durable, verified expiry delivery must already exist
                    # for exactly this deadline, or this grant does not land.
                    # A caller cannot substitute its own earlier read: the
                    # check happens inside the same transaction as the write.
                    #
                    # The SAME item also HANDS ITS DUE ROW OVER here: the
                    # reservation's due attributes are REMOVEd as the GRANT#
                    # row's are written, so exactly one expiry row per grant
                    # is in the index at any instant and the index stays
                    # sparse. Removed, never blanked -- DynamoDB rejects an
                    # empty string on an index key attribute.
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire(
                                {"pk": self._pk(entitlement_key), "sk": self._reservation_sk(grant.grant_id)}
                            ),
                            "UpdateExpression": (
                                "SET grant_landed_at = :now, updated_at = :now REMOVE due_shard, due_at, due_kind"
                            ),
                            "ConditionExpression": (
                                "attribute_exists(pk) AND expiry_delivery_ready = :true "
                                "AND expires_at = :grant_expires_at"
                            ),
                            "ExpressionAttributeValues": self._to_wire(
                                {
                                    ":true": True,
                                    ":grant_expires_at": _isoformat(grant.expires_at),
                                    ":now": _isoformat(now),
                                }
                            ),
                        }
                    },
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            existing = self._table.get_item(
                Key={"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{grant.grant_id}"},
                ConsistentRead=True,
            ).get("Item")
            current = self.read_operation_for_action(entitlement_key)
            # TASK 16. Read here so the FINAL branch below can distinguish a
            # missing/unready reservation from a genuine lifecycle error. A
            # landed replay is EXEMPT from the check: the handover already
            # removed this row's due attributes and set grant_landed_at, so
            # the tampering branch below must be reached and report
            # GrantConflict rather than a misleading "not ready".
            reservation = self.read_reservation_for_action(entitlement_key, grant.grant_id)
            if existing is not None:
                stored = self._deserialize_grant(existing)
                # COMPARE THE FIELDS, the way save_intent and
                # save_first_baseline do. Keying replay detection on row
                # existence alone accepted a redelivery whose role and
                # expiry had been altered and reported success, while the
                # stored row kept its original values -- the caller then
                # believed it had granted admin for 99 hours.
                if (
                    stored.role != grant.role
                    or stored.expires_at != grant.expires_at
                    or stored.granted_at != grant.granted_at
                ):
                    raise GrantConflict(
                        f"grant {grant.grant_id} for {entitlement_key} is already stored with different "
                        f"values (stored role={stored.role} expires_at={stored.expires_at}; "
                        f"offered role={grant.role} expires_at={grant.expires_at}). "
                        "A stored grant is never rewritten -- it is what expiry acts on.",
                        stored=stored,
                    ) from error
                if current is not None and current.state is OperationLifecycleState.ACTIVE:
                    logger.info(
                        "github_jit.entitlement.grant_replay entitlement_key=%s grant_id=%s",
                        entitlement_key,
                        grant.grant_id,
                    )
                    return current
            if current is None:
                raise OperationNotFound(f"no operation to attach a grant to for {entitlement_key}") from error
            if current.generation != expected_generation:
                raise StaleGeneration(
                    f"expected generation {expected_generation} for {entitlement_key} "
                    f"but the stored generation is {current.generation}"
                ) from error
            # TASK 16. LAST, and ONLY for an operation that is otherwise
            # legitimately mid-grant. Ordering matters in both directions:
            #
            #  * a stale generation or a SKIPPED LIFECYCLE (a second grant
            #    landing on an ACTIVE entitlement with no begin_operation)
            #    must still be reported as itself -- those are
            #    concurrency/ordering bugs, and such a caller has no
            #    reservation either, so a not-ready message would hide the
            #    real defect. That is why GRANT_PENDING is required here.
            #  * a HEALTHY GRANT_PENDING operation whose reservation was
            #    never made must NOT fall through to the unconditional
            #    InvalidOperationState below, whose message would then read
            #    "while the operation is 'grant_pending'; a grant lands only
            #    from 'grant_pending'" -- true, useless, and pointing away
            #    from the missing schedule.
            if current.state is OperationLifecycleState.GRANT_PENDING and (
                reservation is None
                or not reservation.expiry_delivery_ready
                or reservation.expires_at != grant.expires_at
            ):
                raise ExpiryDeliveryNotReady(
                    f"refusing to record a grant for {entitlement_key}/{grant.grant_id}: durable expiry "
                    "delivery is not proven ready for this deadline "
                    f"(reservation={'absent' if reservation is None else reservation}). If the grant lands and "
                    "the schedule does not, the access never expires."
                ) from error
            raise InvalidOperationState(
                f"cannot record a grant for {entitlement_key} while the operation is "
                f"{current.state.value!r}; a grant lands only from {OperationLifecycleState.GRANT_PENDING.value!r} "
                "(start one with begin_operation)"
            ) from error
        return self.read_operation_for_action(entitlement_key)

    def cancel_grant(self, entitlement_key: str, grant_id: str, *, now: datetime, reason: str) -> None:
        """TASK 18. Mark a grant cancelled IRREVOCABLY, BEFORE any cleanup.

        THE MARK IS A TRUNCATION, NOT A REVOCATION: ``expires_at := now``.
        That is the single edit that drops the grant out of
        ``desired_direct_role``'s "unexpired" set -- the shared authority on
        precedence -- so every recomputation from this instant forward treats
        the lease as over, whether or not the GitHub cleanup has run yet.

        WHY NOT JUST CALL ``revoke_grant``. Two reasons, both load-bearing:

        * ``revoke_grant`` REMOVEs the due attributes. A cancellation whose
          cleanup then died would leave a grant that NOTHING sweeps -- managed
          GitHub access live forever, which is the precise failure this
          feature exists to prevent. Truncation instead leaves the row in the
          due index and makes it due NOW, so the sweep re-finds it.
        * ``revoked=True`` is a claim that the provider state was put back.
          Nothing has been said to GitHub at this point, so asserting it here
          would be the same lie as marking expiry on a missing membership.

        Everything downstream of this call is therefore the ORDINARY EXPIRY
        PATH -- there is no second cleanup lane to keep in step.

        Idempotent by CONDITION, not by a pre-read: ``expires_at > :now``
        makes a redelivered cancellation a no-op rather than an edit that
        pushes the deadline forward on every attempt.
        """
        try:
            self._table.update_item(
                Key={"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{grant_id}"},
                UpdateExpression=(
                    "SET expires_at = :now, due_at = :due_at, cancelled_at = :now, cancellation_reason = :reason"
                ),
                # BOTH conjuncts matter and they refuse different things:
                # ``revoked = :false`` refuses a grant whose access is already
                # back at baseline (re-indexing it would re-drive cleanup
                # forever), and ``expires_at > :now`` makes the replay a no-op.
                ConditionExpression=("attribute_exists(pk) AND revoked = :false AND expires_at > :now"),
                ExpressionAttributeValues={
                    ":now": _isoformat(now),
                    ":due_at": _epoch(now),
                    ":reason": reason,
                    ":false": False,
                },
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            # WHICH conjunct refused is not knowable from the exception, so it
            # is established by a consistent re-read. A caller must be able to
            # tell "no such grant" from "already revoked" from "already
            # cancelled" -- they are three different operator situations.
            item = self._table.get_item(
                Key={"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{grant_id}"},
                ConsistentRead=True,
            ).get("Item")
            if item is None:
                raise GrantConflict(f"no grant {grant_id} to cancel for {entitlement_key}") from error
            stored = self._deserialize_grant(item)
            if stored.revoked:
                raise GrantConflict(
                    f"grant {grant_id} for {entitlement_key} is already revoked; "
                    "its access is already back at baseline",
                    stored,
                ) from error
            # Already expired or already cancelled: the desired-role
            # computation ALREADY excludes it, which is all this method
            # promises. A no-op, not an error.
            logger.info(
                "github_jit.entitlement.cancel_replay entitlement_key=%s grant_id=%s",
                entitlement_key,
                grant_id,
            )
            return
        logger.info(
            "github_jit.entitlement.grant_cancelled entitlement_key=%s grant_id=%s reason=%s",
            entitlement_key,
            grant_id,
            reason,
        )

    def revoke_grant(
        self,
        entitlement_key: str,
        grant_id: str,
        *,
        expected_generation: int,
        now: datetime,
        resolve_to: OperationLifecycleState | None = None,
        surviving_grant_id: str | None = None,
    ) -> StoredOperation:
        """Mark one managed grant revoked and drop it out of the due index.

        The REMOVE path for grant rows. One transaction: the grant item is
        flagged and its due attributes REMOVEd (removed, never blanked --
        DynamoDB rejects an empty string on an index key attribute), while
        the operation's generation advances under a condition on BOTH the
        generation and REVOCATION_PENDING. That state condition mirrors
        record_active_grant's GRANT_PENDING one: a revoke landing on an
        entitlement nobody claimed a revocation for means the lifecycle was
        skipped.

        TASK 18 EXTENDS THIS ADDITIVELY. ``resolve_to`` settles the operation
        IN THE SAME TRANSACTION as the grant flag, and defaults to ``None`` --
        which is exactly Task 16's behaviour, so no existing caller or test
        changes.

        WHY THE RESOLUTION CANNOT BE A SECOND WRITE. Between two writes the
        operation would read terminal while a live grant sat outside the due
        index: silent permanent access, and precisely the invariant
        ``advance_generation`` refuses ACTIVE in order to protect. That
        method's own comment names this shape -- "a transaction carrying a
        ConditionCheck on a caller-named surviving grant".

        * ``resolve_to=EXPIRED``/``REVOKED`` -- the last managed grant is
          gone. Terminal, so the operation's lease and due attributes go too.
        * ``resolve_to=ACTIVE`` -- overlapping leases; one survives. It MUST
          be named in ``surviving_grant_id`` and is CONDITION-CHECKED to be
          unrevoked and still in the due index. Without that check this call
          could assert ACTIVE with nothing left to sweep, which is the same
          hole from the other direction.
        """
        if resolve_to is OperationLifecycleState.ACTIVE and not surviving_grant_id:
            raise InvalidOperationState(
                f"cannot resolve {entitlement_key} to ACTIVE without naming a surviving grant: "
                "ACTIVE asserts that a managed grant is still in the due index"
            )
        if resolve_to is not None and resolve_to is not OperationLifecycleState.ACTIVE:
            # The domain model owns (state, outcome) legality; a terminal
            # resolution is validated through it rather than trusted here.
            self._validate_transition(
                entitlement_key,
                f"revoke-{grant_id}",
                resolve_to,
                ProviderOutcome.OBSERVED_SUCCESS,
                False,
                now,
                None,
                None,
            )

        operation_set = ["generation = :next_generation", "updated_at = :now"]
        operation_remove: list[str] = []
        operation_values: dict[str, Any] = {
            ":expected": expected_generation,
            ":next_generation": expected_generation + 1,
            ":now": _isoformat(now),
            ":revocation_pending": OperationLifecycleState.REVOCATION_PENDING.value,
        }
        if resolve_to is not None:
            operation_set.extend(["#state = :resolved_state", "outcome = :outcome", "manual_review = :false"])
            operation_values[":resolved_state"] = resolve_to.value
            # OBSERVED_SUCCESS in both directions, and it is not a formality:
            # the model permits EXPIRED/REVOKED/ACTIVE with nothing else, so a
            # caller reaching here without a confirmed provider result would
            # be refused by _validate_transition above.
            operation_values[":outcome"] = ProviderOutcome.OBSERVED_SUCCESS.value
            operation_values[":false"] = False
            if resolve_to in TERMINAL_STATES:
                operation_remove.extend(["due_shard", "due_at", "due_kind", "lease_owner", "lease_expires_at"])
            else:
                # ACTIVE: the operation is settled, so its LEASE is released,
                # but the entitlement stays in the index through the surviving
                # GRANT row -- which the ConditionCheck below proves.
                operation_remove.extend(["lease_owner", "lease_expires_at"])

        operation_expression = "SET " + ", ".join(operation_set)
        if operation_remove:
            operation_expression += " REMOVE " + ", ".join(operation_remove)

        transact_items: list[dict] = [
            {
                "Update": {
                    "TableName": self._table_name,
                    "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{grant_id}"}),
                    "UpdateExpression": ("SET revoked = :true, revoked_at = :now REMOVE due_shard, due_at, due_kind"),
                    "ConditionExpression": "attribute_exists(pk) AND revoked = :false",
                    "ExpressionAttributeValues": self._to_wire(
                        {":true": True, ":false": False, ":now": _isoformat(now)}
                    ),
                }
            },
            {
                "Update": {
                    "TableName": self._table_name,
                    "Key": self._to_wire({"pk": self._pk(entitlement_key), "sk": _OPERATION_SK}),
                    "UpdateExpression": operation_expression,
                    "ConditionExpression": "generation = :expected AND #state = :revocation_pending",
                    "ExpressionAttributeNames": {"#state": "state"},
                    "ExpressionAttributeValues": self._to_wire(operation_values),
                }
            },
        ]
        if surviving_grant_id:
            transact_items.append(
                {
                    "ConditionCheck": {
                        "TableName": self._table_name,
                        "Key": self._to_wire(
                            {"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{surviving_grant_id}"}
                        ),
                        # FOUR conjuncts. What each one buys, stated honestly
                        # because two of them are NOT independently pinnable:
                        #
                        #  * ``attribute_exists(pk)`` -- the survivor exists.
                        #  * ``revoked = :false`` and ``attribute_exists(due_at)``
                        #    -- MUTUALLY REDUNDANT TODAY. ``revoke_grant`` is
                        #    the only writer of either, and it sets ``revoked``
                        #    and REMOVEs ``due_at`` in the same update, so no
                        #    reachable state satisfies one and not the other.
                        #    Mutation testing confirms it: deleting either
                        #    alone leaves every test green, and deleting BOTH
                        #    fails. They are kept as defence in depth -- each
                        #    states a different property ACTIVE depends on
                        #    (not revoked / still sweepable), and a future
                        #    writer that touched only one would otherwise open
                        #    the hole silently.
                        #  * ``expires_at > :now`` -- still UNEXPIRED, and the
                        #    one conjunct the others genuinely cannot cover: a
                        #    grant truncated by ``cancel_grant`` keeps
                        #    ``revoked = False`` AND its ``due_at``, yet
                        #    ``desired_direct_role`` already excludes it.
                        #    Without this a cancelled survivor would justify
                        #    ACTIVE for access that is over. Independently
                        #    pinned by
                        #    test_returning_to_active_refuses_when_the_named_survivor_was_cancelled.
                        "ConditionExpression": (
                            "attribute_exists(pk) AND revoked = :false "
                            "AND attribute_exists(due_at) AND expires_at > :now"
                        ),
                        "ExpressionAttributeValues": self._to_wire({":false": False, ":now": _isoformat(now)}),
                    }
                }
            )

        try:
            self._client.transact_write_items(TransactItems=transact_items)
        except ClientError as error:
            if not _is_transaction_cancelled(error):
                raise
            self._reraise_unexpected_cancellation(error)
            existing = self._table.get_item(
                Key={"pk": self._pk(entitlement_key), "sk": f"{_GRANT_SK_PREFIX}{grant_id}"},
                ConsistentRead=True,
            ).get("Item")
            current = self.read_operation_for_action(entitlement_key)
            if surviving_grant_id and self._condition_failed_at(error, index=2):
                # DIAGNOSED FIRST, and deliberately ahead of the replay branch
                # below: when the survivor is what failed, the target grant is
                # untouched and would otherwise be reported as an ordinary
                # state refusal, pointing an operator at the wrong row.
                # Returning to ACTIVE over a dead survivor is the one outcome
                # here that would hide live access from every sweep, so it
                # gets its own reason.
                #
                # READ OFF THE TRANSACTION'S OWN CancellationReasons (the
                # survivor's ConditionCheck is item index 2), NOT by
                # re-evaluating the four conjuncts in Python. Restating them
                # here made this branch a SECOND, INDEPENDENT copy of the
                # condition -- so mutation testing showed the DynamoDB
                # conjuncts could be deleted one at a time with every test
                # still green: the Python copy silently took over. DynamoDB is
                # the only thing that actually refused the write, so it is the
                # only honest source for why.
                raise InvalidOperationState(
                    f"cannot resolve {entitlement_key} to ACTIVE: the named surviving grant "
                    f"{surviving_grant_id} is missing, revoked, expired, or no longer in the due index"
                ) from error
            if existing is not None and bool(existing.get("revoked")):
                # Already revoked: a redelivered revocation is idempotent,
                # and the grant is already out of the index.
                logger.info(
                    "github_jit.entitlement.revoke_replay entitlement_key=%s grant_id=%s",
                    entitlement_key,
                    grant_id,
                )
                return current
            if existing is None:
                raise OperationNotFound(f"no grant {grant_id} to revoke for {entitlement_key}") from error
            if current is None:
                raise OperationNotFound(f"no operation for {entitlement_key}") from error
            if current.generation != expected_generation:
                raise StaleGeneration(
                    f"expected generation {expected_generation} for {entitlement_key} "
                    f"but the stored generation is {current.generation}"
                ) from error
            raise InvalidOperationState(
                f"cannot revoke a grant for {entitlement_key} while the operation is "
                f"{current.state.value!r}; a revocation lands only from "
                f"{OperationLifecycleState.REVOCATION_PENDING.value!r}"
            ) from error
        return self.read_operation_for_action(entitlement_key)

    def read_active_grants_for_action(self, entitlement_key: str) -> list[ManagedGrant]:
        """Strongly consistent query of this entitlement's grant rows.

        A Query on the table's OWN key (not the GSI) so it is consistent:
        the maximum-role computation that decides what GitHub should hold
        must never run on eventually consistent data.
        """
        return [self._deserialize_grant(item) for item in self._grant_items(entitlement_key)]

    def _grant_items(self, entitlement_key: str) -> list[dict]:
        """Every grant row, revoked and expired ones included, as stored."""
        items: list[dict] = []
        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("pk").eq(self._pk(entitlement_key)) & Key("sk").begins_with(_GRANT_SK_PREFIX),
            "ConsistentRead": True,
        }
        while True:
            response = self._table.query(**kwargs)
            items.extend(response.get("Items", []))
            last_key = response.get("LastEvaluatedKey")
            if not last_key:
                return items
            kwargs["ExclusiveStartKey"] = last_key

    # -- operator incidents ------------------------------------------------

    def claim_incident_notification(
        self, entitlement_key: str, *, incident_key: str, reason: str, now: datetime
    ) -> bool:
        """Claim the right to NOTIFY about an incident, opening it if new.

        TASK 20. The deduplication primitive, and the delivery outbox, in one
        row -- because they cannot safely be two.

        THE ROW IS THE OUTBOX, AND THAT IS THE POINT. An earlier cut wrote the
        incident row and then delivered the alert. A delivery that raised (a
        Slack outage is exactly the case alerting exists for) left the row
        behind, so every later sweep read "already open" and stayed quiet: the
        page was lost permanently, and the louder the incident the likelier it
        was lost. Recording DELIVERY separately from EXISTENCE is what makes a
        crashed delivery retryable.

        Returns ``True`` when the caller should deliver -- either it just
        opened the incident, or the incident is open but UNDELIVERED because
        a previous attempt died. Returns ``False`` only when a delivery is
        already recorded.

        CONDITIONAL, not read-then-write: two sweeps would both read
        "undelivered" and both page. DynamoDB picks the winner, so exactly one
        caller is told ``True`` per delivery.

        A CLOSED incident re-opens (see ``close_incident``): the same
        entitlement and grant can become overdue again for a new reason, and a
        stale row must not silence the recurrence.
        """
        key = {"pk": self._pk(entitlement_key), "sk": f"{_INCIDENT_SK_PREFIX}{incident_key}"}
        try:
            self._table.update_item(
                Key=key,
                UpdateExpression=(
                    "SET entitlement_key = :ek, incident_key = :ik, reason = :reason, "
                    "opened_at = if_not_exists(opened_at, :now), notified_at = :now "
                    "REMOVE closed_at"
                ),
                # DELIVER WHEN: the row is new, OR it exists but no delivery
                # was ever recorded, OR it was closed and is recurring.
                ConditionExpression=(
                    "attribute_not_exists(sk) OR attribute_not_exists(notified_at) OR attribute_exists(closed_at)"
                ),
                ExpressionAttributeValues={
                    ":ek": entitlement_key,
                    ":ik": incident_key,
                    ":reason": reason,
                    ":now": _isoformat(now),
                },
            )
        except ClientError as error:
            if _is_conditional_failure(error):
                return False
            raise
        return True

    def reopen_incident_for_delivery(self, entitlement_key: str, *, incident_key: str) -> None:
        """Undo a notification claim whose delivery then failed.

        The compensating half of ``claim_incident_notification``. Removing
        ``notified_at`` (rather than deleting the row) keeps ``opened_at``,
        so the incident's true age survives a failed delivery and the next
        sweep re-claims and re-delivers it.
        """
        self._table.update_item(
            Key={"pk": self._pk(entitlement_key), "sk": f"{_INCIDENT_SK_PREFIX}{incident_key}"},
            UpdateExpression="REMOVE notified_at",
        )

    def read_incidents(self, entitlement_key: str) -> list[dict]:
        """Every incident row on this entitlement, open or closed.

        Used when a verification settles an entitlement and its incidents must
        be closed. Closed rows are returned too: ``close_incident`` is
        idempotent, and filtering here would mean the caller could not tell an
        already-closed incident from one that never existed.
        """
        response = self._table.query(
            KeyConditionExpression=(
                Key("pk").eq(self._pk(entitlement_key)) & Key("sk").begins_with(_INCIDENT_SK_PREFIX)
            ),
            ConsistentRead=True,
        )
        return list(response.get("Items", []))

    def close_incident(self, entitlement_key: str, *, incident_key: str, now: datetime) -> None:
        """Mark an incident resolved, so a RECURRENCE can page again.

        Closure is a marker rather than a delete: the row is the evidence that
        the incident happened, and ``grant_id`` is intent-derived and reused
        across retries, so a deleted row and a never-existing one would be
        indistinguishable to the next sweep.

        Idempotent -- closing an incident that does not exist is not an error,
        because the sweep closes on OBSERVING a resolved state and may observe
        it more than once.
        """
        self._table.update_item(
            Key={"pk": self._pk(entitlement_key), "sk": f"{_INCIDENT_SK_PREFIX}{incident_key}"},
            UpdateExpression="SET closed_at = :now",
            ExpressionAttributeValues={":now": _isoformat(now)},
        )

    # -- administrator resolution markers ----------------------------------

    def record_resolution(
        self,
        entitlement_key: str,
        *,
        resolution_id: str,
        action: str,
        reason: str,
        approver: str,
        expected_generation: int,
        evidence_ref: str | None,
        now: datetime,
    ) -> None:
        """Record an administrator resolution for the SWEEP to apply.

        TASK 20. The authority holds ``PutItem`` and deliberately NOT
        ``UpdateItem`` on this table (pinned by set equality), so it cannot
        transition an operation itself -- and should not: a generation-fenced
        write against a possibly-live worker is exactly what Tasks 18 and 19
        made the sweep safe for. This marker is the hand-over.

        IT CARRIES DUE ATTRIBUTES so ``find_due(LEASE)`` surfaces it. A
        resolution recorded as a plain attribute would sit in the table
        unnoticed until something else happened to make the entitlement due --
        the same trap that made the quarantine window a LEASE rather than an
        attribute.

        ``expected_generation`` travels with it: the sweep applies the
        transition under that fence, so a resolution decided against a state
        that has since moved on is refused by DynamoDB rather than applied to
        a row the approver never saw.
        """
        self._table.put_item(
            Item={
                "pk": self._pk(entitlement_key),
                "sk": f"{_RESOLUTION_SK_PREFIX}{resolution_id}",
                "entitlement_key": entitlement_key,
                "resolution_id": resolution_id,
                "action": action,
                "reason": reason,
                "approver": approver,
                "expected_generation": expected_generation,
                "evidence_ref": evidence_ref,
                "recorded_at": _isoformat(now),
                "due_shard": self._due_shard(DueKind.LEASE, entitlement_key),
                "due_at": _epoch(now),
                "due_kind": DueKind.LEASE.value,
            },
            ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
        )

    def read_resolutions(self, entitlement_key: str) -> list[dict]:
        """Every resolution marker awaiting application on this entitlement.

        Strongly consistent: the sweep acts on these, and applying a
        resolution twice -- or missing one that was just recorded -- are both
        worse than the extra read cost.
        """
        response = self._table.query(
            KeyConditionExpression=(
                Key("pk").eq(self._pk(entitlement_key)) & Key("sk").begins_with(_RESOLUTION_SK_PREFIX)
            ),
            # UNAPPLIED ONLY. ``consume_resolution`` retires a marker by
            # stamping ``applied_at`` rather than deleting the row -- the row
            # is the record that an administrator made this decision. Without
            # this filter every later pass over the partition would re-apply
            # every historical marker, and a consumed ``verify`` would fence
            # against a generation that has moved on and report itself STALE:
            # a false page for a resolution that actually succeeded.
            FilterExpression=Attr("applied_at").not_exists(),
            ConsistentRead=True,
        )
        return list(response.get("Items", []))

    def consume_resolution(self, entitlement_key: str, *, resolution_id: str, now: datetime) -> None:
        """Retire a marker the sweep has finished with.

        The DUE ATTRIBUTES ARE REMOVED rather than the item deleted: the
        marker is the record that an administrator made this decision, and the
        audit trail for an administrative resolution is not something a
        cleanup pass should erase. Dropping it out of the due index is enough
        to stop it being reconsidered.
        """
        self._table.update_item(
            Key={"pk": self._pk(entitlement_key), "sk": f"{_RESOLUTION_SK_PREFIX}{resolution_id}"},
            UpdateExpression="REMOVE due_shard, due_at, due_kind SET applied_at = :now",
            ExpressionAttributeValues={":now": _isoformat(now)},
        )

    # -- cleanup status (grant-admission backpressure) ----------------------

    def publish_cleanup_status(self, *, overdue_count: int, now: datetime, stalled_count: int = 0) -> None:
        """Record what the latest sweep found, for admission to read.

        TASK 20. The sweep and the authority run in different processes, so
        the backlog has to travel through durable state. ONE ROW, overwritten
        each pass -- there is no history to keep here, only "what is true
        now", and a growing log would need its own retention story.

        Its own partition (``CLEANUP#status``) rather than an entitlement's:
        it describes the SYSTEM, and putting it on an entitlement partition
        would make it collide with that entitlement's own rows and be deleted
        along with them.
        """
        self._table.put_item(
            Item={
                "pk": _CLEANUP_STATUS_PK,
                "sk": _CLEANUP_STATUS_SK,
                "overdue_count": overdue_count,
                "stalled_count": stalled_count,
                "last_sweep_at": _isoformat(now),
            }
        )

    def read_cleanup_status(self) -> CleanupStatus | None:
        """The latest published sweep status, or ``None`` if no sweep has ever
        published one.

        STRONGLY CONSISTENT: admission decides whether to hand out access on
        this value, and an eventually consistent read could admit against a
        backlog that has already been observed.
        """
        item = self._table.get_item(
            Key={"pk": _CLEANUP_STATUS_PK, "sk": _CLEANUP_STATUS_SK},
            ConsistentRead=True,
        ).get("Item")
        if item is None:
            return None
        return CleanupStatus(
            overdue_count=int(item["overdue_count"]),
            # Absent on a row an earlier version wrote. The next sweep writes it.
            stalled_count=int(item.get("stalled_count", 0)),
            last_sweep_at=_parse_datetime(item["last_sweep_at"]),
        )

    # -- pending pass head-of-line status (TASK 22b, fix round 1) ----------

    def publish_pending_head_status(self, *, head_intent_id: str, head_pending_due_at: str) -> None:
        """Record the pending pass's own head-of-line row for the NEXT capped
        pass to compare against. ONE ROW, overwritten each capped pass -- same
        shape as ``publish_cleanup_status`` and for the same reason: only
        "what is true now" matters here.
        """
        self._table.put_item(
            Item={
                "pk": _PENDING_HEAD_STATUS_PK,
                "sk": _PENDING_HEAD_STATUS_SK,
                "head_intent_id": head_intent_id,
                "head_pending_due_at": head_pending_due_at,
            }
        )

    def read_pending_head_status(self) -> PendingHeadStatus | None:
        """The previously published head-of-line row, or ``None`` if no
        capped pass has ever published one.

        STRONGLY CONSISTENT for the same reason ``read_cleanup_status`` is:
        this pass decides whether to raise a starvation incident from this
        value on the very next invocation.
        """
        item = self._table.get_item(
            Key={"pk": _PENDING_HEAD_STATUS_PK, "sk": _PENDING_HEAD_STATUS_SK},
            ConsistentRead=True,
        ).get("Item")
        if item is None:
            return None
        return PendingHeadStatus(
            head_intent_id=item["head_intent_id"],
            head_pending_due_at=item["head_pending_due_at"],
        )

    # -- due-time sweep ----------------------------------------------------

    def find_due(self, kind: DueKind, *, now: datetime) -> list[DueItem]:
        """Every row of ``kind`` whose due time is at or before ``now``.

        Fans out across EVERY shard and pages each one to exhaustion. Both
        are load-bearing: a sweep that read only shard 0 would silently
        never expire the rest, and one that stopped at the first page would
        leave the overdue tail live past its deadline. Termination is on
        ``LastEvaluatedKey`` being absent -- never on a page being empty.
        """
        due: list[DueItem] = []
        cutoff = _epoch(now)
        for shard in range(self._due_shard_count):
            kwargs: dict[str, Any] = {
                "IndexName": "due-index",
                "KeyConditionExpression": Key("due_shard").eq(self._shard_value(kind, shard))
                & Key("due_at").lte(cutoff),
            }
            while True:
                response = self._table.query(**kwargs)
                for item in response.get("Items", []):
                    # KEYS_ONLY: the index yields pk/sk plus the index keys
                    # and nothing else, so there is no role or state here to
                    # act on -- by construction, not by discipline.
                    # KEYS_ONLY yields pk/sk plus the index keys and nothing
                    # else, so there is still no role or state here to act on.
                    # The sk identifies WHICH grant is overdue -- with
                    # overlapping grants, "this entitlement is overdue" is not
                    # actionable on its own.
                    sk = item["sk"]
                    # TASK 16. An EXPIRY row now lives on EITHER item type:
                    # the GRANT# row of a landed grant, or the SCHEDULE#
                    # reservation of one whose grant has not landed yet (a
                    # partial failure the sweep must be able to find). Both
                    # carry the grant id, so a consumer that only needs
                    # identity is unaffected -- but a consumer that ACTS
                    # must re-read the item consistently to learn which it
                    # is, exactly as the KEYS_ONLY index intends.
                    for prefix in (_GRANT_SK_PREFIX, _RESERVATION_SK_PREFIX):
                        if sk.startswith(prefix):
                            grant_id = sk[len(prefix) :]
                            break
                    else:
                        grant_id = None
                    due.append(
                        DueItem(
                            entitlement_key=self._entitlement_key_from_pk(item["pk"]),
                            kind=kind,
                            due_at=datetime.fromtimestamp(int(item["due_at"]), tz=UTC),
                            grant_id=grant_id,
                            reservation_pending=sk.startswith(_RESERVATION_SK_PREFIX),
                        )
                    )
                last_key = response.get("LastEvaluatedKey")
                if not last_key:
                    break
                kwargs["ExclusiveStartKey"] = last_key
        return due

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _reraise_unexpected_cancellation(error: ClientError) -> None:
        """Re-raise unless EVERY cancellation reason is a condition failure.

        A TransactionCanceledException is not always a lost conditional
        write: a TransactionConflict (a concurrent write to the same item)
        cancels the transaction too. Treating one as a condition failure
        sent it down the replay-detection path, where it surfaced as
        OperationNotFound -- pointing an operator at a row that exists.
        """
        reasons = error.response.get("CancellationReasons") or []
        for reason in reasons:
            if reason.get("Code") not in {"ConditionalCheckFailed", "None", None}:
                raise error

    @staticmethod
    def _condition_failed_at(error: ClientError, *, index: int) -> bool:
        """Did the transaction item at ``index`` fail its condition?

        ``CancellationReasons`` is POSITIONAL -- one entry per TransactItem,
        in order -- which makes it the authoritative answer to "which item
        refused". Diagnosing by re-reading the row and re-testing the
        condition in Python is a second copy of the same rule that drifts
        from the first (and hides its deletion from mutation testing).
        """
        reasons = error.response.get("CancellationReasons") or []
        if index >= len(reasons):
            return False
        return reasons[index].get("Code") == "ConditionalCheckFailed"

    @staticmethod
    def _deserialize_grant(item: dict) -> ManagedGrant:
        return ManagedGrant(
            grant_id=item["grant_id"],
            role=item["role"],
            granted_at=_parse_datetime(item["granted_at"]),
            expires_at=_parse_datetime(item["expires_at"]),
            revoked=bool(item["revoked"]),
        )

    @staticmethod
    def _pk(entitlement_key: str) -> str:
        return f"ENT#{entitlement_key}"

    @staticmethod
    def _reservation_sk(grant_id: str) -> str:
        return f"{_RESERVATION_SK_PREFIX}{grant_id}"

    @staticmethod
    def _entitlement_key_from_pk(pk: str) -> str:
        return pk.split("#", maxsplit=1)[1]

    def _due_shard(self, kind: DueKind, entitlement_key: str) -> str:
        """Deterministic shard assignment from the entitlement key.

        Hashed rather than derived from a counter so the SAME entitlement
        always lands in the same shard, which keeps a row's index writes on
        one partition across its whole lifetime. blake2b (not Python's
        ``hash``) because ``hash`` is salted per process -- a row written by
        one Lambda invocation must be findable by the next.
        """
        digest = hashlib.blake2b(entitlement_key.encode(), digest_size=8).digest()
        shard = int.from_bytes(digest, "big") % self._due_shard_count
        return self._shard_value(kind, shard)

    @staticmethod
    def _shard_value(kind: DueKind, shard: int) -> str:
        return f"{kind.value}#{shard:03d}"

    def _lease_attributes(
        self, lease_owner: str | None, lease_expires_at: datetime | None, entitlement_key: str
    ) -> dict:
        if lease_owner is None or lease_expires_at is None:
            return {}
        return {
            "lease_owner": lease_owner,
            "lease_expires_at": _isoformat(lease_expires_at),
            "due_shard": self._due_shard(DueKind.LEASE, entitlement_key),
            "due_at": _epoch(lease_expires_at),
            "due_kind": DueKind.LEASE.value,
        }

    @staticmethod
    def _baseline_attributes(baseline: DirectBaseline) -> dict:
        """Serialize the tri-state EXPLICITLY.

        ``baseline_state`` is always written. ``baseline_direct_role`` reads
        the PRIVATE field, because ``.direct_role`` raises on UNKNOWN -- the
        read-side guard is for consumers, and the serializer is the one
        place that must see through it.
        """
        return {
            "baseline_state": baseline.state.value,
            "baseline_direct_role": baseline._direct_role,
            "baseline_source": None if baseline.source is None else baseline.source.value,
            "baseline_observed_at": _isoformat(baseline.observed_at),
            "baseline_evidence_ref": baseline.evidence_ref,
            "baseline_reason": baseline.reason,
        }

    @staticmethod
    def _deserialize_baseline(item: dict, entitlement_key: str) -> DirectBaseline:
        state_value = item.get("baseline_state")
        if state_value is None:
            raise CorruptBaselineItem(
                f"stored baseline for {entitlement_key} has no baseline_state attribute. "
                "Refusing to infer one: defaulting a missing state to ABSENT is exactly how an "
                "UNKNOWN baseline collapses into 'no access' and a permanent direct role gets deleted."
            )
        try:
            state = DirectBaseline.State(state_value)
        except ValueError as error:
            raise CorruptBaselineItem(
                f"stored baseline for {entitlement_key} has unrecognized state {state_value!r}"
            ) from error
        source_value = item.get("baseline_source")
        return DirectBaseline(
            state=state,
            direct_role=item.get("baseline_direct_role"),
            source=None if source_value is None else DirectBaseline.Source(source_value),
            observed_at=_parse_datetime(item["baseline_observed_at"]),
            evidence_ref=item.get("baseline_evidence_ref"),
            reason=item.get("baseline_reason"),
        )

    @staticmethod
    def _same_baseline(stored: DirectBaseline, offered: DirectBaseline) -> bool:
        """Compare on the PRIVATE role field: ``.direct_role`` raises on
        UNKNOWN, so comparing two UNKNOWN baselines through the public
        property would blow up inside the idempotence check."""
        return (
            stored.state is offered.state
            and stored._direct_role == offered._direct_role
            and stored.source is offered.source
            and stored.observed_at == offered.observed_at
            and stored.evidence_ref == offered.evidence_ref
            and stored.reason == offered.reason
        )

    @staticmethod
    def _validate_transition(
        entitlement_key: str,
        operation_id: str,
        state: OperationLifecycleState,
        outcome: ProviderOutcome,
        manual_review: bool,
        now: datetime,
        lease_owner: str | None,
        lease_expires_at: datetime | None,
    ) -> None:
        """Run the domain model's own legality rules before persisting.

        ``Operation.__post_init__`` owns the (state, outcome) legality table
        and the manual_review/terminal rule; constructing one here means an
        illegal combination is refused at the write, not discovered later by
        whichever reader happens to reconstruct the row.
        """
        Operation(
            operation_id=operation_id,
            entitlement_key=entitlement_key,
            state=state,
            outcome=outcome,
            manual_review=manual_review,
            lease_owner=lease_owner,
            lease_expires_at=lease_expires_at,
            updated_at=now,
        )

    @staticmethod
    def _deserialize_operation(item: dict) -> StoredOperation:
        lease_expires_at = item.get("lease_expires_at")
        return StoredOperation(
            entitlement_key=item["entitlement_key"],
            operation_id=item["operation_id"],
            state=OperationLifecycleState(item["state"]),
            outcome=ProviderOutcome(item["outcome"]),
            # DynamoDB returns N attributes as Decimal; the models require a
            # true int, so this cast is load-bearing.
            generation=int(item["generation"]),
            manual_review=bool(item["manual_review"]),
            lease_owner=item.get("lease_owner"),
            lease_expires_at=None if lease_expires_at is None else _parse_datetime(lease_expires_at),
            updated_at=_parse_datetime(item["updated_at"]),
            # ``.get`` with a default, never ``item["frozen"]``: every row
            # written before Task 19 existed has no such attribute, and a
            # KeyError here would make the whole feature unreadable after
            # deploy. Absent means not frozen.
            frozen=bool(item.get("frozen", False)),
            call_grant_id=item.get("call_grant_id"),
            call_role=item.get("call_role"),
            nonce=item.get("nonce"),
            resolution_reason=item.get("resolution_reason"),
            frozen_reason=item.get("frozen_reason"),
            frozen_at=None if item.get("frozen_at") is None else _parse_datetime(item["frozen_at"]),
        )

    def _to_wire(self, item: dict) -> dict:
        """Serialize a plain dict to DynamoDB attribute-value JSON.

        ``transact_write_items`` is only available on the low-level client,
        which does not run the resource layer's automatic serializer.
        """
        from boto3.dynamodb.types import TypeSerializer

        serializer = TypeSerializer()
        return {key: serializer.serialize(value) for key, value in item.items()}
