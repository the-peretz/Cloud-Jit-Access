"""Durable, conditional replay storage for verified evidence (plan Task 5).

Design section 4 point 3 ends "Replay is idempotent, not a new grant." That
sentence has two halves and both are enforced here:

* IDEMPOTENT -- a duplicate delivery returns the ORIGINAL recorded result,
  read back from storage. Not a freshly recomputed one that happens to look
  similar: the first decision's own bytes, including when it was made.
* NOT A NEW GRANT -- the claim is a CONDITIONAL write. The second caller
  never reaches the authorization path at all, because ``begin_claim`` tells
  it the work is already done before it can act.

THE SHAPE, AND ONE SHAPE THIS IS NOT. The conditional-claim precedent in this
codebase is ``src/services/dynamo.py::claim_agent_dm_slot``: a PutItem with
``attribute_not_exists``, where the condition failure IS the answer.
``src/services/tombstones.py`` is the opposite pattern -- an unconditional
PutItem, deliberately, because there "a row exists" is the entire contract and
a second write is the desired end state. Copying that here would let two
concurrent deliveries both believe they won and both authorize.

TWO PHASES, NOT ONE. A single "insert on success" row cannot distinguish "not
yet processed" from "processed but the worker died before recording it": the
first duplicate would then re-authorize. So a claim is taken BEFORE the work
(state PENDING, with a lease) and completed after (state COMPLETE, with the
result). The lease exists because the failure mode of a claim-only row is a
denial-of-approval bug wearing replay protection's clothes -- an approval
stranded forever by one crashed worker. After the lease expires another worker
may take over, and the loser is FENCED OUT of ``complete_claim`` by a
condition on ``claimant``, so a woken-up predecessor cannot overwrite the
winner's recorded result.

TRANSACTIONAL. The claim and the takeover are single-item writes, for which a
conditional Put would already be atomic. They go through
``transact_write_items`` anyway so that Task 8 can co-commit its own writes --
notably ``AuthorityStore.save_evidence`` -- into the SAME ``TransactItems``
list, making "claim the delivery" and "record the decision" succeed or fail
together. Splitting them across two calls would leave a window in which a
delivery is claimed but its decision unrecorded, and the retry would then be
told the work was already done. ``_reraise_unexpected_cancellation`` mirrors
``src/github_jit/entitlement_store.py`` in inspecting ``CancellationReasons``
rather than treating every cancellation as a lost condition (a
TransactionConflict is not a duplicate delivery, and reporting it as one
points an operator at the wrong bug).

WHAT IS STORED. Keys, hashes, states, timestamps and the caller-supplied
result reference. Never a raw body, a signature, or a secret -- callers must
keep that discipline in ``result`` too, which is why the docstring on
``complete_claim`` says so and a test greps the stored row.
"""

from __future__ import annotations

import dataclasses
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

#: How long one worker may hold an unfinished claim. Comfortably longer than
#: a Lambda invocation, so a live worker is never dispossessed mid-flight,
#: and short enough that a crashed one does not strand an approval past the
#: evidence's own usable lifetime.
DEFAULT_LEASE_SECONDS = 120

#: Retention only, never the dedupe engine. DynamoDB TTL deletes up to 48
#: hours LATE, never early, so a row cannot vanish while it is still needed:
#: verified evidence is refused past its own short expiry long before this.
DEFAULT_RETENTION_SECONDS = 7 * 24 * 3600

_STATE_PENDING = "pending"
_STATE_COMPLETE = "complete"

#: Attributes only this module's own state machine may set. ``annotate_claim``
#: takes an arbitrary caller-supplied field dict; without this list a live
#: claimant could smuggle a rewrite of ``claimant``, ``state`` or
#: ``lease_expires_at`` through the fenced annotation path -- itself, since
#: the condition only checks the CURRENT claimant/state, not what the SET is
#: about to overwrite them with.
_STORE_OWNED_ATTRIBUTES = frozenset(
    {
        "replay_key",
        "state",
        "claimant",
        "claimed_at",
        "lease_expires_at",
        "result",
        "completed_at",
        "retention_expires_at",
        "released_reason",
        "released_at",
        "unresolved",
        "unresolved_at",
    }
)


class ReplayStoreError(Exception):
    """Base for this store, so callers can catch the boundary as a whole."""


class ClaimInProgress(ReplayStoreError):
    """Another worker holds a live claim on this key and has not finished.

    Deliberately an exception rather than a returned outcome: there is no
    result to hand back, and the caller must NOT proceed to authorize. A
    falsy return value is too easy to drop through.
    """


class ClaimLost(ReplayStoreError):
    """This worker no longer owns the claim it is trying to complete -- its
    lease expired and someone else took over. Its result is discarded rather
    than overwriting the winner's."""


class CoCommitRejected(ClaimLost):
    """``complete_claim``'s OWN condition held -- this claimant still owned
    the row -- but at least one item co-committed alongside it (via
    ``extra_transact_items``) failed its condition. A subclass of
    ``ClaimLost`` rather than a sibling: existing callers that only catch
    ``ClaimLost`` still catch this and discard the result, which is correct
    (the transaction as a whole did not commit). But spec 6.4a needs the
    finer distinction too -- the loser of an approve-vs-expiry race must
    learn that ITS OWN claim is fine and the OTHER write is what lost, not
    that its claim was taken over. Conflating the two would make it retry
    ``begin_claim`` instead of reporting "someone else already decided this".
    """

    def __init__(self, message: str, *, failed_indices: tuple[int, ...]) -> None:
        super().__init__(message)
        self.failed_indices = failed_indices


class CoCommitConflict(ClaimLost):
    """``complete_claim`` cancelled with a genuine ``TransactionConflict`` --
    a truly CONCURRENT writer touched one of this transaction's items at the
    same instant, which DynamoDB reports differently from a condition that
    simply did not hold (spec 6.4a review finding I2).

    THE DISTINCTION FROM ``CoCommitRejected`` MATTERS. ``CoCommitRejected``
    means DynamoDB evaluated a condition and it was FALSE -- the item's
    current state genuinely disagrees with what this write assumed, so
    re-reading it tells the caller the truth (an intent already closed by a
    winner, say). ``CoCommitConflict`` means DynamoDB never got that far: two
    writers collided on the same item in the same instant and one was
    arbitrarily cancelled, so a re-read may show EITHER writer's state, or
    neither yet (the other transaction may itself retry and commit a moment
    later). Reporting a conflict as ``CoCommitRejected`` would make a caller
    read a stale or in-flight winner and confidently report a wrong terminal
    reason; the honest answer is "try again", which is why
    ``dispatch_decision`` maps this to a bare ``busy`` refusal rather than a
    specific terminal one.

    A subclass of ``ClaimLost``, like ``CoCommitRejected``, for the same
    reason: an existing caller that only catches ``ClaimLost`` still catches
    this and discards its result, which remains correct.
    """


@dataclasses.dataclass(frozen=True)
class ClaimOutcome:
    """``replayed=False``: this caller owns the claim and must do the work,
    then call ``complete_claim`` with the same ``claimant``.
    ``replayed=True``: the work was already done and ``result`` is the
    ORIGINAL recorded result -- return it and authorize nothing.

    ``previous`` is ``None`` for a claim taken on a brand-new key (nothing to
    report), and a dict for a takeover of an abandoned row -- containing
    whichever of ``released_reason``, ``attempt_started_at``, ``unresolved``
    the prior row actually had. Only a SUBSET of those three actually resets
    on takeover: ``_take_over`` REMOVEs ``released_reason``/``released_at``
    and ``unresolved``/``unresolved_at`` (a fresh attempt is not the one that
    was released, and is not the one an operator was asked to resolve), but
    it deliberately KEEPS ``attempt_started_at`` (Ruling T6-R1) -- see
    ``_take_over``'s docstring for why a takeover that clears it is unsafe. A
    caller that takes over specifically to run the search-recovery path
    (Task 16) must re-annotate ``attempt_started_at`` from here immediately
    with a FRESH value once it decides to post again -- Ruling PF6: a claim
    with no ``attempt_started_at`` in ``previous`` at all (never annotated by
    ANY prior holder) means every earlier run crashed before ever posting, so
    posting now is safe."""

    replay_key: str
    claimant: str
    replayed: bool
    result: dict | None
    lease_expires_at: datetime | None
    claimed_at: datetime
    previous: dict | None = None


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def _is_transaction_cancelled(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "TransactionCanceledException"


def _is_transaction_conflict(error: ClientError) -> bool:
    """Whether this cancellation is a genuine ``TransactionConflict`` on a
    CO-COMMITTED item, with the claim's OWN condition (index 0) intact.

    Review finding 2. A ``TransactionConflict`` reason ANYWHERE in the list is
    not sufficient: if index 0 -- the claim's own ``state = :pending AND
    claimant = :claimant`` condition -- is a ``ConditionalCheckFailed``, this
    claimant genuinely no longer holds the row (a real takeover happened), and
    that must stay a plain ``ClaimLost``, exactly as it already does when
    every reason is a condition failure. Reporting a failed index 0 as a
    conflict would tell a claimant that legitimately lost its claim to try
    again, when the correct instruction is to re-``begin_claim`` from
    scratch. See ``CoCommitConflict``'s docstring for the distinction this
    guards from ``ConditionalCheckFailed`` on a CO-COMMITTED item instead.
    """
    reasons = error.response.get("CancellationReasons") or []
    if not reasons:
        return False
    if reasons[0].get("Code") == "ConditionalCheckFailed":
        return False
    return any(reason.get("Code") == "TransactionConflict" for reason in reasons)


def _isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        # The models refuse naive datetimes, so a naive stored value means a
        # writer bypassed this module and the row cannot be trusted.
        raise ReplayStoreError(f"stored datetime is not timezone-aware: {value!r}")
    return parsed


class EvidenceReplayStore:
    """The trusted boundary's durable record of which verified deliveries
    have already been acted on.

    ``table_name`` is injected rather than read from the environment inside
    the class, matching ``AuthorityStore``/``EntitlementStore``, so tests and
    local tooling can point it at a fixture table.
    """

    def __init__(
        self,
        *,
        table_name: str,
        region_name: str | None = None,
        dynamodb_resource: Any = None,
        dynamodb_client: Any = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        retention_seconds: int = DEFAULT_RETENTION_SECONDS,
    ) -> None:
        if lease_seconds <= 0:
            raise ValueError(f"lease_seconds must be positive, got {lease_seconds}")
        if retention_seconds <= 0:
            raise ValueError(f"retention_seconds must be positive, got {retention_seconds}")
        resource = dynamodb_resource or boto3.resource("dynamodb", region_name=region_name)
        self._table = resource.Table(table_name)
        # A SEPARATE low-level client: transact_write_items exists only there,
        # and the resource layer's client would double-wrap attribute values.
        self._client = dynamodb_client or boto3.client("dynamodb", region_name=region_name)
        self._table_name = table_name
        self._lease_seconds = lease_seconds
        self._retention_seconds = retention_seconds

    def begin_claim(self, replay_key: str, *, claimant: str, now: datetime) -> ClaimOutcome:
        """Claim the right to act on one verified delivery, exactly once.

        Returns ``replayed=True`` with the original result when this delivery
        was already processed. Raises ``ClaimInProgress`` when another worker
        holds a LIVE claim -- the caller must not authorize, and must not
        invent a result.

        The condition, not a prior read, is what serializes this: a read-then-
        write would let two concurrent deliveries both observe an empty row.
        """
        if not replay_key or not claimant:
            raise ValueError("replay_key and claimant must both be non-empty")
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")

        lease_expires_at = now + timedelta(seconds=self._lease_seconds)
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self._table_name,
                            "Item": self._to_wire(
                                {
                                    "replay_key": replay_key,
                                    "state": _STATE_PENDING,
                                    "claimant": claimant,
                                    "claimed_at": _isoformat(now),
                                    "lease_expires_at": _isoformat(lease_expires_at),
                                    "retention_expires_at": int(now.timestamp()) + self._retention_seconds,
                                }
                            ),
                            "ConditionExpression": "attribute_not_exists(replay_key)",
                        }
                    }
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error) and not _is_conditional_failure(error):
                raise
            self._reraise_unexpected_cancellation(error)
            return self._resolve_existing(replay_key, claimant=claimant, now=now, cause=error)

        return ClaimOutcome(
            replay_key=replay_key,
            claimant=claimant,
            replayed=False,
            result=None,
            lease_expires_at=lease_expires_at,
            claimed_at=now,
        )

    def complete_claim(
        self,
        replay_key: str,
        *,
        claimant: str,
        result: dict,
        now: datetime,
        extra_transact_items: list[dict] | None = None,
    ) -> ClaimOutcome:
        """Record the result of the work this claimant was authorized to do.

        Conditioned on still holding the claim (``state=pending`` AND
        ``claimant`` unchanged): the fencing token. A predecessor that lost
        its lease raises ``ClaimLost`` rather than overwriting the winner.

        ``extra_transact_items`` are co-committed in the SAME transaction --
        notably ``AuthorityStore.evidence_transact_item``, so that "this
        delivery is decided" and "here is what was decided" cannot come apart.
        If any of them fails its own condition the whole transaction cancels
        and the claim stays PENDING, recoverable by the ordinary lease path.

        WHY HERE AND NOT IN ``begin_claim``, which this module's docstring
        originally proposed. A caller is told "already done" only once the row
        reaches COMPLETE, so binding the co-write to COMPLETE closes exactly
        the window that docstring worries about -- while binding it to BEGIN
        would leave an evidence row behind a PENDING claim whose worker died,
        making every later takeover fail ``attribute_not_exists`` and
        stranding the approval forever. With the write here, every crash point
        resolves to either ``replayed=True`` (committed) or a lease-expired
        takeover with nothing in its way (not committed).

        ``result`` must carry only references and hashes -- authorization
        ids, digests, decision codes -- as ``str`` or ``bool`` values only (see
        the Decimal note below). No raw authentication body, signature, token,
        or secret: this row outlives the request by design.
        """
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        if not isinstance(result, dict):
            raise TypeError(f"result must be a dict, got {type(result).__name__}")
        # STRINGS AND BOOLS ONLY. DynamoDB returns every numeric attribute as a
        # ``Decimal``, so a result stored as ``{"generation": 1}`` comes back
        # from the replay path as ``{"generation": Decimal("1")}``. Equality
        # would still hold (``Decimal(1) == 1``), hiding the divergence, right
        # up until a caller ``json.dumps`` the replayed result and crashes on
        # the duplicate delivery ONLY. Refusing numbers at the door is cheaper
        # than a type that differs by delivery count; render numbers as strings.
        for key, value in result.items():
            if not isinstance(key, str):
                raise TypeError(f"result keys must be str, got {type(key).__name__}")
            if not isinstance(value, (str, bool)):
                raise TypeError(
                    f"result[{key!r}] must be str or bool, got {type(value).__name__}; "
                    "numbers round-trip through DynamoDB as Decimal and would differ "
                    "between the original and the replayed result"
                )

        # transact_write_items rather than update_item even with no extra
        # items, so the single-item and co-committed paths take ONE code path
        # and cannot drift in their conditions.
        transact_items: list[dict] = [
            {
                "Update": {
                    "TableName": self._table_name,
                    "Key": self._to_wire({"replay_key": replay_key}),
                    "UpdateExpression": (
                        "SET #state = :complete, #result = :result, completed_at = :now REMOVE lease_expires_at"
                    ),
                    "ExpressionAttributeNames": {"#state": "state", "#result": "result"},
                    "ExpressionAttributeValues": self._to_wire(
                        {
                            ":complete": _STATE_COMPLETE,
                            ":result": result,
                            ":now": _isoformat(now),
                            ":pending": _STATE_PENDING,
                            ":claimant": claimant,
                        }
                    ),
                    "ConditionExpression": "#state = :pending AND claimant = :claimant",
                }
            }
        ]
        transact_items.extend(extra_transact_items or [])

        try:
            self._client.transact_write_items(TransactItems=transact_items)
        except ClientError as error:
            if not _is_transaction_cancelled(error) and not _is_conditional_failure(error):
                raise

            # Spec 6.4a / review finding 2: INDEX 0 -- the claim's OWN
            # condition (``state = :pending AND claimant = :claimant``) --
            # is checked FIRST and DECIDES THE CLAIMANT'S OWN FATE regardless
            # of what happened at any other index. If it failed, this
            # claimant genuinely no longer holds the row (a real takeover
            # happened) and the correct instruction is "re-begin_claim from
            # scratch", not "try again" -- even if a CO-COMMITTED item ALSO
            # collided with a third, unrelated writer (a TransactionConflict
            # at some later index). Checking index 0 before anything else is
            # what keeps that combination a plain ClaimLost rather than
            # being misread as this claimant's own problem when it is not.
            reasons = error.response.get("CancellationReasons") or []
            failed = tuple(
                index for index, reason in enumerate(reasons) if reason.get("Code") == "ConditionalCheckFailed"
            )
            if 0 in failed:
                raise ClaimLost(
                    f"claimant {claimant!r} no longer holds the claim on {replay_key}; its result was discarded"
                ) from error

            # I2 (review finding): a GENUINELY CONCURRENT writer touching a
            # CO-COMMITTED item at the same instant cancels the transaction
            # with a "TransactionConflict" reason, which is NOT a condition
            # that was evaluated and found false -- it is DynamoDB refusing
            # to adjudicate two simultaneous writers at all. Raised as its
            # own type (CoCommitConflict) rather than let
            # ``_reraise_unexpected_cancellation`` re-raise it raw: that
            # helper exists for the OTHER two call sites
            # (``begin_claim``/``_take_over``), where an unclassified
            # cancellation really is a caller bug to surface loudly. HERE, a
            # transport-shaped 500 from a real race would otherwise leave the
            # claim live for the rest of its 120s lease and the click 500s
            # instead of getting a clean "try again" -- see
            # ``dispatch_decision``'s handling of this type.
            #
            # ``_is_transaction_conflict`` re-checks index 0 itself too
            # (harmless given the ordering above, but keeps the rule
            # documented at its own definition rather than only here).
            if _is_transaction_conflict(error):
                raise CoCommitConflict(
                    f"claimant {claimant!r} collided with a concurrent writer completing {replay_key}"
                ) from error

            # A TransactionConflict is not a lost claim; re-raise anything
            # else unclassified rather than reporting the wrong cause to an
            # operator.
            self._reraise_unexpected_cancellation(error)

            # Index 0 held (checked above) but a CO-COMMITTED item's
            # condition was evaluated and found false (index 0 is
            # "None"/unset, some later index failed) -- the claim is still
            # mine, but the other write lost its own race. Reporting this as
            # a plain ClaimLost would tell the loser of an approve-vs-expiry
            # race that IT lost its claim, when what actually happened is
            # that the OTHER party's write already won.
            if failed:
                raise CoCommitRejected(
                    f"claimant {claimant!r} still holds {replay_key}; co-committed items {failed} failed their condition",
                    failed_indices=failed,
                ) from error

            raise ClaimLost(
                f"claimant {claimant!r} no longer holds the claim on {replay_key}; its result was discarded"
            ) from error

        return ClaimOutcome(
            replay_key=replay_key,
            claimant=claimant,
            replayed=False,
            result=result,
            lease_expires_at=None,
            claimed_at=now,
        )

    def release_claim(self, replay_key: str, *, claimant: str, now: datetime, reason: str) -> bool:
        """Give up a PENDING claim early, recording WHY, so the next
        ``begin_claim`` takes it over immediately instead of waiting out the
        rest of the lease.

        ``UpdateItem``, deliberately, never ``DeleteItem`` (Ruling P1): the
        boundary's IAM on ``CloudAccess-EvidenceReplay`` grants
        ``GetItem``/``PutItem``/``UpdateItem``/``Query`` only -- there is no
        delete permission to spend, and there does not need to be one. Setting
        ``lease_expires_at`` to ``now`` reuses ``_take_over``'s EXISTING
        fencing (``lease_expires_at <= :now``) rather than inventing a second
        released/not-released state machine: to every later ``begin_claim``
        this row now simply looks like an ordinary claim whose lease already
        expired, which is exactly the behaviour a caller of ``release_claim``
        wants -- "stop protecting this, someone else may proceed now".

        Conditioned on ``state = pending AND claimant = :claimant`` -- the
        same fence as ``complete_claim`` -- so a stale holder cannot release a
        claim it no longer owns, and a COMPLETE row (real work already
        recorded) can never be reopened this way. Returns ``False`` rather
        than raising on a failed condition: unlike ``complete_claim`` there is
        no in-flight result to lose track of, and a caller releasing "best
        effort" on a path it does not control (a definite-failure handler) is
        the common case, not an error.
        """
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        if not reason or not reason.strip():
            raise ValueError("reason must be non-empty")
        try:
            self._client.update_item(
                TableName=self._table_name,
                Key=self._to_wire({"replay_key": replay_key}),
                UpdateExpression="SET lease_expires_at = :now, released_reason = :reason, released_at = :now",
                ConditionExpression="#state = :pending AND claimant = :claimant",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=self._to_wire(
                    {
                        ":now": _isoformat(now),
                        ":reason": reason,
                        ":pending": _STATE_PENDING,
                        ":claimant": claimant,
                    }
                ),
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            return False
        logger.info("security.replay.claim_released replay_key=%s claimant=%s reason=%s", replay_key, claimant, reason)
        return True

    def annotate_claim(self, replay_key: str, *, claimant: str, fields: dict[str, str]) -> None:
        """Record additional string attributes on a claim this caller still
        owns -- notably ``attempt_started_at`` before the approval post, so a
        crash after the post but before ``complete_claim`` can be told apart
        (by ``ClaimOutcome.previous``, Ruling PF6) from a crash before the
        post ever went out.

        Conditioned on the same ``state = pending AND claimant = :claimant``
        fence as every other write here: a caller that lost its claim must
        not be able to attach a fresh timestamp to someone else's row and
        make it look like ITS attempt. Raises ``ClaimLost``, not a bool --
        unlike ``release_claim`` there is no "best effort, fine either way"
        reading of a failed annotation: the caller is about to rely on this
        write having happened (Task 16 re-annotates immediately after a
        takeover) and must be told when it did not.
        """
        if not fields:
            raise ValueError("fields must be non-empty")
        for key, value in fields.items():
            if key in _STORE_OWNED_ATTRIBUTES:
                raise ValueError(f"annotate_claim cannot set store-owned attribute {key!r}")
            if not isinstance(value, str):
                raise TypeError(f"annotate_claim fields[{key!r}] must be str, got {type(value).__name__}")

        names = {f"#f{i}": key for i, key in enumerate(fields)}
        values = {f":v{i}": value for i, value in enumerate(fields.values())}
        set_clause = ", ".join(f"{name} = :v{i}" for i, name in enumerate(names))
        names["#state"] = "state"
        values[":pending"] = _STATE_PENDING
        values[":claimant"] = claimant

        try:
            self._client.update_item(
                TableName=self._table_name,
                Key=self._to_wire({"replay_key": replay_key}),
                UpdateExpression=f"SET {set_clause}",
                ConditionExpression="#state = :pending AND claimant = :claimant",
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=self._to_wire(values),
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise ClaimLost(
                f"claimant {claimant!r} no longer holds the claim on {replay_key}; annotation discarded"
            ) from error

    def mark_unresolved(self, replay_key: str, *, claimant: str, now: datetime) -> None:
        """Escalate a claim to an operator instead of letting it expire back
        into automatic circulation (spec section 4.5 step 5: an approval post
        whose outcome could not be confirmed, even after the recovery search,
        is an operator's to settle -- never re-posted automatically).

        Sets ``unresolved = True`` AND pushes ``lease_expires_at`` 3650 days
        out, deliberately redundant with each other: ``unresolved`` is what a
        caller reads to know a row needs a human, and the far-future lease is
        what STOPS the ordinary ``begin_claim`` takeover path from ever
        reaching it automatically, since that path only routes to
        ``_take_over`` once ``now >= lease_expires_at``. Relying on
        ``unresolved`` alone would need a second check wired into
        ``_resolve_existing``; relying on the lease alone would leave no flag
        for an operator tool to query by. ``clear_unresolved`` (Task 25)
        reverses both.
        """
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        far_future = _isoformat(now + timedelta(days=3650))
        try:
            self._client.update_item(
                TableName=self._table_name,
                Key=self._to_wire({"replay_key": replay_key}),
                UpdateExpression="SET unresolved = :true, unresolved_at = :now, lease_expires_at = :far_future",
                ConditionExpression="#state = :pending AND claimant = :claimant",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=self._to_wire(
                    {
                        ":true": True,
                        ":now": _isoformat(now),
                        ":far_future": far_future,
                        ":pending": _STATE_PENDING,
                        ":claimant": claimant,
                    }
                ),
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise ClaimLost(
                f"claimant {claimant!r} no longer holds the claim on {replay_key}; could not mark unresolved"
            ) from error
        logger.info("security.replay.claim_marked_unresolved replay_key=%s claimant=%s", replay_key, claimant)

    def clear_unresolved(
        self, replay_key: str, *, claimant: str, now: datetime, lease_seconds: int | None = None
    ) -> None:
        """Reverse ``mark_unresolved`` for the operator path (Task 25): an
        operator has looked at the row and decided it may re-enter ordinary
        circulation -- either because they are about to act on it themselves
        (typically paired with ``release_claim`` right after) or because they
        have confirmed by hand what actually happened.

        REMOVEs ``unresolved``/``unresolved_at`` and resets ``lease_expires_at``
        to an ORDINARY lease (``now + lease_seconds``, default
        ``self._lease_seconds``) -- undoing both halves ``mark_unresolved``
        set, not just the flag: leaving the far-future lease in place after
        clearing the flag would silently keep the row out of automatic
        circulation even though nothing now says why.

        Conditioned on ``state = pending AND claimant = :claimant AND
        attribute_exists(unresolved)`` -- the fence every write here uses,
        PLUS a requirement that the row is actually marked unresolved, so
        this cannot be called on an ordinary live claim and quietly rewrite
        its lease. Raises ``ClaimLost`` on a failed condition: as with
        ``annotate_claim``/``mark_unresolved``, a caller relying on this
        write having happened must be told when it did not, including when
        the claimant no longer matches (``preflight.md``'s gap 6->25: an
        operator must ``read_claim`` first to learn the stored claimant,
        since this fences on it exactly like every other write).
        """
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        lease_expires_at = now + timedelta(seconds=lease_seconds if lease_seconds is not None else self._lease_seconds)
        try:
            self._client.update_item(
                TableName=self._table_name,
                Key=self._to_wire({"replay_key": replay_key}),
                UpdateExpression="SET lease_expires_at = :lease REMOVE unresolved, unresolved_at",
                ConditionExpression="#state = :pending AND claimant = :claimant AND attribute_exists(unresolved)",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=self._to_wire(
                    {
                        ":lease": _isoformat(lease_expires_at),
                        ":pending": _STATE_PENDING,
                        ":claimant": claimant,
                    }
                ),
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise ClaimLost(
                f"claimant {claimant!r} no longer holds an unresolved claim on {replay_key}; could not clear"
            ) from error
        logger.info("security.replay.claim_unresolved_cleared replay_key=%s claimant=%s", replay_key, claimant)

    def read_claim(self, replay_key: str) -> dict | None:
        """A plain consistent read of the raw stored row, for callers (Task
        25's operator tools) that need to inspect a claim's current state
        without going through the claim/takeover state machine at all.
        ``None`` when no row exists. ``ConsistentRead=True`` for the same
        reason ``_resolve_existing`` uses it: an operator deciding what to do
        next must not act on a stale, eventually-consistent view.
        """
        item = self._table.get_item(Key={"replay_key": replay_key}, ConsistentRead=True).get("Item")
        return dict(item) if item is not None else None

    def _resolve_existing(self, replay_key: str, *, claimant: str, now: datetime, cause: ClientError) -> ClaimOutcome:
        """A row already exists. Decide which of the three cases it is.

        ``ConsistentRead=True`` is load-bearing: an eventually consistent read
        that missed a just-completed claim would report "not processed" and
        authorize a second time -- the exact outcome this store exists to
        prevent.

        NO TEST GUARDS THAT FLAG, and none can: moto serves every read
        consistently, so removing ``ConsistentRead=True`` leaves the suite
        green. It is a REVIEW invariant, stated here rather than silently
        relied upon -- the same reasoning AuthorityStore records for its
        ``*_for_action`` reads. Do not delete it on the evidence of a passing
        test run.
        """
        item = self._table.get_item(Key={"replay_key": replay_key}, ConsistentRead=True).get("Item")
        if item is None:  # pragma: no cover - only on a concurrent delete
            raise ReplayStoreError(f"replay row {replay_key} vanished between claim and read") from cause

        if item.get("state") == _STATE_COMPLETE:
            logger.info("security.replay.duplicate_delivery replay_key=%s", replay_key)
            return ClaimOutcome(
                replay_key=replay_key,
                claimant=item["claimant"],
                replayed=True,
                # The ORIGINAL recorded result, read from storage -- never
                # recomputed by the caller on this second pass.
                result=dict(item.get("result") or {}),
                lease_expires_at=None,
                claimed_at=_parse_datetime(item["claimed_at"]),
            )

        lease_expires_at = _parse_datetime(item["lease_expires_at"])
        if now < lease_expires_at:
            raise ClaimInProgress(
                f"replay_key {replay_key} is claimed by {item['claimant']!r} until {lease_expires_at.isoformat()}"
            ) from cause
        return self._take_over(replay_key, claimant=claimant, now=now, previous_claimant=item["claimant"], item=item)

    def _take_over(
        self, replay_key: str, *, claimant: str, now: datetime, previous_claimant: str, item: dict
    ) -> ClaimOutcome:
        """Reclaim an abandoned PENDING row.

        Conditioned on the row still being PENDING with the SAME expired
        lease holder, so two recoverers racing produce exactly one winner and
        a takeover cannot clobber a claim that completed in the meantime.

        REMOVEs ``released_reason``/``released_at`` and
        ``unresolved``/``unresolved_at`` so a stale annotation from THIS
        previous holder cannot leak into the outcome of the NEXT takeover
        after this one -- ``previous`` on the returned outcome is this row's
        only chance to be read for those.

        DELIBERATELY DOES NOT REMOVE ``attempt_started_at`` (Ruling T6-R1).
        The failure this avoids: worker A annotates ``attempt_started_at``
        and posts the approval message ambiguously (outcome unknown), then
        crashes. Worker B takes the claim over. If B's takeover cleared
        ``attempt_started_at``, B would see ``previous == {}`` and -- per
        Ruling PF6's own rule, "no ``attempt_started_at`` at all means safe
        to post" -- would post a SECOND approval message without ever having
        looked for A's. If B then also crashes before re-annotating, worker C
        takes over and is now in exactly the same false-positive position B
        was in: it sees no ``attempt_started_at`` and re-posts again, even
        though A's message may well have gone out. Keeping the ORIGINAL
        ``attempt_started_at`` alive across every takeover in the chain means
        every successor is told "a post may already have happened, go search
        first" until a holder EXPLICITLY re-annotates a fresh value right
        before it actually posts again -- failing towards a redundant search,
        never towards a duplicate post.
        """
        previous = {key: item[key] for key in ("released_reason", "attempt_started_at", "unresolved") if key in item}
        lease_expires_at = now + timedelta(seconds=self._lease_seconds)
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": self._to_wire({"replay_key": replay_key}),
                            "UpdateExpression": (
                                "SET claimant = :claimant, claimed_at = :now, lease_expires_at = :lease "
                                "REMOVE released_reason, released_at, unresolved, unresolved_at"
                            ),
                            # ``lease_expires_at <= :now`` compares ISO-8601
                            # STRINGS lexicographically. Correct here only
                            # because ``_isoformat`` normalises every value to
                            # UTC with a fixed shape, so lexical order matches
                            # chronological order. If a writer ever stores a
                            # non-UTC offset or a different precision, switch
                            # this attribute to an N epoch the way
                            # entitlement_store stores ``due_at``.
                            "ConditionExpression": (
                                "#state = :pending AND claimant = :previous AND lease_expires_at <= :now"
                            ),
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": self._to_wire(
                                {
                                    ":claimant": claimant,
                                    ":now": _isoformat(now),
                                    ":lease": _isoformat(lease_expires_at),
                                    ":pending": _STATE_PENDING,
                                    ":previous": previous_claimant,
                                }
                            ),
                        }
                    }
                ]
            )
        except ClientError as error:
            if not _is_transaction_cancelled(error) and not _is_conditional_failure(error):
                raise
            self._reraise_unexpected_cancellation(error)
            raise ClaimInProgress(f"lost the race to take over the abandoned claim on {replay_key}") from error

        logger.info(
            "security.replay.claim_taken_over replay_key=%s previous=%s claimant=%s",
            replay_key,
            previous_claimant,
            claimant,
        )
        return ClaimOutcome(
            replay_key=replay_key,
            claimant=claimant,
            replayed=False,
            result=None,
            lease_expires_at=lease_expires_at,
            claimed_at=now,
            previous=previous,
        )

    @staticmethod
    def _reraise_unexpected_cancellation(error: ClientError) -> None:
        """Re-raise unless EVERY cancellation reason is a condition failure.

        A TransactionConflict (a concurrent write to the same item) also
        cancels a transaction. Treating one as a lost condition would send it
        down the replay-resolution path and report a duplicate delivery that
        never happened.
        """
        reasons = error.response.get("CancellationReasons") or []
        for reason in reasons:
            if reason.get("Code") not in {"ConditionalCheckFailed", "None", None}:
                raise error

    @staticmethod
    def _to_wire(item: dict) -> dict:
        """Serialize to DynamoDB attribute-value JSON: ``transact_write_items``
        exists only on the low-level client, which does not run the resource
        layer's automatic serializer."""
        from boto3.dynamodb.types import TypeSerializer

        serializer = TypeSerializer()
        return {key: serializer.serialize(value) for key, value in item.items()}
