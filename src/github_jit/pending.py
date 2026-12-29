"""The GitHub JIT `PENDING` state row (plan Task 7; design section 6.4/6.4a).

Every intent that reaches SUBMIT carries exactly one mutable `PENDING` row
alongside its immutable `INTENT` row, at `pk=INTENT#<intent_id>`,
`sk=PENDING`. It is the single source of truth for two independent things:

* WHICH PHASE the intent is in (`approval` -> `dispatch` -> `closed`) and
  the deadline that phase lives under (`approval_deadline`).
* WHEN something next needs to look at it, via a SPARSE global secondary
  index (`pending-index`, hash `pending_shard` constant `"1"`, range
  `pending_due_at`). A `closed` row omits both index attributes, which is
  what removes it from the index -- there is no separate delete step.

BOUNDARY VS AUTHORITY, THE SAME SPLIT AS `authority_store.py`. The
`*_put`/`iso` functions in this module return low-level attribute-value
JSON `Put`-only `TransactItems` entries, because they are used from the
Put-only trusted boundary (approve/deny) and from F's Put-only expiry sweep
-- neither holds `UpdateItem` on this table. `PendingStore` is the
authority-side, `UpdateItem`-based API for the pieces only a live worker
does: taking the dispatch lease, pushing a new due time, closing a row, and
recording what generation of authorization was last sent.

`attribute_exists(pk)` (M4) is on every `PendingStore` update so a stray
call against an intent that was never SUBMITted cannot conjure a phantom
PENDING row into existence.

`iso()` fixes the fractional-second width (six digits, zero-padded) and the
UTC offset spelling so that the stored strings sort exactly the same order
timestamps do -- `store.py:380-387`'s caveat: Python's own `isoformat()`
drops the fraction entirely on a whole second, which would break lexical
comparison inside a sparse GSI range key.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from botocore.exceptions import ClientError

from src.github_jit.target_kinds import REPOSITORY, TARGET_KIND, TEAM

PENDING_SK = "PENDING"

#: The sparse index's hash key is a single constant value: every row that
#: carries it lives on the one shard. Fine at this volume (design section
#: 6.4 accepts it explicitly); a real hot-shard problem is a later sharding
#: change to this ONE constant, not a redesign of the index.
PENDING_SHARD = "1"
PENDING_INDEX_NAME = "pending-index"
PENDING_INDEX_HASH = ("pending_shard", "S")
PENDING_INDEX_RANGE = ("pending_due_at", "S")

PHASE_APPROVAL = "approval"
PHASE_DISPATCH = "dispatch"
PHASE_CLOSED = "closed"

#: SUBMIT -> cancel `confirmation_expired`; not read by this module, kept
#: here because it is the sibling of the two windows this module DOES
#: enforce and Task 12/17 import all three from one place.
CONFIRM_WINDOW = timedelta(hours=24)
#: `approval_deadline = submitted_at + 48h`, the condition every approve/deny
#: transaction is fenced on.
APPROVAL_WINDOW = timedelta(hours=48)
#: Dispatch phase -> cancel `dispatch_expired` after this long from approval.
DISPATCH_WINDOW = timedelta(hours=24)

#: First approval-phase due time: `submitted_at + 2 min`. F re-pushes to the
#: real `approval_deadline` once the prompt is actually posted.
APPROVAL_FIRST_DUE = timedelta(minutes=2)
#: Dispatch-phase due time set at approve / execute-route SUBMIT.
DISPATCH_DUE = timedelta(minutes=10)
#: How long one worker may hold the dispatch lease before another may take
#: it over.
DISPATCH_LEASE = timedelta(seconds=45)
MAX_DISPATCH_ATTEMPTS = 5
#: Fix round 1 (Opus review, livelock). The authority's own backoff on an
#: UNEXPECTED exception raised anywhere in its post-lease gate body (e.g. a
#: transient DynamoDB fault reading a dependency, before `increment_attempts`
#: has even run): the row is pushed out by this much with
#: `last_reason="authority_error"` so F's `should_invoke_authority` (PF3)
#: does not immediately re-invoke a handler that just failed, and Lambda's
#: own async-invoke retries land inside a window this push already covers
#: rather than compounding into an unbounded retry storm. Same value as
#: `DISPATCH_DUE` -- there is no reason for the error backoff to be shorter
#: than the ordinary "come back later" window.
AUTHORITY_ERROR_BACKOFF = timedelta(minutes=10)


def iso(dt: datetime) -> str:
    """UTC, fixed `%Y-%m-%dT%H:%M:%S.%f+00:00` shape.

    `datetime.isoformat()` omits the microsecond field entirely when it is
    zero, which would make `"...:00+00:00" > "...:00.000001+00:00"` lexically
    -- wrong, since the first instant is earlier. Formatting explicitly
    keeps the width constant so the sparse index's range key sorts in
    chronological order with a plain string comparison.

    Raises on a naive `datetime`: `astimezone` would silently assume the
    system's local zone rather than refusing, and a value stamped as UTC
    while actually meaning some other zone would corrupt the sparse index's
    ordering in a way nothing downstream could detect.
    """
    if dt.tzinfo is None:
        raise ValueError(f"iso() requires a timezone-aware datetime, got naive {dt!r}")
    dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+00:00"


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def _av(value: Any) -> dict:
    from boto3.dynamodb.types import TypeSerializer

    return TypeSerializer().serialize(value)


def _item_av(item: dict) -> dict:
    return {key: _av(value) for key, value in item.items()}


def _pk(intent_id: str) -> str:
    return f"INTENT#{intent_id}"


def _kind_attribute(target_kind: str) -> dict:
    """What a row stores about its kind: nothing for a repository request. A
    team row has to say so in every phase, because the sweep leaves a row alone
    only when it does. These are full-item Puts, so a transition that omitted it
    would erase it.
    """
    if target_kind == REPOSITORY:
        return {}
    if target_kind == TEAM:
        return {TARGET_KIND: TEAM}
    raise ValueError(f"target_kind must be {REPOSITORY!r} or {TEAM!r}, got {target_kind!r}")


def approval_put(table_name: str, intent_id: str, *, submitted_at: datetime, target_kind: str = REPOSITORY) -> dict:
    """The row SUBMIT creates: `phase=approval`, due in the index at
    `submitted_at + 2 min`, deadline at `submitted_at + 48 h`.

    Conditioned on `attribute_not_exists(pk)` so a redelivered SUBMIT cannot
    reset an already-decided intent's clock.
    """
    item = {
        "pk": _pk(intent_id),
        "sk": PENDING_SK,
        "intent_id": intent_id,
        "phase": PHASE_APPROVAL,
        "approval_deadline": iso(submitted_at + APPROVAL_WINDOW),
        "pending_shard": PENDING_SHARD,
        "pending_due_at": iso(submitted_at + APPROVAL_FIRST_DUE),
        "attempts": 0,
        **_kind_attribute(target_kind),
    }
    return {
        "Put": {
            "TableName": table_name,
            "Item": _item_av(item),
            "ConditionExpression": "attribute_not_exists(pk)",
        }
    }


def dispatch_put_from_submit(
    table_name: str, intent_id: str, *, now: datetime, approved_at: datetime, target_kind: str = REPOSITORY
) -> dict:
    """The row an already-approved SUBMIT (the auto-approve route) creates
    directly in the `dispatch` phase, skipping `approval` entirely.

    Conditioned on `attribute_not_exists(pk)`, matching `approval_put`: this
    is a brand-new row, not a phase transition.
    """
    item = {
        "pk": _pk(intent_id),
        "sk": PENDING_SK,
        "intent_id": intent_id,
        "phase": PHASE_DISPATCH,
        "approved_at": iso(approved_at),
        "pending_shard": PENDING_SHARD,
        "pending_due_at": iso(now + DISPATCH_DUE),
        "attempts": 0,
        **_kind_attribute(target_kind),
    }
    return {
        "Put": {
            "TableName": table_name,
            "Item": _item_av(item),
            "ConditionExpression": "attribute_not_exists(pk)",
        }
    }


def dispatch_put_on_approve(
    table_name: str, intent_id: str, *, now: datetime, approval_deadline: str, target_kind: str = REPOSITORY
) -> dict:
    """The row an approve transaction writes over the `approval`-phase row:
    carries the EXISTING `approval_deadline` forward (for the audit trail),
    stamps `approved_at=now`, and sets the dispatch-phase due time.

    Conditioned on `phase = :approval AND approval_deadline > :now` (the
    §6.4a approve condition, copied verbatim) -- a decision arriving after
    its own deadline, or arriving twice, is refused by DynamoDB itself.
    """
    item = {
        "pk": _pk(intent_id),
        "sk": PENDING_SK,
        "intent_id": intent_id,
        "phase": PHASE_DISPATCH,
        "approval_deadline": approval_deadline,
        "approved_at": iso(now),
        "pending_shard": PENDING_SHARD,
        "pending_due_at": iso(now + DISPATCH_DUE),
        "attempts": 0,
        **_kind_attribute(target_kind),
    }
    return {
        "Put": {
            "TableName": table_name,
            "Item": _item_av(item),
            "ConditionExpression": "phase = :approval AND approval_deadline > :now",
            "ExpressionAttributeValues": {
                ":approval": _av(PHASE_APPROVAL),
                ":now": _av(iso(now)),
            },
        }
    }


def closed_put(
    table_name: str,
    intent_id: str,
    *,
    now: datetime,
    closed_reason: str,
    condition: Literal["deny", "expiry"],
    approval_deadline: str | None = None,
    target_kind: str = REPOSITORY,
) -> dict:
    """The row a deny or an approval-expiry transaction writes: `phase=closed`,
    no `pending_shard`/`pending_due_at` -- omitting both is what removes the
    row from the sparse index, there is no separate delete step.

    `approval_deadline` is OPTIONAL and, when given, is only CARRIED onto the
    closed row for the audit trail -- the conditions below read the STORED
    item's own `approval_deadline`, never this argument, so Task 12 (deny)
    and Task 17 (expiry) may omit it entirely.

    `condition="deny"` -> `phase = :approval` (any live approval-phase row
    may be denied, deadline or not).
    `condition="expiry"` -> `phase = :approval AND approval_deadline <= :now`
    (a sweep may only close a row whose OWN stored deadline has passed).
    Both copied verbatim from §6.4a.
    """
    item: dict[str, Any] = {
        "pk": _pk(intent_id),
        "sk": PENDING_SK,
        "intent_id": intent_id,
        "phase": PHASE_CLOSED,
        "closed_reason": closed_reason,
        "closed_at": iso(now),
        **_kind_attribute(target_kind),
    }
    if approval_deadline is not None:
        item["approval_deadline"] = approval_deadline

    if condition == "deny":
        condition_expression = "phase = :approval"
        values = {":approval": _av(PHASE_APPROVAL)}
    elif condition == "expiry":
        condition_expression = "phase = :approval AND approval_deadline <= :now"
        values = {":approval": _av(PHASE_APPROVAL), ":now": _av(iso(now))}
    else:
        raise ValueError(f"condition must be 'deny' or 'expiry', got {condition!r}")

    return {
        "Put": {
            "TableName": table_name,
            "Item": _item_av(item),
            "ConditionExpression": condition_expression,
            "ExpressionAttributeValues": values,
        }
    }


def repush_approval_due(table_name: str, intent_id: str, *, row: dict, due_at: datetime) -> dict:
    """F-side (boundary, Put only): re-push the approval-phase row's due
    time once the approval prompt has actually been posted.

    A full-item Put of the CURRENT row with a new `pending_due_at` -- the
    boundary holds no `UpdateItem` on this table, so this is a Put, not a
    targeted attribute update. Conditioned on
    `phase = :approval AND pending_due_at = :old` so a re-push racing a
    decision (which moves the phase on) or a concurrent re-push (which moves
    `pending_due_at`) loses cleanly instead of clobbering the winner.
    """
    item = dict(row)
    item["pending_due_at"] = iso(due_at)
    old_due_at = row["pending_due_at"]
    return {
        "Put": {
            "TableName": table_name,
            "Item": _item_av(item),
            "ConditionExpression": "phase = :approval AND pending_due_at = :old",
            "ExpressionAttributeValues": {
                ":approval": _av(PHASE_APPROVAL),
                ":old": _av(old_due_at),
            },
        }
    }


class PendingStore:
    """The authority's `UpdateItem` API onto the `PENDING` row.

    `table` is a `boto3.resource("dynamodb").Table(...)` (used for reads and
    single-item conditional updates); `client` is the matching low-level
    client, kept alongside it only because callers that also need
    `transact_write_items` (the `*_put` functions above) get it from the
    same place `AuthorityStore`/`EvidenceReplayStore` do.

    Every update below carries `attribute_exists(pk)` (M4): a call against
    an intent_id that never reached SUBMIT must fail, not silently create a
    PENDING row with no INTENT row behind it.
    """

    def __init__(self, table: Any, client: Any) -> None:
        self._table = table
        self._client = client

    def read(self, intent_id: str) -> dict | None:
        response = self._table.get_item(Key={"pk": _pk(intent_id), "sk": PENDING_SK}, ConsistentRead=True)
        return response.get("Item")

    def take_lease(self, intent_id: str, owner: str, now: datetime) -> bool:
        """Take the dispatch-phase lease, exactly the §6.3 binding condition:

        `SET dispatch_lease_owner=:me, dispatch_lease_until=:now+45s
        IF attribute_exists(pk) AND phase = :dispatch AND
        (attribute_not_exists(dispatch_lease_until) OR dispatch_lease_until < :now)`

        Returns `False` -- never raises -- on a missing row, an approval-
        phase row, or a live lease held by someone else: the loser of a race
        for this lease is expected behaviour, not an error.
        """
        try:
            self._table.update_item(
                Key={"pk": _pk(intent_id), "sk": PENDING_SK},
                UpdateExpression="SET dispatch_lease_owner = :owner, dispatch_lease_until = :until",
                ConditionExpression=(
                    "attribute_exists(pk) AND phase = :dispatch "
                    "AND (attribute_not_exists(dispatch_lease_until) OR dispatch_lease_until < :now)"
                ),
                ExpressionAttributeValues={
                    ":owner": owner,
                    ":until": iso(now + DISPATCH_LEASE),
                    ":dispatch": PHASE_DISPATCH,
                    ":now": iso(now),
                },
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            return False
        return True

    def release_lease(self, intent_id: str, owner: str) -> None:
        """Release a lease this owner holds, in a `finally`. Conditioned on
        still being the recorded owner, so a lease already taken over by
        another worker is left alone -- releasing it here would hand the row
        back to nobody out from under the new holder.
        """
        try:
            self._table.update_item(
                Key={"pk": _pk(intent_id), "sk": PENDING_SK},
                UpdateExpression="REMOVE dispatch_lease_owner, dispatch_lease_until",
                ConditionExpression="attribute_exists(pk) AND dispatch_lease_owner = :owner",
                ExpressionAttributeValues={":owner": owner},
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise

    def push_due(self, intent_id: str, due_at: datetime, *, last_reason: str) -> None:
        """Move the sparse index's due time forward and record why."""
        self._table.update_item(
            Key={"pk": _pk(intent_id), "sk": PENDING_SK},
            UpdateExpression="SET pending_due_at = :due, last_reason = :reason",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":due": iso(due_at), ":reason": last_reason},
        )

    def close(self, intent_id: str, *, reason: str, now: datetime) -> None:
        """Close a row from the authority side: `phase=closed`, and REMOVE
        both index attributes -- omitting them is what takes the row out of
        the sparse index, matching `closed_put`'s boundary-side behaviour.
        """
        self._table.update_item(
            Key={"pk": _pk(intent_id), "sk": PENDING_SK},
            UpdateExpression=(
                "SET phase = :closed, closed_reason = :reason, closed_at = :now REMOVE pending_shard, pending_due_at"
            ),
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":closed": PHASE_CLOSED, ":reason": reason, ":now": iso(now)},
        )

    def record_sent_generation(self, intent_id: str, generation: int, expires_at: datetime) -> None:
        """Record which authorization generation was last sent to the
        dispatch worker, and when it expires. Writes EXACTLY the attribute
        names `sent_generation` (N) and `sent_expires_at` (S, `iso(...)`) --
        Task 19b reads them back by these names.
        """
        self._table.update_item(
            Key={"pk": _pk(intent_id), "sk": PENDING_SK},
            UpdateExpression="SET sent_generation = :generation, sent_expires_at = :expires_at",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":generation": generation, ":expires_at": iso(expires_at)},
        )

    def increment_attempts(self, intent_id: str) -> int:
        """Increment the dispatch attempt counter and return the new value."""
        response = self._table.update_item(
            Key={"pk": _pk(intent_id), "sk": PENDING_SK},
            UpdateExpression="SET attempts = if_not_exists(attempts, :zero) + :one",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":zero": 0, ":one": 1},
            ReturnValues="UPDATED_NEW",
        )
        return int(response["Attributes"]["attempts"])
