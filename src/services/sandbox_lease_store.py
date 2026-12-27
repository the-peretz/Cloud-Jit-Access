"""The AWS sandbox lease store: one DynamoDB table, five item kinds.

Table ``CloudAccess-SandboxLeases`` (logical name ``sandbox_leases``), hash key
``pk``. Every item carries a ``kind``:

- ``lease``   at ``lease#<lease_id>``: the lease itself.
- ``account`` at ``account#<account_id>``: the AUTHORITATIVE pointer from an
  account to its current lease (``current_lease_id``, ``generation``).
- ``holder``  at ``holder#<email casefolded>``: the holder's reservation
  (``open_lease_id`` is absent when the holder has no open lease).
- ``idem``    at ``idem#<holder casefolded>#<key>``: one request's idempotency
  record, kept 7 days via the table's TTL on ``ttl``.
- ``state``   at ``state#isb``: whether the revoke side could build its ISB client
  lately (``note_isb_unavailable``); no ``status``, so no index ever holds it.

Four GSIs only LOCATE leases (kind-status, kind-created, isb-lease,
pending-notice). A GSI read is eventually consistent, so no decision is ever
made on one: callers re-read the item with ``get_lease``. Real DynamoDB rejects
``ConsistentRead`` on a GSI, so none of the index reads pass it. Every point
read passes ``ConsistentRead=True``.

Nothing here scans the table. The IAM matrix (tests/terraform/
test_sandbox_leases_iam_matrix.py) grants no ``dynamodb:Scan`` on it anywhere.

``CancellationReasons``. ``TransactWriteItems`` cancels with one
``TransactionCanceledException`` whose ``CancellationReasons`` list is
positional: entry ``i`` describes ``TransactItems[i]`` (``Code`` is
``ConditionalCheckFailed`` for a failed condition, ``None`` for an item that
would have succeeded). Both ``finish`` and ``create_lease_with_reservation``
read it to tell WHICH condition failed. That is how ``finish`` decides to retry
the lease update alone when only the holder condition failed, and how creation
tells a taken reservation from a reused idempotency key. Creation also reads
``TransactionConflict`` and throttle reasons (the loser of a real concurrent
race) as ``TransactionConflict``, a retryable race. A cancellation with no
reasons, or for any other reason, is never interpreted: it is re-raised.

Holder emails are casefolded (``strip().casefold()``) at every boundary, here
included, so a differently-cased retry reaches the same reservation.

A blank id raises ``ValueError`` before any request leaves this module. moto
(and a miswired caller) turns a ``None`` key into "no item", which reads as
"no lease" and would fail OPEN at the gate.
"""

import logging
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.config import get_table_name

logger = logging.getLogger(__name__)

OPEN_STATUSES = frozenset({"requested", "provisioning", "activating", "active", "frozen"})
TERMINAL_STATUSES = frozenset({"ended", "failed"})
STATUSES = OPEN_STATUSES | TERMINAL_STATUSES
END_REASONS = frozenset({"expired", "terminated", "budget_exceeded", "provisioning_failed", "pool_empty", "admin"})

KIND_STATUS_INDEX = "kind-status-index"
KIND_CREATED_INDEX = "kind-created-index"
ISB_LEASE_INDEX = "isb-lease-index"
PENDING_NOTICE_INDEX = "pending-notice-index"

#: How long an idempotency record stays valid (DynamoDB TTL deletion lags it).
IDEMPOTENCY_TTL_SECONDS = 7 * 86400
#: A notice claim older than this may be taken over (at-least-once delivery).
NOTICE_CLAIM_SECONDS = 600

_NOTICE_CLAIMED = "claimed"
_NOTICE_SENT = "sent"
_NOTICE_ABANDONED = "abandoned"
#: A settled notice is never claimed again, and no longer keeps ``pending_notice`` set.
SETTLED_NOTICE_STATES = frozenset({_NOTICE_SENT, _NOTICE_ABANDONED})
_PENDING = "1"
#: Attributes only the store's own transitions may write.
_PROTECTED_FIELDS = frozenset({"pk", "lease_id", "kind", "status", "holder_email", "end_reason"})
#: Written once and never changed (H1). A write is conditioned on the field being absent or ALREADY that value:
#: the same value again is an idempotent no-op, a different one REFUSES the whole update (False), and None
#: (which would REMOVE) is a ValueError.
_WRITE_ONCE_FIELDS = frozenset({"account_id", "isb_lease_id"})

_dynamodb = None


class ReservationTaken(Exception):
    """The holder already has an open lease (or a reservation was lost)."""


class IdempotencyKeyTaken(ReservationTaken):
    """The ``idem#`` record for this holder and key already exists.

    A subclass of ``ReservationTaken``: a caller handles both with one clause
    and re-reads ``get_idempotency`` to decide between replay and conflict.
    """


class TransactionConflict(ReservationTaken):
    """The creating transaction LOST A RACE to another one on the same items.

    Real DynamoDB cancels the loser of two simultaneous transactions with reason
    ``TransactionConflict`` (or a throttle), not ``ConditionalCheckFailed``. That
    is a retryable race, NOT a refusal: nothing was written and the winner may
    not be visible yet. A subclass of ``ReservationTaken`` so the one except
    clause catches it, with the caller telling it apart by type.
    """


#: Cancellation reasons that mean "try again", not "a condition said no".
_CONTENTION_CODES = frozenset({"TransactionConflict", "ProvisionedThroughputExceeded", "ThrottlingError"})


class LeaseAlreadyExists(Exception):
    """A lease item with this ``lease_id`` already exists."""


class NoticeNotClaimed(Exception):
    """``mark_notice_sent`` was called for a notice that was never claimed."""


def _get_dynamodb():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def reset_dynamodb():
    """Drop the cached boto3 resource. Test-only, mirrors src.services.tombstones."""
    global _dynamodb
    _dynamodb = None


def _resource(dynamodb_resource=None):
    return dynamodb_resource if dynamodb_resource is not None else _get_dynamodb()


def _table(dynamodb_resource=None):
    return _resource(dynamodb_resource).Table(get_table_name("sandbox_leases"))


def _client():
    return _get_dynamodb().meta.client


def _table_name() -> str:
    return get_table_name("sandbox_leases")


def _require_id(value: Any, *, name: str) -> None:
    if not value or not isinstance(value, str):
        raise ValueError(f"{name} must be a non-empty string, got {value!r}")


def _fold(email: str) -> str:
    _require_id(email, name="email")
    folded = email.strip().casefold()
    _require_id(folded, name="email")
    return folded


def _iso(moment: datetime) -> str:
    """Fixed-width UTC timestamp: string comparison in a condition is time order."""
    if moment.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _now_iso() -> str:
    return _iso(datetime.now(UTC))


def _clean(value: Any) -> Any:
    """DynamoDB hands numbers back as Decimal; rows use int/float."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    return value


def _error_code(error: ClientError) -> str:
    return error.response.get("Error", {}).get("Code", "")


def _is_conditional_failure(error: ClientError) -> bool:
    return _error_code(error) == "ConditionalCheckFailedException"


def _cancellation_codes(error: ClientError) -> list[str]:
    """Positional ``CancellationReasons`` codes of a cancelled transaction.

    Raises the original error when this is not a cancellation, or when the
    reasons are absent: an unexplained cancellation is never read as "a
    condition failed".
    """
    if _error_code(error) != "TransactionCanceledException":
        raise error
    reasons = error.response.get("CancellationReasons")
    if not reasons:
        raise error
    return [reason.get("Code", "") for reason in reasons]


def _failed(codes: list[str], index: int) -> bool:
    return index < len(codes) and codes[index] == "ConditionalCheckFailed"


# --- Point reads (always consistent) ----------------------------------------


def _get(pk: str, dynamodb_resource=None) -> dict | None:
    item = _table(dynamodb_resource).get_item(Key={"pk": pk}, ConsistentRead=True).get("Item")
    return _clean(item) if item else None


def get_lease(lease_id: str, *, dynamodb_resource=None) -> dict | None:
    _require_id(lease_id, name="lease_id")
    return _get(f"lease#{lease_id}", dynamodb_resource)


def get_account_pointer(account_id: str, *, dynamodb_resource=None) -> dict | None:
    """The raw ``account#`` pointer (``current_lease_id``, ``generation``)."""
    _require_id(account_id, name="account_id")
    return _get(f"account#{account_id}", dynamodb_resource)


def current_lease_for_account(account_id: str, *, dynamodb_resource=None) -> dict | None:
    """The lease the account pointer names, or None when there is none.

    Two consistent reads. The lease counts only if its own ``account_id``
    matches: a pointer is a claim, not proof. A read error RAISES; None must
    only ever mean "no lease".
    """
    pointer = get_account_pointer(account_id, dynamodb_resource=dynamodb_resource)
    if not pointer or not pointer.get("current_lease_id"):
        return None
    lease = get_lease(pointer["current_lease_id"], dynamodb_resource=dynamodb_resource)
    if lease is None or lease.get("account_id") != account_id:
        return None
    return lease


def get_holder(email: str, *, dynamodb_resource=None) -> dict | None:
    return _get(f"holder#{_fold(email)}", dynamodb_resource)


def get_idempotency(holder_email: str, key: str, *, now: float | None = None, dynamodb_resource=None) -> dict | None:
    """The idempotency record, ignoring one whose ``ttl`` has passed."""
    _require_id(key, name="idempotency key")
    item = _get(f"idem#{_fold(holder_email)}#{key}", dynamodb_resource)
    if item is None:
        return None
    ttl = item.get("ttl")
    if ttl is not None and ttl <= (time.time() if now is None else now):
        return None
    return item


# --- Creation ----------------------------------------------------------------


def create_lease_with_reservation(lease: dict, *, holder_email: str, idempotency: dict) -> None:
    """Create the lease, reserve the holder's one open slot and record the
    idempotency key, in ONE transaction.

    ``idempotency`` is ``{"key", "fingerprint"}`` plus an optional ``ttl``
    (epoch seconds; default now + 7 days). Raises ``ReservationTaken`` when the
    holder already has an open lease, ``IdempotencyKeyTaken`` (a subclass) when
    only the idem record exists, ``LeaseAlreadyExists`` for a duplicate id and
    ``TransactionConflict`` (also a ``ReservationTaken``) when it lost a race to a
    concurrent transaction. Nothing is written in any of those cases.
    """
    lease_id = lease.get("lease_id")
    _require_id(lease_id, name="lease_id")
    _require_id(lease.get("created_at"), name="created_at")
    if lease.get("status") not in OPEN_STATUSES:
        raise ValueError(f"a new lease must start in an open status, got {lease.get('status')!r}")
    key = idempotency.get("key")
    _require_id(key, name="idempotency key")
    fingerprint = idempotency.get("fingerprint")
    _require_id(fingerprint, name="fingerprint")
    email = _fold(holder_email)

    item = {name: value for name, value in lease.items() if value is not None}
    item.update({"pk": f"lease#{lease_id}", "kind": "lease", "holder_email": email})
    item.setdefault("notices", {})
    ttl = idempotency.get("ttl", int(time.time()) + IDEMPOTENCY_TTL_SECONDS)
    table = _table_name()

    try:
        _client().transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": table,
                        "Item": item,
                        "ConditionExpression": "attribute_not_exists(pk)",
                    }
                },
                {
                    "Update": {
                        "TableName": table,
                        "Key": {"pk": f"holder#{email}"},
                        "UpdateExpression": (
                            "SET #kind = :kind, #open = :lid, #key = :key, #fp = :fp, #last = :lid, #last_at = :at"
                        ),
                        "ConditionExpression": "attribute_not_exists(#open)",
                        "ExpressionAttributeNames": {
                            "#kind": "kind",
                            "#open": "open_lease_id",
                            "#key": "idempotency_key",
                            "#fp": "fingerprint",
                            "#last": "last_lease_id",
                            "#last_at": "last_lease_at",
                        },
                        "ExpressionAttributeValues": {
                            ":kind": "holder",
                            ":lid": lease_id,
                            ":key": key,
                            ":fp": fingerprint,
                            ":at": lease["created_at"],
                        },
                    }
                },
                {
                    "Put": {
                        "TableName": table,
                        "Item": {
                            "pk": f"idem#{email}#{key}",
                            "kind": "idem",
                            "fingerprint": fingerprint,
                            "lease_id": lease_id,
                            "created_at": lease["created_at"],
                            "ttl": ttl,
                        },
                        "ConditionExpression": "attribute_not_exists(pk)",
                    }
                },
            ]
        )
    except ClientError as error:
        codes = _cancellation_codes(error)
        # Holder first, then idem, then the lease id: a retry of the same
        # request fails all three and must land on the clause callers re-read from.
        if _failed(codes, 1):
            raise ReservationTaken(f"{email} already has an open lease") from error
        if _failed(codes, 2):
            raise IdempotencyKeyTaken(f"idempotency key {key!r} already used by {email}") from error
        if _failed(codes, 0):
            raise LeaseAlreadyExists(lease_id) from error
        # A failed condition above is a decided refusal even when a sibling item conflicted.
        if _CONTENTION_CODES & set(codes):
            raise TransactionConflict(f"creating a lease for {email} lost a transaction race") from error
        raise


# --- Updates -----------------------------------------------------------------


def _check_placeholders(values: dict | None, names: dict | None) -> tuple[dict, dict]:
    """The caller's own expression placeholders; ``:_x`` / ``#_x`` are ours."""
    values, names = dict(values or {}), dict(names or {})
    for name in values:
        if not name.startswith(":") or name.startswith(":_"):
            raise ValueError(f"caller value placeholder {name!r} must start with ':' and not ':_'")
    for name in names:
        if not name.startswith("#") or name.startswith("#_"):
            raise ValueError(f"caller name placeholder {name!r} must start with '#' and not '#_'")
    return values, names


def _field_clauses(fields: dict, names: dict, values: dict) -> tuple[list[str], list[str], list[str]]:
    """SET / REMOVE clauses for ``fields``, and the conditions the write-once fields add.

    A key may be a dotted path (``"extension.status"``, ``"notices.ready"``).
    A value of None removes the attribute, except for a write-once field (ValueError).
    Names and values are placeholdered, so reserved words are safe.
    """
    sets, removes, conditions = [], [], []
    segment_names: dict[str, str] = {}
    for index, (path, value) in enumerate(fields.items()):
        segments = path.split(".")
        if not all(segments):
            raise ValueError(f"bad field path {path!r}")
        if segments[0] in _PROTECTED_FIELDS:
            raise ValueError(f"{segments[0]!r} is written only by the store's own transitions")
        placeholders = []
        for segment in segments:
            placeholder = segment_names.setdefault(segment, f"#_f{len(segment_names)}")
            names[placeholder] = segment
            placeholders.append(placeholder)
        target = ".".join(placeholders)
        if path in _WRITE_ONCE_FIELDS and value is None:
            raise ValueError(f"{path!r} is write-once: it cannot be removed")
        if value is None:
            removes.append(target)
        else:
            values[f":_s{index}"] = value
            sets.append(f"{target} = :_s{index}")
            if path in _WRITE_ONCE_FIELDS:
                conditions.append(f"(attribute_not_exists({target}) OR {target} = :_s{index})")
    return sets, removes, conditions


def _update_expression(sets: list[str], removes: list[str]) -> str:
    parts = []
    if sets:
        parts.append("SET " + ", ".join(sets))
    if removes:
        parts.append("REMOVE " + ", ".join(removes))
    return " ".join(parts)


def _status_condition(from_statuses, values: dict) -> str:
    """`#_status IN (<from_statuses>)`. Only OPEN statuses are accepted: a terminal
    lease is terminal, so no transition may leave one (ended/expired must never
    become failed/admin, nor an ended lease reopen beside its holder's newer one)."""
    statuses = sorted(from_statuses)
    if not statuses or not set(statuses) <= OPEN_STATUSES:
        raise ValueError(
            f"from_statuses must be a non-empty subset of the OPEN statuses {sorted(OPEN_STATUSES)}, "
            f"got {sorted(from_statuses)!r}: a terminal lease never changes"
        )
    for position, status in enumerate(statuses):
        values[f":_from{position}"] = status
    placeholders = ", ".join(f":_from{position}" for position in range(len(statuses)))
    return f"#_status IN ({placeholders})"


def _conditional_update(lease_id: str, *, update: str, condition: str, names: dict, values: dict) -> bool:
    kwargs: dict[str, Any] = {
        "Key": {"pk": f"lease#{lease_id}"},
        "UpdateExpression": update,
        "ConditionExpression": condition,
    }
    if names:
        kwargs["ExpressionAttributeNames"] = names
    if values:
        kwargs["ExpressionAttributeValues"] = values
    try:
        _table().update_item(**kwargs)
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise
    return True


def claim(
    lease_id: str,
    *,
    from_statuses,
    to_status: str,
    set_fields: dict,
    extra_condition: str | None = None,
    values: dict | None = None,
    names: dict | None = None,
) -> bool:
    """Move a lease ``from_statuses`` -> ``to_status`` and set fields, in one
    conditional update. False when the lease is missing or any condition fails.

    Open to open ONLY: ``ValueError`` (a programming error, not a False) when
    ``to_status`` is terminal or ``from_statuses`` holds a terminal status. Ending
    a lease is only ever ``finish``, which also releases the reservation and arms
    the terminal notice; a claim into ``ended`` would strand the holder forever.

    ``extra_condition`` is the caller's own expression; it brings its own
    ``values`` (and ``names`` for reserved words), all placeholders starting
    with ``:x`` / ``#x`` and never ``:_`` / ``#_``, which are the store's.
    ``set_fields`` keys may be dotted paths; None removes the attribute.
    """
    _require_id(lease_id, name="lease_id")
    if to_status not in OPEN_STATUSES:
        raise ValueError(
            f"claim moves between open statuses only, got to_status={to_status!r}; ending a lease is finish()"
        )
    caller_values, caller_names = _check_placeholders(values, names)
    expression_values = dict(caller_values)
    expression_names = dict(caller_names)
    expression_names["#_status"] = "status"
    expression_values[":_to"] = to_status

    sets, removes, write_once = _field_clauses(set_fields, expression_names, expression_values)
    sets.insert(0, "#_status = :_to")
    condition = f"attribute_exists(pk) AND {_status_condition(from_statuses, expression_values)}"
    for clause in write_once:
        condition += f" AND {clause}"
    if extra_condition:
        condition += f" AND ({extra_condition})"
    return _conditional_update(
        lease_id,
        update=_update_expression(sets, removes),
        condition=condition,
        names=expression_names,
        values=expression_values,
    )


def set_fields(
    lease_id: str,
    fields: dict,
    *,
    condition: str | None = None,
    values: dict | None = None,
    names: dict | None = None,
) -> bool:
    """Set (or, for a None value, remove) fields on an existing lease.

    False when the lease is missing or ``condition`` fails. The status is never
    settable here: use ``claim`` or ``finish``.
    """
    _require_id(lease_id, name="lease_id")
    caller_values, caller_names = _check_placeholders(values, names)
    expression_values, expression_names = dict(caller_values), dict(caller_names)
    sets, removes, write_once = _field_clauses(fields, expression_names, expression_values)
    if not sets and not removes:
        raise ValueError("set_fields needs at least one field")
    full_condition = "attribute_exists(pk)" + (f" AND ({condition})" if condition else "")
    for clause in write_once:
        full_condition += f" AND {clause}"
    return _conditional_update(
        lease_id,
        update=_update_expression(sets, removes),
        condition=full_condition,
        names=expression_names,
        values=expression_values,
    )


def finish(lease_id: str, *, from_statuses, to_status: str, end_reason: str) -> bool:
    """Move a lease to a terminal status and release the holder's reservation,
    in ONE transaction. A terminal notice is now due, so ``pending_notice`` is set.

    The reservation is removed only on condition ``open_lease_id = lease_id``:
    finishing an old lease can never free the slot a newer one owns. False when
    the lease is missing or not in ``from_statuses``. ``from_statuses`` must be
    OPEN statuses (``ValueError`` otherwise) and the condition pins them, so an
    already-ended lease is never rewritten. When ONLY the holder
    condition fails (the reservation is already gone or points elsewhere) the
    lease still ends: the transaction's ``CancellationReasons`` say which
    condition failed, and the lease update is retried alone.
    """
    _require_id(lease_id, name="lease_id")
    if to_status not in TERMINAL_STATUSES:
        raise ValueError(f"finish needs a terminal status, got {to_status!r}")
    if end_reason not in END_REASONS:
        raise ValueError(f"unknown end reason {end_reason!r}")
    lease = get_lease(lease_id)
    if lease is None:
        return False

    lease_values: dict[str, Any] = {":_to": to_status, ":_reason": end_reason, ":_pending": _PENDING}
    lease_names = {"#_status": "status", "#_reason": "end_reason", "#_pending": "pending_notice"}
    lease_condition = f"attribute_exists(pk) AND {_status_condition(from_statuses, lease_values)}"
    lease_update = "SET #_status = :_to, #_reason = :_reason, #_pending = :_pending"

    holder_email = lease.get("holder_email")
    if holder_email:
        try:
            _client().transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": _table_name(),
                            "Key": {"pk": f"lease#{lease_id}"},
                            "UpdateExpression": lease_update,
                            "ConditionExpression": lease_condition,
                            "ExpressionAttributeNames": lease_names,
                            "ExpressionAttributeValues": lease_values,
                        }
                    },
                    {
                        "Update": {
                            "TableName": _table_name(),
                            "Key": {"pk": f"holder#{_fold(holder_email)}"},
                            "UpdateExpression": "REMOVE #open",
                            "ConditionExpression": "#open = :lid",
                            "ExpressionAttributeNames": {"#open": "open_lease_id"},
                            "ExpressionAttributeValues": {":lid": lease_id},
                        }
                    },
                ]
            )
            return True
        except ClientError as error:
            codes = _cancellation_codes(error)
            if _failed(codes, 0):
                return False
            if not _failed(codes, 1):
                raise
    return _conditional_update(
        lease_id,
        update=lease_update,
        condition=lease_condition,
        names=lease_names,
        values=lease_values,
    )


def point_account(account_id: str, lease_id: str, *, expected_generation: int | None) -> bool:
    """Point the account at ``lease_id``: a compare-and-swap on ``generation``.

    ``expected_generation`` is what the caller read from ``get_account_pointer``
    (None when it found no pointer). True when the pointer already names
    ``lease_id``. Otherwise one transaction updates the pointer on
    ``generation = expected`` (or ``attribute_not_exists`` for None) and
    checks that the previously pointed lease is terminal (or gone). False on any
    failed condition: a pointer that moved since the read is never overwritten.
    """
    _require_id(account_id, name="account_id")
    _require_id(lease_id, name="lease_id")
    pointer = get_account_pointer(account_id)
    if pointer and pointer.get("current_lease_id") == lease_id:
        return True
    if pointer is None:
        if expected_generation is not None:
            return False
    elif expected_generation is None or pointer.get("generation") != expected_generation:
        return False

    table = _table_name()
    update_values: dict[str, Any] = {
        ":kind": "account",
        ":lid": lease_id,
        ":gen": (expected_generation or 0) + 1,
        ":at": _now_iso(),
    }
    if expected_generation is None:
        condition = "attribute_not_exists(pk)"
    else:
        condition = "#gen = :expected"
        update_values[":expected"] = expected_generation
    items: list[dict] = [
        {
            "Update": {
                "TableName": table,
                "Key": {"pk": f"account#{account_id}"},
                "UpdateExpression": "SET #kind = :kind, #cur = :lid, #gen = :gen, #at = :at",
                "ConditionExpression": condition,
                "ExpressionAttributeNames": {
                    "#kind": "kind",
                    "#cur": "current_lease_id",
                    "#gen": "generation",
                    "#at": "updated_at",
                },
                "ExpressionAttributeValues": update_values,
            }
        }
    ]
    previous = pointer.get("current_lease_id") if pointer else None
    if previous:
        terminal = sorted(TERMINAL_STATUSES)
        items.append(
            {
                "ConditionCheck": {
                    "TableName": table,
                    "Key": {"pk": f"lease#{previous}"},
                    "ConditionExpression": f"attribute_not_exists(pk) OR #status IN ({', '.join(f':t{i}' for i in range(len(terminal)))})",
                    "ExpressionAttributeNames": {"#status": "status"},
                    "ExpressionAttributeValues": {f":t{i}": status for i, status in enumerate(terminal)},
                }
            }
        )
    try:
        _client().transact_write_items(TransactItems=items)
    except ClientError as error:
        codes = _cancellation_codes(error)
        if "ConditionalCheckFailed" in codes:
            return False
        raise
    return True


# --- Notices (at-least-once, claim with expiry) -------------------------------


def claim_notice(lease_id: str, name: str, *, now: datetime) -> bool:
    """Claim the right to send notice ``name``.

    Succeeds when the notice is absent, or ``claimed`` with ``claimed_at`` older
    than 10 minutes (a sender that died). A ``sent`` notice is never reclaimed.
    The lease carries ``pending_notice`` from the claim on, so a crash after the
    claim is found by the pending-notice index.
    """
    _require_id(lease_id, name="lease_id")
    _require_id(name, name="notice name")
    lease = get_lease(lease_id)
    if lease is None:
        return False
    previous = (lease.get("notices") or {}).get(name) or {}
    values = {
        ":_map": {"state": _NOTICE_CLAIMED, "claimed_at": _iso(now), "attempts": int(previous.get("attempts", 0)) + 1},
        ":_pending": _PENDING,
        ":_claimed": _NOTICE_CLAIMED,
        ":_cutoff": _iso(now - timedelta(seconds=NOTICE_CLAIM_SECONDS)),
    }
    names = {
        "#_ns": "notices",
        "#_nm": name,
        "#_state": "state",
        "#_at": "claimed_at",
        "#_pending": "pending_notice",
    }
    condition = (
        "attribute_exists(pk) AND (attribute_not_exists(#_ns.#_nm) OR "
        "(#_ns.#_nm.#_state = :_claimed AND #_ns.#_nm.#_at < :_cutoff))"
    )
    update = "SET #_ns.#_nm = :_map, #_pending = :_pending"
    try:
        return _conditional_update(lease_id, update=update, condition=condition, names=names, values=values)
    except ClientError as error:
        if _error_code(error) != "ValidationException":
            raise
    # The lease has no `notices` map and DynamoDB rejects a nested SET under an
    # absent parent: create it (losing this race to another creator is fine).
    _ensure_notices_map(lease_id)
    return _conditional_update(lease_id, update=update, condition=condition, names=names, values=values)


def _ensure_notices_map(lease_id: str) -> None:
    try:
        _table().update_item(
            Key={"pk": f"lease#{lease_id}"},
            UpdateExpression="SET #ns = :empty",
            ConditionExpression="attribute_exists(pk) AND attribute_not_exists(#ns)",
            ExpressionAttributeNames={"#ns": "notices"},
            ExpressionAttributeValues={":empty": {}},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise


def mark_notice_sent(lease_id: str, name: str) -> None:
    """Record that Slack accepted notice ``name``. Raises ``NoticeNotClaimed``
    when there is nothing claimed to mark."""
    _require_id(lease_id, name="lease_id")
    _require_id(name, name="notice name")
    try:
        _table().update_item(
            Key={"pk": f"lease#{lease_id}"},
            UpdateExpression="SET #ns.#nm.#state = :sent, #ns.#nm.#sent_at = :at",
            ConditionExpression="attribute_exists(#ns.#nm)",
            ExpressionAttributeNames={
                "#ns": "notices",
                "#nm": name,
                "#state": "state",
                "#sent_at": "sent_at",
            },
            ExpressionAttributeValues={":sent": _NOTICE_SENT, ":at": _now_iso()},
        )
    except ClientError as error:
        if _is_conditional_failure(error) or _error_code(error) == "ValidationException":
            raise NoticeNotClaimed(f"{lease_id}: notice {name!r} was never claimed") from error
        raise


def mark_notice_abandoned(lease_id: str, name: str) -> None:
    """Give up on notice ``name`` after repeated failed sends: it is settled, never claimed again. Raises
    ``NoticeNotClaimed`` when it was never claimed or is already sent (a sent notice is never abandoned)."""
    _require_id(lease_id, name="lease_id")
    _require_id(name, name="notice name")
    try:
        _table().update_item(
            Key={"pk": f"lease#{lease_id}"},
            UpdateExpression="SET #ns.#nm.#state = :abandoned, #ns.#nm.#at = :at",
            ConditionExpression="#ns.#nm.#state = :claimed",
            ExpressionAttributeNames={"#ns": "notices", "#nm": name, "#state": "state", "#at": "abandoned_at"},
            ExpressionAttributeValues={
                ":abandoned": _NOTICE_ABANDONED,
                ":claimed": _NOTICE_CLAIMED,
                ":at": _now_iso(),
            },
        )
    except ClientError as error:
        if _is_conditional_failure(error) or _error_code(error) == "ValidationException":
            raise NoticeNotClaimed(f"{lease_id}: notice {name!r} is not in the claimed state") from error
        raise


def clear_pending_notice_if_all_sent(lease_id: str, due: set[str]) -> bool:
    """Remove ``pending_notice`` only when every notice in ``due`` is settled (``sent`` or ``abandoned``).

    An empty ``due`` has nothing to wait for and clears unconditionally (the
    lease must still exist).
    """
    _require_id(lease_id, name="lease_id")
    names = {"#_pending": "pending_notice"}
    values: dict[str, Any] = {}
    condition = ["attribute_exists(pk)"]
    if due:
        names["#_ns"] = "notices"
        names["#_state"] = "state"
        values[":_sent"] = _NOTICE_SENT
        values[":_abandoned"] = _NOTICE_ABANDONED
    for position, notice in enumerate(sorted(due)):
        _require_id(notice, name="notice name")
        names[f"#_d{position}"] = notice
        condition.append(f"(#_ns.#_d{position}.#_state = :_sent OR #_ns.#_d{position}.#_state = :_abandoned)")
    return _conditional_update(
        lease_id,
        update="REMOVE #_pending",
        condition=" AND ".join(condition),
        names=names,
        values=values,
    )


# --- Alert dedupe -------------------------------------------------------------------------------------------


def claim_alert(lease_id: str, kind: str, *, now: datetime, window: timedelta = timedelta(hours=1)) -> bool:
    """True when this caller may send the ``kind`` ops alert for the lease: none was claimed in the last ``window``.

    For alerts a 15-minute convergence pass would otherwise repeat. The claim time is ``alert_<kind>_at`` on the
    lease (a plain attribute: it never touches the status or the ``notices`` map). False when the lease is
    missing. ``now`` must be timezone-aware.
    """
    _require_id(lease_id, name="lease_id")
    if not isinstance(kind, str) or not kind.isidentifier():
        raise ValueError(f"alert kind must be an identifier, got {kind!r}")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    stamp = _iso(now)
    return _conditional_update(
        lease_id,
        update="SET #_at = :_now",
        condition="attribute_exists(pk) AND (attribute_not_exists(#_at) OR #_at < :_cutoff)",
        names={"#_at": f"alert_{kind}_at"},
        values={":_now": stamp, ":_cutoff": _iso(now - window)},
    )


# --- The ISB-availability marker ------------------------------------------------

_ISB_STATE_PK = "state#isb"
#: A failing ISB client build refuses new lease requests for this long after the last failure (the 15-minute pass
#: refreshes it while the build keeps failing): two passes, so one missed pass does not reopen the door.
ISB_UNAVAILABLE_WINDOW = timedelta(minutes=30)


def note_isb_unavailable(*, now: datetime, window: timedelta = timedelta(hours=1)) -> bool:
    """Record that the revoke side could not build its ISB client (not configured, ExternalId unset or unreadable).

    The api Lambda cannot build that client itself (the ExternalId is in SSM, readable only by the revoke role), so
    ``request_lease`` reads this marker (``isb_unavailable_recently``) and refuses new requests instead of leaving a
    lease ``requested`` until someone fixes the configuration. Every failing build refreshes it and it lapses on its
    own, so a fixed configuration needs no cleanup (``clear_isb_unavailable`` just ends it sooner).

    Returns True when this caller may send the ops alert: none was claimed in the last ``window``, across every
    lease and every caller (a per-lease claim would alert once per stuck lease).
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    stamp = _iso(now)
    _table().update_item(
        Key={"pk": _ISB_STATE_PK},
        UpdateExpression="SET #kind = :kind, unavailable_at = :now",
        ExpressionAttributeNames={"#kind": "kind"},
        ExpressionAttributeValues={":kind": "state", ":now": stamp},
    )
    try:
        _table().update_item(
            Key={"pk": _ISB_STATE_PK},
            UpdateExpression="SET alert_at = :now",
            ConditionExpression="attribute_not_exists(alert_at) OR alert_at < :cutoff",
            ExpressionAttributeValues={":now": stamp, ":cutoff": _iso(now - window)},
        )
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise
    return True


def isb_unavailable_recently(*, now: datetime, window: timedelta = ISB_UNAVAILABLE_WINDOW) -> bool:
    """True when a failing ISB client build was noted within ``window`` of ``now`` (a consistent read)."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    item = _get(_ISB_STATE_PK)
    noted = (item or {}).get("unavailable_at")
    if not isinstance(noted, str):
        return False
    try:
        return now - datetime.fromisoformat(noted) <= window
    except ValueError:
        return False


def clear_isb_unavailable() -> bool:
    """The ISB credentials are PROVEN (an ``AssumeRole`` or a first call succeeded): end the refusal now rather than
    when it lapses. True when a marker was present. The hourly alert claim (``alert_at``) is KEPT, so a flap
    (cleared, then failing again) does not alert again inside the hour. Conditional so that clearing nothing never
    creates an item."""
    # An UpdateItem REMOVE, not a DeleteItem: no role holds DeleteItem on this table (the IAM matrix pins it).
    try:
        _table().update_item(
            Key={"pk": _ISB_STATE_PK},
            UpdateExpression="REMOVE unavailable_at",
            ConditionExpression="attribute_exists(unavailable_at)",
        )
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise
    return True


# --- Index reads (locators only; callers re-read with get_lease) ---------------


def _query_page(
    index: str,
    key_condition: str,
    names: dict,
    values: dict,
    *,
    limit: int,
    start_key: dict | None,
    newest_first: bool = False,
) -> tuple[list[dict], dict | None]:
    kwargs: dict[str, Any] = {
        "IndexName": index,
        "KeyConditionExpression": key_condition,
        "ExpressionAttributeNames": names,
        "ExpressionAttributeValues": values,
        "Limit": limit,
    }
    if newest_first:
        kwargs["ScanIndexForward"] = False
    if start_key:
        kwargs["ExclusiveStartKey"] = start_key
    response = _table().query(**kwargs)
    return [_clean(item) for item in response.get("Items", [])], response.get("LastEvaluatedKey")


def leases_by_status(status: str, *, limit: int = 100, start_key: dict | None = None) -> tuple[list[dict], dict | None]:
    if status not in STATUSES:
        raise ValueError(f"unknown lease status {status!r}")
    return _query_page(
        KIND_STATUS_INDEX,
        "#k = :k AND #s = :s",
        {"#k": "kind", "#s": "status"},
        {":k": "lease", ":s": status},
        limit=limit,
        start_key=start_key,
    )


def leases_with_pending_notices(*, limit: int = 100, start_key: dict | None = None) -> tuple[list[dict], dict | None]:
    return _query_page(
        PENDING_NOTICE_INDEX,
        "#p = :p",
        {"#p": "pending_notice"},
        {":p": _PENDING},
        limit=limit,
        start_key=start_key,
    )


def lease_id_for_isb(isb_lease_id: str) -> str | None:
    _require_id(isb_lease_id, name="isb_lease_id")
    items, _ = _query_page(
        ISB_LEASE_INDEX,
        "#i = :i",
        {"#i": "isb_lease_id"},
        {":i": isb_lease_id},
        limit=1,
        start_key=None,
    )
    return items[0]["lease_id"] if items else None


def list_leases_page(*, limit: int = 50, start_key: dict | None = None) -> tuple[list[dict], dict | None]:
    """One global newest-first page of leases across every status (F7).

    The cursor is DynamoDB's own ``LastEvaluatedKey``.
    """
    return _query_page(
        KIND_CREATED_INDEX,
        "#k = :k",
        {"#k": "kind"},
        {":k": "lease"},
        limit=limit,
        start_key=start_key,
        newest_first=True,
    )
