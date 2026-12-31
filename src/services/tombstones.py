"""Existence-based revocation tombstones (design spec 2026-08-25, section 3.9).

Two DynamoDB tables (``CloudAccess-GrantTombstones``, keyed by
``request_id``; ``CloudAccess-TokenFamilyTombstones``, keyed by
``family_id``) whose entire contract is: **any row at the key means denied,
irreversibly, regardless of that row's attributes.** A row with
``{"revoked": False}`` still means denied -- the check is existence, never a
field read.

This is deliberate and load-bearing, not an oversight:

- Writing is a **plain PutItem**, with no ``attribute_not_exists`` condition.
  A second, third, Nth tombstone write for the same key is expected and
  must succeed silently -- the row already existing is the desired end
  state, not a conflict. See ``tombstone_grant``/``tombstone_token_family``.
- Reading is a **consistent GetItem** that only asks "does a row exist",
  never what the row says. ``ConsistentRead=True`` is required: an eventually
  consistent read that misses a just-written tombstone would let a request
  vend after an operator believes they revoked it.
- Neither table carries a TTL attribute anywhere in this module or in the
  Terraform that provisions them (``infrastructure/terraform/agent_vending.tf``).
  A TTL-shaped attribute here would let DynamoDB's background expiry delete a
  tombstone row -- indistinguishable, to this existence check, from "never
  revoked" -- and silently resurrect access. Do not add one.

Table names are resolved through :func:`src.config.get_table_name` under the
logical names ``"grant_tombstones"`` / ``"token_family_tombstones"``, exactly
like every other DynamoDB access in this codebase.
"""

import hashlib
import logging
from datetime import UTC, datetime

import boto3
from botocore.exceptions import ClientError

from src.config import get_table_name

logger = logging.getLogger(__name__)
_dynamodb = None


def _get_dynamodb():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def reset_dynamodb():
    """Drop the cached boto3 resource. Test-only, mirrors src.services.dynamo."""
    global _dynamodb
    _dynamodb = None


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _require_id(value: str, *, name: str) -> None:
    """Guard every entry point against a blank/non-string key.

    Not a formality: moto's ``get_item`` returns ``{}`` (no ``"Item"``) for a
    ``None`` or empty-string key just as readily as for a genuinely unknown
    one -- a fail-*open* shape in tests, where the caller's bug (a missing
    ``request_id`` upstream) reads back as "not tombstoned" instead of
    surfacing loudly. No caller may depend on the DynamoDB backend to catch
    this; it is enforced here, before any request leaves this module.
    """
    if not value or not isinstance(value, str):
        raise ValueError(f"{name} must be a non-empty string, got {value!r}")


def tombstone_grant(request_id: str, *, reason: str) -> None:
    """Write (or re-write) the tombstone row for ``request_id``.

    Plain PutItem, replace-tolerant by design -- see the module docstring.
    Writes exactly ``request_id``, ``reason``, and ``tombstoned_at``
    (ISO 8601 UTC). No TTL attribute, ever.
    """
    _require_id(request_id, name="request_id")
    _get_dynamodb().Table(get_table_name("grant_tombstones")).put_item(
        Item={
            "request_id": request_id,
            "reason": reason,
            "tombstoned_at": _utc_now_iso(),
        }
    )


def is_grant_tombstoned(request_id: str) -> bool:
    """True iff any row exists at ``request_id``, attributes ignored entirely.

    Consistent GetItem: an eventually-consistent read could miss a tombstone
    written moments earlier by a concurrent revoke.
    """
    _require_id(request_id, name="request_id")
    item = (
        _get_dynamodb()
        .Table(get_table_name("grant_tombstones"))
        .get_item(Key={"request_id": request_id}, ConsistentRead=True)
        .get("Item")
    )
    return item is not None


def tombstone_token_family(family_id: str, *, reason: str) -> None:
    """Write (or re-write) the tombstone row for ``family_id``.

    Same replace-tolerant PutItem semantics as :func:`tombstone_grant`, on
    the token-family table instead.
    """
    _require_id(family_id, name="family_id")
    _get_dynamodb().Table(get_table_name("token_family_tombstones")).put_item(
        Item={
            "family_id": family_id,
            "reason": reason,
            "tombstoned_at": _utc_now_iso(),
        }
    )


def is_token_family_tombstoned(family_id: str) -> bool:
    """True iff any row exists at ``family_id``, attributes ignored entirely.

    Consistent GetItem -- see :func:`is_grant_tombstoned`.
    """
    _require_id(family_id, name="family_id")
    item = (
        _get_dynamodb()
        .Table(get_table_name("token_family_tombstones"))
        .get_item(Key={"family_id": family_id}, ConsistentRead=True)
        .get("Item")
    )
    return item is not None


# --- sign-ins of a person who was offboarded ---------------------------------
#
# Kept on the token-family table under a key no family id can take ('#' is not in
# the token_urlsafe alphabet). Unlike a family tombstone it is compared by time,
# so that a person who is reactivated can sign in again.


def _sign_in_key(email: str) -> str:
    _require_id(email, name="email")
    return "signin#" + hashlib.sha256(email.strip().casefold().encode()).hexdigest()


def close_sign_ins(email: str, *, reason: str, at: str | None = None) -> None:
    """Refuse every sign-in for ``email`` that was started before now, or before ``at``.

    A past ``at`` never moves a later closure back.
    """
    item = {"family_id": _sign_in_key(email), "reason": reason, "tombstoned_at": at or _utc_now_iso()}
    table = _get_dynamodb().Table(get_table_name("token_family_tombstones"))
    if at is None:
        table.put_item(Item=item)
        return
    try:
        table.put_item(
            Item=item,
            ConditionExpression="attribute_not_exists(family_id) OR tombstoned_at < :at",
            ExpressionAttributeValues={":at": at},
        )
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise


def sign_ins_closed_at(email: str) -> str | None:
    """When sign-ins for ``email`` were last closed, or ``None``. Consistent read."""
    item = (
        _get_dynamodb()
        .Table(get_table_name("token_family_tombstones"))
        .get_item(Key={"family_id": _sign_in_key(email)}, ConsistentRead=True)
        .get("Item")
    )
    return None if item is None else item["tombstoned_at"]
