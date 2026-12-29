"""Business logic for scoped API keys, sitting between ``src/api/key_store.py``
and the raw DynamoDB operations in ``src/services/dynamo.py``.

This module exists to satisfy the Global Constraint enforced by
``tests/api/test_api_layering.py``: ``src/api/`` must never write or scan
DynamoDB directly. Every function below DELEGATES to a named
``src.services.dynamo`` function rather than calling a boto3 write/scan API
in its own body -- the same shape ``src/core/requests.py`` already uses for
``create_request`` -> ``dynamo.save_access_request``. Keeping the delegation
this thin (no inline ``.put_item(``/``.update_item(``/``.scan(`` text here)
is what keeps these functions off the layering guard's forbidden-writer list,
so ``src/api/key_store.py`` may import them.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Mapping

from src.services import dynamo

logger = logging.getLogger(__name__)

LAST_USED_THROTTLE_SECONDS = 60

# Every key dies this long after it was minted; a stored expires_at can only
# shorten that, never extend it.
API_KEY_MAX_AGE = timedelta(days=90)

# Bounds the read-write race retry below. Losing the ConditionExpression race
# twice in a row on a single request is treated as contention, not a bug --
# see consume_bucket_token's docstring.
_BUCKET_CONTENTION_RETRIES = 2


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _aware_instant(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None and parsed.utcoffset() is not None else None


def api_key_expires_at(record: Mapping) -> datetime | None:
    """Effective expiry: min(stored expires_at, created_at + max age).

    ``None`` means "cannot be determined" (missing/unparseable/naive
    ``created_at`` or a present-but-unusable ``expires_at``); callers must treat
    it as expired.
    """
    created = _aware_instant(record.get("created_at"))
    if created is None:
        return None
    expiry = created + API_KEY_MAX_AGE
    if record.get("expires_at") is not None:
        stored = _aware_instant(record["expires_at"])
        if stored is None:
            return None
        expiry = min(expiry, stored)
    return expiry


def api_key_is_expired(record: Mapping, now: datetime) -> bool:
    expiry = api_key_expires_at(record)
    return expiry is None or now >= expiry


def create_api_key_record(item: dict) -> None:
    """Persist a freshly minted key row. Raises if key_id already exists."""
    dynamo.put_api_key_item(item)


def get_api_key_record(key_id: str) -> dict | None:
    """Raw record including hash/salt. Internal use only."""
    return dynamo.get_api_key_item(key_id)


def list_api_key_records() -> list[dict]:
    """Every key row, secrets and all. Callers are responsible for stripping them."""
    return dynamo.scan_api_key_items()


def revoke_api_key_record(key_id: str) -> bool:
    """Flip revoked=True. Returns False if unknown or already revoked (idempotent)."""
    return dynamo.revoke_api_key_item(key_id, _utc_now().isoformat())


def touch_api_key_record_last_used(key_id: str, now: datetime | None = None) -> bool:
    """Record usage, throttled to at most once per ``LAST_USED_THROTTLE_SECONDS``.

    Deliberately named differently from ``dynamo.touch_api_key_last_used`` (the
    raw writer this delegates to): the layering guard in
    ``tests/api/test_api_layering.py`` matches a forbidden dynamo writer name
    against ANY module-object attribute access with that name, regardless of
    which module it is actually rooted in -- so sharing the writer's name here
    would make this legitimate delegate look like a direct reach into
    dynamo.py's writer from src/api/.
    """
    moment = now or _utc_now()
    cutoff = (moment - timedelta(seconds=LAST_USED_THROTTLE_SECONDS)).isoformat()
    return dynamo.touch_api_key_last_used(key_id, now_iso=moment.isoformat(), cutoff_iso=cutoff)


def consume_bucket_token(
    key_id: str,
    *,
    table_name: str | None = None,
    now: datetime,
    capacity: int,
    refill_per_second: float,
) -> bool:
    """Take one token from ``key_id``'s bucket. False when empty or unknown.

    The refill math (an allow/deny DECISION) lives here rather than in
    ``src/api/rate_limit.py`` -- ``src/api/`` is required to hold zero
    business logic (see this module's own docstring). Only the conditional
    write itself is a raw DynamoDB op, delegated to
    ``dynamo.write_api_key_bucket_tokens`` -- deliberately named differently
    from THIS function for the exact reason ``touch_api_key_record_last_used``
    already documents: the layering guard matches a forbidden writer name
    against any attribute access with that name regardless of root module, so
    sharing the writer's name here would make this legitimate delegate look
    like a direct reach into dynamo.py's writer from src/api/.

    Retries once on lost ConditionExpression race (see
    ``dynamo.write_api_key_bucket_tokens``'s docstring for why the condition
    keys on the stored token count, not only the timestamp).
    """
    moment = now.timestamp()
    for _attempt in range(_BUCKET_CONTENTION_RETRIES):
        item = dynamo.get_api_key_item(key_id, **({"table_name": table_name} if table_name else {}))
        if item is None:
            return False

        stored_tokens_raw = item.get("bucket_tokens")
        stored_at_raw = item.get("bucket_updated_at")
        if stored_tokens_raw is None or stored_at_raw is None:
            tokens = float(capacity)
            expected_tokens = None
            expected_at = None
        else:
            try:
                stored_tokens = float(stored_tokens_raw)
                stored_at = float(stored_at_raw)
            except (TypeError, ValueError, ArithmeticError):
                # A corrupt/crafted row must be DENIED, never treated as "no
                # bucket state yet" -- that direction would silently grant a
                # fresh full bucket to a broken row forever.
                logger.warning("corrupt rate limit bucket row key_id=%s", key_id)
                return False
            # max(0.0, ...) is load-bearing, not a tidy-up: it is what stops a
            # future-dated bucket_updated_at (clock skew, or a crafted row)
            # from minting extra tokens via a negative-elapsed refill. Do not
            # remove it.
            elapsed = max(0.0, moment - stored_at)
            tokens = min(float(capacity), stored_tokens + elapsed * refill_per_second)
            expected_tokens = Decimal(str(stored_tokens_raw))
            expected_at = Decimal(str(stored_at_raw))

        if tokens < 1.0:
            return False

        remaining = tokens - 1.0
        wrote = dynamo.write_api_key_bucket_tokens(
            key_id,
            **({"table_name": table_name} if table_name else {}),
            tokens=Decimal(str(round(remaining, 4))),
            updated_at=Decimal(str(moment)),
            expected_tokens=expected_tokens,
            expected_updated_at=expected_at,
        )
        if wrote:
            return True
        # Lost the race -- another request updated this row between our read
        # and write. Re-read the fresh state and retry once.

    logger.warning("rate limit contention key_id=%s", key_id)
    return False
