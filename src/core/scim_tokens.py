"""Business logic for SCIM bearer tokens, sitting between
``src/api/scim/tokens.py`` and the raw DynamoDB operations in
``src/services/dynamo.py``.

This module exists to satisfy the Global Constraint enforced by
``tests/api/test_api_layering.py``: ``src/api/`` must never write or scan
DynamoDB directly. Every function below DELEGATES to a named
``src.services.dynamo`` function rather than calling a boto3 write/scan API
in its own body -- the same shape ``src/core/api_keys.py`` already uses for
the Phase 5 API keys. Keeping the delegation this thin (no inline
``.put_item(``/``.update_item(``/``.scan(`` text here) is what keeps these
functions off the layering guard's forbidden-writer list, so
``src/api/scim/tokens.py`` may import them.

NOTE: this module deliberately does NOT reuse Task 2's plan-listed
``src/api/scim/tokens.py`` body verbatim for persistence -- that draft called
``_get_dynamodb()``/table operations directly from ``src/api/scim/``, which
``tests/api/test_api_layering.py::test_api_never_writes_or_scans_dynamodb``
and ``test_api_imports_only_from_the_allowed_src_modules`` (a pre-existing,
already-shipped test this phase must not weaken) reject outright. This
delegation layer is the deviation required to keep the plan's public API
(function names/signatures/docstrings in ``src/api/scim/tokens.py``) intact
while satisfying that constraint -- mirroring the precedent
``src/core/api_keys.py`` already set for Phase 5.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from decimal import Decimal

from src.services import dynamo

logger = logging.getLogger(__name__)

# Bounds the read-write race retry below. Losing the ConditionExpression race
# twice in a row on a single request is treated as contention, not a bug --
# see consume_bucket_token's docstring.
_BUCKET_CONTENTION_RETRIES = 2

#: SCIM tokens never expire by age; the boundary records when one was last
#: used, at most once per this interval.
SCIM_TOKEN_LAST_USED_INTERVAL = timedelta(hours=1)


def put_scim_token_record(item: dict) -> None:
    """Persist a freshly minted token row. Raises if token_id already exists."""
    dynamo.put_scim_token_item(item)


def get_scim_token_record(token_id: str) -> dict | None:
    """Raw record including hash/salt. Internal use only."""
    return dynamo.get_scim_token_item(token_id)


def list_scim_token_records() -> list[dict]:
    """Every token row, secrets and all. Callers are responsible for stripping them."""
    return dynamo.scan_scim_token_items()


def revoke_scim_token_record(token_id: str, revoked_at: str) -> bool:
    """Flip revoked=True. Returns False if unknown or already revoked (idempotent)."""
    return dynamo.revoke_scim_token_item(token_id, revoked_at)


def touch_scim_token_record_last_used(token_id: str, *, last_used: str | None, now: datetime) -> bool:
    """Record usage unless ``last_used`` is already inside the interval.

    Named differently from the dynamo writer for the layering guard, as
    ``src.core.api_keys`` explains. Returns False without any DynamoDB call
    when the stored value parses to an aware instant that is still fresh.
    """
    cutoff = now - SCIM_TOKEN_LAST_USED_INTERVAL
    if isinstance(last_used, str):
        try:
            stored = datetime.fromisoformat(last_used)
        except ValueError:
            stored = None
        if stored is not None and stored.tzinfo is not None and stored.utcoffset() is not None and stored >= cutoff:
            return False
    return dynamo.touch_scim_token_last_used(token_id, now_iso=now.isoformat(), cutoff_iso=cutoff.isoformat())


def consume_bucket_token(
    token_id: str,
    *,
    now: datetime,
    capacity: int,
    refill_per_second: float,
) -> bool:
    """Take one token from ``token_id``'s bucket. False when empty or unknown.

    The refill math (an allow/deny DECISION) lives here rather than in
    ``src/api/rate_limit.py`` -- ``src/api/`` is required to hold zero
    business logic (see this module's own docstring). Only the conditional
    write itself is a raw DynamoDB op, delegated to
    ``dynamo.write_scim_token_bucket_tokens`` -- deliberately named
    differently from THIS function for the exact reason
    ``src.core.api_keys.consume_bucket_token`` already documents: the
    layering guard matches a forbidden writer name against any attribute
    access with that name regardless of root module, so sharing the writer's
    name here would make this legitimate delegate look like a direct reach
    into dynamo.py's writer from src/api/.

    Retries once on lost ConditionExpression race (see
    ``dynamo.write_api_key_bucket_tokens``'s docstring -- mirrored verbatim
    by ``write_scim_token_bucket_tokens`` -- for why the condition keys on
    the stored token count, not only the timestamp).
    """
    moment = now.timestamp()
    for _attempt in range(_BUCKET_CONTENTION_RETRIES):
        item = dynamo.get_scim_token_item(token_id)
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
                logger.warning("scim rate limit corrupt bucket row token_id=%s", token_id)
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
        wrote = dynamo.write_scim_token_bucket_tokens(
            token_id,
            tokens=Decimal(str(round(remaining, 4))),
            updated_at=Decimal(str(moment)),
            expected_tokens=expected_tokens,
            expected_updated_at=expected_at,
        )
        if wrote:
            return True
        # Lost the race -- another request updated this row between our read
        # and write. Re-read the fresh state and retry once.

    logger.warning("scim rate limit contention token_id=%s", token_id)
    return False
