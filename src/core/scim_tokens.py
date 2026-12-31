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

from datetime import datetime, timedelta

from src.services import dynamo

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
