"""API-facing surface for scoped API keys.

Only ``key_id``, ``hashed_secret`` and ``salt`` are ever stored -- never the
plaintext secret. ``authenticate`` parses the key first so a malformed
credential is denied without touching DynamoDB, and looks up by the embedded
``key_id`` so verification is a single GetItem, never a Scan.

This module contains no DynamoDB calls of its own. ``src/api/`` is required to
be strictly read-only-or-nothing at the storage layer (see the Global
Constraint enforced by ``tests/api/test_api_layering.py``: no
put_item/update_item/scan anywhere under ``src/api/``), so every persistence
operation is delegated to ``src.core.api_keys``, which in turn delegates to
the raw table operations in ``src.services.dynamo``. That mirrors the shape
``src/api/routers/write_requests.py`` already uses for writes
(``src.core.requests.create_request`` -> ``dynamo.save_access_request``).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from src.api.keys import generate_key, parse_key, validate_scopes, verify_secret
from src.core import api_keys as _api_keys_core
from src.core.audit import emit  # reconciled Task 1: was record_event

logger = logging.getLogger(__name__)

#: ``first_party`` IS PUBLIC. It is not secret-derived, it is what
#: ``principal_from_key_record`` reads to build the principal, and
#: ``authenticate`` returns only ``_public(record)`` -- so omitting it here
#: would leave every authenticated key principal ``first_party=False`` no
#: matter what the row said, and the ``config:write`` authoring gate would
#: refuse every key while the stored records looked correct.
_PUBLIC_FIELDS = ("key_id", "owner_email", "scopes", "created_at", "last_used", "revoked", "first_party", "expires_at")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _public(record: dict) -> dict:
    """Strip every secret-derived field. Used on all outbound records."""
    public = {field: record.get(field) for field in _PUBLIC_FIELDS if field in record}
    # Effective expiry, not the stored value: rows minted before the rule carry none.
    expiry = _api_keys_core.api_key_expires_at(record)
    public["expires_at"] = expiry.isoformat() if expiry is not None else None
    return public


def create_api_key(owner_email: str, scopes: list[str], created_by: str) -> tuple[dict, str]:
    """Mint and persist a key. Returns (public record, full key shown exactly once)."""
    if not owner_email or "@" not in owner_email:
        raise ValueError("owner_email must be an email address")
    normalized_scopes = validate_scopes(scopes)
    generated = generate_key()
    created_at = _utc_now()
    item = {
        "key_id": generated.key_id,
        "hashed_secret": generated.hashed_secret,
        "salt": generated.salt,
        "owner_email": owner_email,
        "scopes": normalized_scopes,
        "created_at": created_at.isoformat(),
        "revoked": False,
        # FIRST-PARTY BY CONSTRUCTION. This function is reached only through
        # POST /v1/api-keys, which is human-admin-only
        # (routers/api_keys.py::_require_human_admin) -- there is no DCR or
        # self-service path that mints a key. Stamping it makes the property a
        # fact about the row, which is what lets admin_gate's authoring check
        # treat an api_key the same way it treats an OAuth token rather than
        # special-casing it on trust. See principal_from_key_record on why the
        # READ side still defaults to False.
        "first_party": True,
    }
    item["expires_at"] = _api_keys_core.api_key_expires_at(item).isoformat()
    _api_keys_core.create_api_key_record(item)
    # Never log or audit the secret -- key_id only.
    logger.info("api key created")
    emit(  # reconciled Task 1: was record_event
        actor=created_by,
        actor_type="user",
        action="api_key.created",
        details={"key_id": generated.key_id, "owner_email": owner_email, "scopes": normalized_scopes},
    )
    return _public(item), generated.full_key


def get_api_key(key_id: str) -> dict | None:
    """Raw record including hash/salt. Internal use only -- never returned over HTTP."""
    return _api_keys_core.get_api_key_record(key_id)


def list_api_keys() -> list[dict]:
    """All keys, secret fields stripped. The table is small (tens of rows); scan is fine."""
    items = _api_keys_core.list_api_key_records()
    return [_public(item) for item in sorted(items, key=lambda i: i.get("created_at", ""))]


def revoke_api_key(key_id: str, revoked_by: str) -> bool:
    """Flip ``revoked``. Returns False if unknown or already revoked (idempotent)."""
    revoked = _api_keys_core.revoke_api_key_record(key_id)
    if not revoked:
        return False
    logger.info("api key revoked")
    emit(  # reconciled Task 1: was record_event
        actor=revoked_by,
        actor_type="user",
        action="api_key.revoked",
        details={"key_id": key_id},
    )
    return True


def touch_last_used(key_id: str, now: datetime | None = None) -> bool:
    """Record usage, at most once per minute per key.

    The throttle is enforced by a ConditionExpression in the storage layer: the
    write only lands when ``last_used`` is absent or older than the cutoff, so
    a hot key costs one write per minute instead of one write per request.
    """
    return _api_keys_core.touch_api_key_record_last_used(key_id, now)


def authenticate(full_key: str) -> dict | None:
    """Resolve a presented key to its public record, or ``None`` (default-deny).

    Order matters: parse before lookup, so a malformed credential never becomes a
    DynamoDB call, and never distinguish 'unknown key' from 'bad secret' to callers.
    """
    parsed = parse_key(full_key)
    if parsed is None:
        return None
    key_id, secret = parsed
    record = get_api_key(key_id)
    if record is None:
        return None
    if record.get("revoked"):
        return None
    if not verify_secret(secret, record.get("salt", ""), record.get("hashed_secret", "")):
        logger.warning("api key secret mismatch")
        return None
    if _api_keys_core.api_key_is_expired(record, _utc_now()):
        logger.warning("api key expired")
        return None
    return _public(record)
