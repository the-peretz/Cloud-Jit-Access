"""The SCIM bearer token: minting, storage, and verification.

Hashing is Phase 5's, verbatim -- ``hash_secret``/``verify_secret`` are imported
unchanged, not reimplemented, so there is exactly one digest implementation on
the platform. Only ``token_id``, ``hashed_secret`` and ``salt`` are persisted;
the plaintext exists in ``generate_scim_token``'s return value and in the single
HTTP response that delivers it, and is never logged.

Why a separate credential type instead of a scoped ``cab_`` key: a SCIM token is
authorized on ``/scim/*`` and NOWHERE else (spec section 3). Phase 5's scope gate
is *additive* -- it grants access to routes matching a scope -- while several /v1
read routes gate on ``CurrentPrincipal`` alone (see src/api/routers/accounts.py),
so a scope-based expression of "only /scim" would be silently incomplete. The
prefix makes the credential structurally distinguishable and the path-prefix
guard in ``src/api/scim/auth.py`` makes the restriction enforceable in one place.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from src.api.keys import hash_secret, parse_prefixed_key, verify_secret
from src.core import scim_tokens as _scim_tokens_core
from src.core.audit import emit

logger = logging.getLogger(__name__)

SCIM_TOKEN_PREFIX = "scim"
_TOKEN_ID_BYTES = 8  # -> 16 hex chars
_SECRET_BYTES = 32  # -> 43 urlsafe chars, ~256 bits
_SALT_BYTES = 16  # -> 32 hex chars
_PUBLIC_FIELDS = ("token_id", "created_at", "created_by", "last_used", "revoked", "revoked_at")


@dataclass(frozen=True)
class GeneratedScimToken:
    """A freshly minted token. ``secret``/``full_token`` are shown once."""

    token_id: str
    secret: str
    full_token: str
    hashed_secret: str
    salt: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _public(record: dict) -> dict:
    """Strip every secret-derived field. Used on ALL outbound records."""
    return {field: record.get(field) for field in _PUBLIC_FIELDS if field in record}


def generate_scim_token() -> GeneratedScimToken:
    token_id = secrets.token_hex(_TOKEN_ID_BYTES)
    secret = secrets.token_urlsafe(_SECRET_BYTES)
    salt = secrets.token_hex(_SALT_BYTES)
    return GeneratedScimToken(
        token_id=token_id,
        secret=secret,
        full_token=f"{SCIM_TOKEN_PREFIX}_{token_id}_{secret}",
        hashed_secret=hash_secret(secret, salt),
        salt=salt,
    )


def create_scim_token(created_by: str) -> tuple[dict, str]:
    """Mint and persist. Returns (public record, full token shown exactly once)."""
    if not isinstance(created_by, str) or not created_by.strip():
        raise ValueError("created_by must be a non-empty string")
    generated = generate_scim_token()
    item = {
        "token_id": generated.token_id,
        "hashed_secret": generated.hashed_secret,
        "salt": generated.salt,
        "created_at": _utc_now().isoformat(),
        "created_by": created_by.strip(),
        "revoked": False,
    }
    _scim_tokens_core.put_scim_token_record(item)
    # token_id only -- never the secret, never the digest.
    logger.info("scim token created token_id=%s", generated.token_id)
    emit(
        "scim.token_created",
        created_by.strip(),
        "user",
        details={"token_id": generated.token_id},
    )
    return _public(item), generated.full_token


def _get_token(token_id: str) -> dict | None:
    """Raw record including hash/salt. Internal only -- never returned over HTTP."""
    return _scim_tokens_core.get_scim_token_record(token_id)


def list_scim_tokens() -> list[dict]:
    """All tokens, secret fields stripped. The table holds at most a handful of rows."""
    items = _scim_tokens_core.list_scim_token_records()
    return [_public(item) for item in sorted(items, key=lambda i: i.get("created_at", ""))]


def revoke_scim_token(token_id: str, revoked_by: str) -> bool:
    """Flip ``revoked``. False if unknown or already revoked (idempotent)."""
    revoked = _scim_tokens_core.revoke_scim_token_record(token_id, _utc_now().isoformat())
    if not revoked:
        return False
    logger.info("scim token revoked token_id=%s by=%s", token_id, revoked_by)
    emit("scim.token_revoked", revoked_by, "user", details={"token_id": token_id})
    return True


def authenticate_scim_token(full_token: str) -> dict | None:
    """Resolve a presented SCIM token to its public record, or ``None``.

    Order matters: parse before lookup, so a malformed credential -- including a
    ``cab_`` /v1 API key -- never becomes a DynamoDB call, and callers can never
    distinguish "unknown token" from "bad secret".
    """
    parsed = parse_prefixed_key(full_token, SCIM_TOKEN_PREFIX)
    if parsed is None:
        return None
    token_id, secret = parsed
    record = _get_token(token_id)
    if record is None:
        return None
    if record.get("revoked"):
        return None
    if not verify_secret(secret, record.get("salt", ""), record.get("hashed_secret", "")):
        logger.warning("scim token secret mismatch token_id=%s", token_id)
        return None
    return _public(record)
