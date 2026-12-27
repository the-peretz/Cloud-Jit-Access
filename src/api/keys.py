"""API key minting, hashing, and verification.

Hashing choice: SHA-256 over a per-key 16-byte random salt, compared with
``hmac.compare_digest``. We deliberately do NOT use bcrypt/argon2. Those exist to
slow offline attacks on *low-entropy human passwords*. Our secret is
``secrets.token_urlsafe(32)`` -- roughly 256 bits of entropy -- so an offline
brute force is infeasible no matter how cheap the digest is. A slow KDF here would
instead add tens of milliseconds of CPU to EVERY authenticated API call, and bcrypt
additionally truncates input silently at 72 bytes. The salt is per-key so identical
secrets (or a leaked digest) cannot be compared across keys.

The plaintext secret exists only in ``generate_key``'s return value and in the single
HTTP response that delivers it. It is never logged and never persisted.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

#: ``config:write`` IS A DISTINCT PERMISSION FROM ``approvals:write``, AND THAT
#: SEPARATION IS THE POINT.
#:
#: ``approvals:write`` lets a key APPROVE requests. ``config:write`` lets it
#: AUTHOR the platform configuration -- the ordered ruleset, the auto-approve
#: workflows and the global toggle -- that those approvals are judged against.
#: ``src/security/admin_gate.py`` records the reasoning the original rules
#: router had for keeping the two apart: "authoring the rules approvals are
#: judged against is a larger capability than ``approvals:write`` alone". A key
#: issued to approve must not silently acquire the power to rewrite the policy.
#:
#: So the two are granted separately and a key needs the second one EXPLICITLY.
#: Note that ``ADMIN_SCOPE`` (``src/api/principal.py``) is still
#: ``approvals:write`` and still what makes a key ``is_admin`` -- ``config:write``
#: alone does NOT make a key an approver, which is the separation running the
#: other way.
SCOPES = frozenset(
    {
        "requests:create",
        "requests:read",
        "approvals:write",
        "audit:read",
        "config:write",
    }
)

KEY_PREFIX = "cab"
_KEY_ID_BYTES = 8  # -> 16 hex chars
_SECRET_BYTES = 32  # -> 43 urlsafe chars, ~256 bits
_SALT_BYTES = 16  # -> 32 hex chars
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")


@dataclass(frozen=True)
class GeneratedKey:
    """A freshly minted key. ``secret``/``full_key`` are shown once and discarded."""

    key_id: str
    secret: str
    full_key: str
    hashed_secret: str
    salt: str


def generate_key() -> GeneratedKey:
    """Mint a new key. Only ``key_id``, ``hashed_secret`` and ``salt`` may be stored."""
    key_id = secrets.token_hex(_KEY_ID_BYTES)
    secret = secrets.token_urlsafe(_SECRET_BYTES)
    salt = secrets.token_hex(_SALT_BYTES)
    return GeneratedKey(
        key_id=key_id,
        secret=secret,
        full_key=f"{KEY_PREFIX}_{key_id}_{secret}",
        hashed_secret=hash_secret(secret, salt),
        salt=salt,
    )


def hash_secret(secret: str, salt: str) -> str:
    """Return the hex SHA-256 digest of salt-bytes followed by secret-bytes."""
    if not isinstance(secret, str) or not isinstance(salt, str):
        raise TypeError("secret and salt must be strings")
    return hashlib.sha256(bytes.fromhex(salt) + secret.encode("utf-8")).hexdigest()


def verify_secret(secret: str, salt: str, hashed_secret: str) -> bool:
    """Constant-time verification. Any malformed input is a denial, never an error."""
    if not secret or not salt or not hashed_secret:
        return False
    try:
        candidate = hash_secret(secret, salt)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(candidate, hashed_secret)


def parse_key(full_key: str) -> tuple[str, str] | None:
    """Split ``cab_<key_id>_<secret>``. Returns ``None`` on ANY malformation (default-deny).

    The split is bounded to 3 parts so a secret containing '_' stays intact.
    """
    if not isinstance(full_key, str) or not full_key:
        return None
    parts = full_key.split("_", 2)
    if len(parts) != 3:
        return None
    prefix, key_id, secret = parts
    if prefix != KEY_PREFIX or not _KEY_ID_RE.match(key_id) or not secret:
        return None
    return key_id, secret


def parse_prefixed_key(full_key, prefix: str) -> tuple[str, str] | None:
    """Split ``<prefix>_<id>_<secret>``. ``None`` on ANY malformation (default-deny).

    ``parse_key`` is the ``cab``-pinned specialization of this; Phase 6's SCIM
    token uses the same format under a different prefix, and reuses
    ``hash_secret``/``verify_secret`` unchanged. Kept as a separate function
    rather than widening ``parse_key``'s prefix check, because ``parse_key``'s
    "anything not exactly cab_ is denied" behavior is itself a tested security
    property (a SCIM token must not authenticate as a /v1 API key).

    The split is bounded to 3 parts so a secret containing '_' stays intact.
    """
    if not isinstance(full_key, str) or not full_key:
        return None
    if not isinstance(prefix, str) or not prefix:
        return None
    parts = full_key.split("_", 2)
    if len(parts) != 3:
        return None
    found_prefix, key_id, secret = parts
    if found_prefix != prefix or not _KEY_ID_RE.match(key_id) or not secret:
        return None
    return key_id, secret


def validate_scopes(scopes: list[str]) -> list[str]:
    """Return a sorted, deduped scope list. Raises ``ValueError`` on unknown/empty."""
    if not scopes:
        raise ValueError("a key must have at least one scope")
    unknown = sorted(set(scopes) - SCOPES)
    if unknown:
        raise ValueError(f"unknown scope(s): {', '.join(unknown)}")
    return sorted(set(scopes))
