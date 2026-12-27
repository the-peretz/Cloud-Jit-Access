"""Credential formats for MCP OAuth: client ids, access/refresh tokens, our
own authorization codes, and PKCE S256 verification.

Every digest on this platform comes from ONE implementation. ``hash_secret``
and ``verify_secret`` are imported unchanged from ``src/api/keys.py`` (see
that module's docstring for why salted SHA-256 rather than bcrypt/argon2: the
secret carries ~256 bits of entropy, so a slow KDF would buy nothing and cost
CPU on every authenticated call). ``parse_prefixed_key`` is likewise the
Phase 6 generalization of ``parse_key`` -- reused, not re-spelled.

Wire formats, all id-in-credential so verification is a single GetItem:

    mcpc_<32 hex>                  client id -- NO secret. Public clients
                                   only (spec section 2); a registered client
                                   holds no privilege on its own.
    mat_<16 hex>_<43 urlsafe>      access token, 12h
    mrt_<16 hex>_<43 urlsafe>      refresh token, 30d, rotated on use

Our authorization code is NOT id-prefixed: it is looked up by the ``state``
that carried the flow_id, so it needs no embedded id of its own. It is 256-bit
random, stored SHA-256+salt hashed, single-use, 10-minute TTL.

Nothing here logs. The plaintext of any credential exists only in this
module's return values and in the single HTTP response that delivers it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

from src.api.keys import hash_secret, parse_prefixed_key

CLIENT_PREFIX = "mcpc"
ACCESS_PREFIX = "mat"
REFRESH_PREFIX = "mrt"

# Spec section 2: access token 12h, rotating refresh token 30 days (hard
# re-login ceiling -- a refresh rotation issues a NEW refresh token whose
# expiry is 30 days from ISSUANCE of the family, not from the rotation, so
# the family cannot be extended indefinitely; see store.issue_token's
# family_expires_at handling in Task 7).
ACCESS_TOKEN_TTL_SECONDS = 12 * 60 * 60
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60
# Spec section 4: flows TTL out in 10 minutes, clients in 90 days.
FLOW_TTL_SECONDS = 10 * 60
CLIENT_TTL_SECONDS = 90 * 24 * 60 * 60

_ID_BYTES = 8  # -> 16 hex chars
_CLIENT_ID_BYTES = 16  # -> 32 hex chars
_SECRET_BYTES = 32  # -> 43 urlsafe chars, ~256 bits
_SALT_BYTES = 16  # -> 32 hex chars

# RFC 7636 base64url is UNPADDED and uses only the base64url alphabet. A
# padded or otherwise-spelled challenge is rejected rather than normalized:
# two spellings of one challenge would mean a stored challenge could be
# satisfied by a value that is not byte-equal to it.
#: PUBLIC (no leading underscore): /oauth/authorize imports this to reject a
#: malformed challenge at registration time, not only at redemption time.
S256_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


@dataclass(frozen=True)
class GeneratedCredential:
    """A freshly minted token. ``secret``/``full_value`` are shown once."""

    credential_id: str
    secret: str
    full_value: str
    hashed_secret: str
    salt: str


def generate_credential(prefix: str) -> GeneratedCredential:
    """Mint ``<prefix>_<id>_<secret>``. Only id, digest and salt may be stored."""
    if prefix not in (ACCESS_PREFIX, REFRESH_PREFIX):
        raise ValueError(f"unknown credential prefix: {prefix!r}")
    credential_id = secrets.token_hex(_ID_BYTES)
    secret = secrets.token_urlsafe(_SECRET_BYTES)
    salt = secrets.token_hex(_SALT_BYTES)
    return GeneratedCredential(
        credential_id=credential_id,
        secret=secret,
        full_value=f"{prefix}_{credential_id}_{secret}",
        hashed_secret=hash_secret(secret, salt),
        salt=salt,
    )


def generate_client_id() -> str:
    """A DCR client id. No secret exists: these are PUBLIC clients (spec
    section 2), and a client id is an identifier, not a credential."""
    return f"{CLIENT_PREFIX}_{secrets.token_hex(_CLIENT_ID_BYTES)}"


def generate_authorization_code() -> tuple[str, str, str]:
    """``(code, hashed_code, salt)``. Only the last two may be stored."""
    code = secrets.token_urlsafe(_SECRET_BYTES)
    salt = secrets.token_hex(_SALT_BYTES)
    return code, hash_secret(code, salt), salt


def parse_credential(full_value, prefix: str) -> tuple[str, str] | None:
    """Split ``<prefix>_<id>_<secret>``, or ``None`` on ANY malformation.

    Prefix-pinned on purpose: an ``mrt_`` presented where an ``mat_`` is
    expected must not resolve, which is the structural half of the spec's
    "mrt_-as-access-token is rejected" guarantee (the other half is the
    stored ``kind`` check in ``store.authenticate_access_token``).
    """
    return parse_prefixed_key(full_value, prefix)


def verify_pkce_s256(verifier, challenge) -> bool:
    """Constant-time PKCE S256 check. Any malformed input is a DENIAL.

    ``plain`` is not supported and cannot be reached: this recomputes the
    S256 digest unconditionally, so a challenge equal to its verifier (the
    ``plain`` shape) can never match. The caller additionally rejects
    ``code_challenge_method != "S256"`` at /oauth/authorize (Task 5) -- two
    independent barriers for the one guarantee.
    """
    if not isinstance(verifier, str) or not isinstance(challenge, str):
        return False
    if not verifier or not challenge:
        return False
    if not S256_CHALLENGE_RE.match(challenge):
        return False
    try:
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
    except UnicodeEncodeError:
        # RFC 7636 restricts the verifier to unreserved ASCII. Non-ASCII is a
        # denial, never an exception escaping into a 500.
        return False
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, challenge)
