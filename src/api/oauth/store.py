"""API-facing storage surface for MCP OAuth clients, flows and tokens.

Contains no DynamoDB calls of its own -- every persistence operation is
delegated to ``src.core.oauth_store``, which delegates to
``src.services.dynamo``. See ``tests/api/test_api_layering.py`` for the
Global Constraint this shape satisfies, and ``src/api/key_store.py`` for the
precedent it mirrors.

Only digests are ever stored: ``token_hash`` + ``salt`` for tokens,
``code_hash`` + ``code_salt`` for our single-use authorization code. There is
no client secret at all -- MCP clients are public clients (spec section 2).

Every ``authenticate_*`` function parses the credential BEFORE any lookup, so
a malformed credential never becomes a DynamoDB call, and never distinguishes
"unknown id" from "bad secret" to the caller.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from datetime import datetime, timezone

from src.api.keys import verify_secret
from src.api.oauth import tokens as _tokens
from src.core import oauth_store as _oauth_core

logger = logging.getLogger(__name__)

_PUBLIC_TOKEN_FIELDS = (
    "token_id",
    "kind",
    "email",
    "client_id",
    "session_id",
    # LOAD-BEARING. _public_token filters EVERY outbound record to this tuple,
    # so omitting first_party here would return a flagless record from
    # authenticate_access_token, the principal would compute non-first-party
    # scopes, and the console would silently lose audit:read -- with every
    # hand-built-record unit test still green. The failure mode is invisible
    # except in production.
    "first_party",
    "agent_context",
    "expires_at",
    "revoked",
    "created_at",
)

AGENT_OAUTH_CLIENT_IDS_ENV = "AGENT_OAUTH_CLIENT_IDS"

FIRST_PARTY_CLIENT_ID = "spa-console"


def _agent_client_ids() -> frozenset[str]:
    """The set of OAuth client_ids marked as agent clients, read fresh from
    the environment on every call (no module-level cache -- see the env var's
    own docstring above for why).

    Entries are split on commas, stripped, and empties discarded, so an unset
    var, an empty string, or a string of only commas/whitespace all yield the
    empty set -- never a false positive from a stray "" element.

    The terraform-seeded console client id is ALWAYS excluded, regardless of
    what an operator puts in the env var -- see FIRST_PARTY_CLIENT_ID's own
    docstring. This is a second, independent line of defense alongside
    ``issue_token``'s own ``first_party``-based exclusion below: this function
    alone cannot see whether a DIFFERENT client_id's row also happens to be
    first_party (only the terraform-seeded row is, today, but this function
    has no DynamoDB access to confirm that for an arbitrary id), so
    ``issue_token`` additionally checks the caller-supplied ``first_party``
    flag it already receives from the client row at issuance.
    """
    raw = os.environ.get(AGENT_OAUTH_CLIENT_IDS_ENV, "")
    ids = frozenset(entry.strip() for entry in raw.split(",") if entry.strip())
    if FIRST_PARTY_CLIENT_ID in ids:
        logger.error(
            "AGENT_OAUTH_CLIENT_IDS misconfiguration: the terraform-seeded "
            "first-party client id %r is listed as an agent client and is "
            "being excluded -- a first-party token must never carry "
            "agent_context. Remove it from AGENT_OAUTH_CLIENT_IDS.",
            FIRST_PARTY_CLIENT_ID,
        )
    return ids - {FIRST_PARTY_CLIENT_ID}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _public_token(record: dict) -> dict:
    """Strip every secret-derived field. Used on ALL outbound token records."""
    return {f: record.get(f) for f in _PUBLIC_TOKEN_FIELDS if f in record}


def _normalize_email(email) -> str:
    """Lowercase and strip. Blank stays blank -- callers must treat that as
    'no identity', never as a wildcard."""
    return email.strip().lower() if isinstance(email, str) else ""


# --- clients ----------------------------------------------------------------


def save_client(*, redirect_uris: list[str], client_name: str, now: datetime | None = None) -> dict:
    """Persist a DCR registration. Returns the row (there is no secret to hide)."""
    moment = now or _utc_now()
    item = {
        "client_id": _tokens.generate_client_id(),
        "redirect_uris": list(redirect_uris),
        "client_name": client_name,
        "created_at": moment.isoformat(),
        "ttl": int(moment.timestamp()) + _tokens.CLIENT_TTL_SECONDS,
    }
    _oauth_core.put_oauth_client_record(item)
    logger.info("oauth client registered")
    return item


def get_client(client_id) -> dict | None:
    """A registered DCR client, or ``None``.

    A row WITHOUT a non-empty ``redirect_uris`` is not a client and is never
    returned. This is structural, not cosmetic: the rate-limit buckets
    (``ip:...`` / ``sess:...`` / ``client:...``) share this table's keyspace
    by design (see ``dynamo.write_oauth_bucket_tokens``), so without this
    check a caller could name a bucket row as its ``client_id`` at
    /oauth/authorize. Today that would fail anyway -- the redirect_uri match
    would find nothing to match against -- but relying on that is relying on
    an accident. It also stops ``touch_client`` stamping a 90-day TTL onto an
    hour-long bucket row.
    """
    if not isinstance(client_id, str) or not client_id:
        return None
    record = _oauth_core.get_oauth_client_record(client_id)
    if record is None or not record.get("redirect_uris"):
        return None
    return record


def touch_client(client_id: str, *, now: datetime | None = None) -> bool:
    """Push a client's 90-day TTL out. Called on each authorize so an actively
    used client never expires under its owner (spec section 4).

    Never called for a first-party client -- see /oauth/authorize, which skips
    it. That row is terraform-managed and deliberately has no ``ttl``.
    """
    moment = now or _utc_now()
    return _oauth_core.refresh_oauth_client_ttl_record(
        client_id, ttl=int(moment.timestamp()) + _tokens.CLIENT_TTL_SECONDS
    )


# --- flows ------------------------------------------------------------------


def create_flow(
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    client_state,
    jumpcloud_state: str,
    jumpcloud_nonce: str,
    resource: str = "",
    flow_id: str | None = None,
    browser_hash: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Open a pending authorization flow. 10-minute TTL.

    ``resource`` is the RFC 8707 indicator accepted at /oauth/authorize (Task
    5). It is stored so /oauth/token can re-check the token request's own
    ``resource`` against it -- the two legs of one flow must not name
    different resources.

    ``flow_id`` defaults to fresh entropy but /oauth/authorize passes the
    JumpCloud-leg ``state``, so the callback resolves the flow with a single
    keyed GetItem against a table with no index.

    ``browser_hash`` is the digest of the cookie /oauth/callback must see for a
    registered client. A first-party flow has none.
    """
    moment = now or _utc_now()
    item = {
        "flow_id": flow_id or secrets.token_urlsafe(24),
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "client_state": client_state,
        "jumpcloud_state": jumpcloud_state,
        "jumpcloud_nonce": jumpcloud_nonce,
        "resource": resource,
        "code_used": False,
        "created_at": moment.isoformat(),
        "ttl": int(moment.timestamp()) + _tokens.FLOW_TTL_SECONDS,
    }
    if browser_hash:
        item["browser_hash"] = browser_hash
    _oauth_core.put_oauth_flow_record(item)
    # The flow ID doubles as live anti-CSRF state.
    logger.info("oauth flow opened")
    return item


#: Marks a row awaiting the person's confirmation. It holds no provider state or
#: nonce, and /oauth/callback refuses it. '.' is outside the token_urlsafe
#: alphabet, so no provider-leg state starts this way.
CONFIRMATION_PREFIX = "confirm."


def new_cookie_secret() -> tuple[str, str]:
    """``(value for the cookie, digest to store)``."""
    value = secrets.token_urlsafe(32)
    return value, _cookie_digest(value)


def _cookie_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()


def cookie_matches(stored_digest, presented) -> bool:
    """Constant-time. False when either side is absent."""
    presented = presented if isinstance(presented, str) else ""
    stored = stored_digest if isinstance(stored_digest, str) else ""
    same = hmac.compare_digest(_cookie_digest(presented).encode(), stored.encode())
    return same and bool(presented)


def create_confirmation(
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    client_state,
    resource: str,
    now: datetime | None = None,
) -> tuple[str, str]:
    """Hold a validated authorize request until the person confirms it.

    Returns ``(confirmation_id, page cookie value)``. 10-minute TTL, on the
    flows table.
    """
    moment = now or _utc_now()
    confirmation_id = CONFIRMATION_PREFIX + secrets.token_urlsafe(32)
    page_secret, page_hash = new_cookie_secret()
    _oauth_core.put_oauth_flow_record(
        {
            "flow_id": confirmation_id,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "client_state": client_state,
            "resource": resource,
            "page_hash": page_hash,
            "code_used": False,
            "created_at": moment.isoformat(),
            "ttl": int(moment.timestamp()) + _tokens.FLOW_TTL_SECONDS,
        }
    )
    return confirmation_id, page_secret


def claim_confirmation(confirmation_id, page_secret, *, now: datetime | None = None) -> dict | None:
    """Use a pending confirmation exactly once, or ``None``.

    The cookie is checked before the claim, so a request without it cannot use
    up someone else's pending sign-in. The claim is the same conditional
    ``code_used`` update that makes an authorization code single-use.
    """
    if not isinstance(confirmation_id, str) or not confirmation_id.startswith(CONFIRMATION_PREFIX):
        return None
    moment = now or _utc_now()
    row = get_flow(confirmation_id)
    if row is None or not cookie_matches(row.get("page_hash"), page_secret):
        return None
    if int(moment.timestamp()) >= int(row.get("ttl", 0)):
        return None
    if not _oauth_core.consume_oauth_flow_code_record(confirmation_id):
        return None
    return row


def get_flow(flow_id) -> dict | None:
    if not isinstance(flow_id, str) or not flow_id:
        return None
    return _oauth_core.get_oauth_flow_record(flow_id)


def attach_identity_to_flow(flow_id: str, *, email: str, now: datetime | None = None) -> str | None:
    """Record the JumpCloud-verified email and mint our single-use code.

    Returns the PLAINTEXT code, which exists only in this return value and in
    the 302 Location that carries it back to the MCP client. Only its digest
    is stored. Returns ``None`` if the flow is unknown or already expired.
    """
    moment = now or _utc_now()
    code, code_hash, code_salt = _tokens.generate_authorization_code()
    wrote = _oauth_core.update_oauth_flow_record(
        flow_id,
        {
            "email": _normalize_email(email),
            "code_hash": code_hash,
            "code_salt": code_salt,
            "code_issued_at": moment.isoformat(),
        },
    )
    if not wrote:
        return None
    logger.info("oauth flow identity attached")
    # The WIRE form carries the flow id in front of the secret:
    # "<flow_id>.<code>". RFC 6749's token request carries only `code`, and no
    # real client would send a non-standard `flow_id` field -- so the id rides
    # inside the code, which is what keeps redemption a single keyed GetItem
    # against a table with no index. Only the SECRET half is ever hashed or
    # compared (consume_flow_code takes the bare code); the flow id is a
    # correlation id, not a secret.
    return f"{flow_id}.{code}"


def consume_flow_code(flow_id, code, *, now: datetime | None = None) -> dict | None:
    """Redeem our authorization code exactly once.

    Order is the security property, and it is: verify the digest, check TTL,
    THEN atomically claim ``code_used``. Claiming first would let a wrong-code
    guess burn a legitimate user's code; verifying first and claiming
    non-atomically would let two concurrent redemptions both win. The claim is
    a ConditionExpression in ``dynamo.mark_oauth_flow_code_used``, so exactly
    one caller sees ``True``.

    Returns the flow row on success, ``None`` on any failure -- unknown flow,
    no code issued yet, wrong code, expired, or reuse.
    """
    moment = now or _utc_now()
    flow = get_flow(flow_id)
    if flow is None:
        return None
    code_hash = flow.get("code_hash")
    code_salt = flow.get("code_salt")
    if not code_hash or not code_salt:
        return None
    if not verify_secret(code if isinstance(code, str) else "", code_salt, code_hash):
        logger.warning("oauth code mismatch")
        return None
    if int(moment.timestamp()) >= int(flow.get("ttl", 0)):
        logger.warning("oauth code expired")
        return None
    if not _oauth_core.consume_oauth_flow_code_record(flow_id):
        logger.warning("oauth code reuse")
        return None
    return flow


# --- tokens -----------------------------------------------------------------


def issue_token(
    *,
    kind: str,
    email: str,
    client_id: str,
    session_id: str,
    family_expires_at: int,
    first_party: bool = False,
    agent_context: bool | None = None,
    now: datetime | None = None,
) -> tuple[dict, str]:
    """Mint and persist one token. Returns (public record, wire value shown once).

    ``family_expires_at`` is the 30-day hard ceiling for the whole session
    family. An access token expires at ``min(now + 12h, family_expires_at)``
    and a refresh token expires exactly AT the ceiling -- so a rotation late
    in a family's life shortens the new refresh token rather than extending
    the family. That is what makes 30 days a re-login deadline (spec section
    2) instead of a sliding window that never forces re-authentication.

    ``agent_context`` (2026-08-26 agent-access spec, section 9) is tri-state:
    ``None`` (the default -- an INITIAL, non-rotation issuance) derives the
    flag from ``client_id in _agent_client_ids()`` at THIS moment; an explicit
    ``True``/``False`` is stored verbatim with no re-derivation at all. The
    refresh path (``/oauth/token``'s ``_refresh_token_grant``) MUST always pass
    the explicit form, copying the OLD token record's own stored flag -- never
    recomputing from the env -- so a client removed from (or added to) the
    allowlist between issuance and rotation cannot silently downgrade OR
    upgrade an already-live session family. This mirrors ``first_party``'s
    identical "copied forward from the rotating token's own row, never re-read
    from the client" contract immediately above in the callers of this
    function (see ``src/api/routers/oauth.py``'s ``_refresh_token_grant``).
    """
    if kind not in ("access", "refresh"):
        raise ValueError(f"unknown token kind: {kind!r}")
    moment = now or _utc_now()
    prefix = _tokens.ACCESS_PREFIX if kind == "access" else _tokens.REFRESH_PREFIX
    generated = _tokens.generate_credential(prefix)
    if kind == "access":
        expires_at = min(
            int(moment.timestamp()) + _tokens.ACCESS_TOKEN_TTL_SECONDS,
            int(family_expires_at),
        )
    else:
        expires_at = int(family_expires_at)
    if agent_context is None:
        resolved_agent_context = bool(client_id in _agent_client_ids())
        if resolved_agent_context and first_party:
            logger.error(
                "AGENT_OAUTH_CLIENT_IDS misconfiguration: client_id=%s is both "
                "first_party and listed as an agent client -- refusing to set "
                "agent_context on this token. Remove this client_id from "
                "AGENT_OAUTH_CLIENT_IDS.",
                client_id,
            )
            resolved_agent_context = False
    else:
        resolved_agent_context = bool(agent_context)
    item = {
        "token_id": generated.credential_id,
        "token_hash": generated.hashed_secret,
        "salt": generated.salt,
        "kind": kind,
        "email": _normalize_email(email),
        "client_id": client_id,
        "session_id": session_id,
        "first_party": bool(first_party),
        # See this function's own docstring above for the tri-state contract.
        "agent_context": resolved_agent_context,
        "expires_at": expires_at,
        # A little slack past expiry so a just-expired token still reads as
        # "expired" rather than "unknown" for one GC cycle -- an unknown id and
        # an expired token are the same 401 to the caller either way, but the
        # log line differs and that difference is worth keeping briefly.
        "ttl": expires_at + 86400,
        "revoked": False,
        "created_at": moment.isoformat(),
    }
    _oauth_core.put_oauth_token_record(item)
    logger.info("oauth token issued")
    return _public_token(item), generated.full_value


def _raw_token(token_id: str) -> dict | None:
    """Raw record including hash/salt. Internal only -- never returned over HTTP."""
    return _oauth_core.get_oauth_token_record(token_id)


def _authenticate(full_value, prefix: str, kind: str, now: datetime | None) -> dict | None:
    """Shared verification for both token kinds. Default-deny throughout."""
    moment = now or _utc_now()
    parsed = _tokens.parse_credential(full_value, prefix)
    if parsed is None:
        return None
    token_id, secret = parsed
    record = _raw_token(token_id)
    if record is None:
        return None
    # The stored `kind` is checked as well as the wire prefix. Belt and braces
    # on purpose: the prefix alone already stops an mrt_ being sent as an
    # mat_, but an attacker who could re-spell a known token_id under the
    # other prefix would still be stopped here.
    if record.get("kind") != kind:
        return None
    if record.get("revoked"):
        return None
    if int(moment.timestamp()) >= int(record.get("expires_at", 0)):
        return None
    if not verify_secret(secret, record.get("salt", ""), record.get("token_hash", "")):
        logger.warning("oauth token secret mismatch")
        return None
    return _public_token(record)


def authenticate_access_token(full_value, *, now: datetime | None = None) -> dict | None:
    """Resolve an ``mat_`` bearer to its public record, or ``None``."""
    return _authenticate(full_value, _tokens.ACCESS_PREFIX, "access", now)


def authenticate_refresh_token(full_value, *, now: datetime | None = None) -> dict | None:
    """Resolve an ``mrt_`` to its public record, or ``None``."""
    return _authenticate(full_value, _tokens.REFRESH_PREFIX, "refresh", now)


def revoke_token(token_id: str) -> bool:
    """Flip ``revoked``. False if unknown or already revoked (idempotent)."""
    revoked = _oauth_core.revoke_oauth_token_record(token_id, _utc_now().isoformat())
    if revoked:
        logger.info("oauth token revoked")
    return revoked


def revoke_session(session_id) -> int:
    """Revoke EVERY token in one session family. Returns how many were revoked.

    This is the OAuth 2.1 refresh-token-theft response (spec section 6): a
    reused refresh token means either the legitimate client or an attacker
    holds a copy, and there is no way to tell which -- so both lose the whole
    family and the human logs in again.
    """
    if not isinstance(session_id, str) or not session_id:
        return 0
    revoked = 0
    for record in _oauth_core.list_oauth_token_records():
        if record.get("session_id") != session_id or record.get("revoked"):
            continue
        if revoke_token(record["token_id"]):
            revoked += 1
    logger.info("oauth session revoked count=%d", revoked)
    return revoked


def new_session_id() -> str:
    """A fresh session family id. Every token in a family shares it, so one
    revocation call can kill the whole family (see ``revoke_session``)."""
    return secrets.token_urlsafe(18)


def family_ceiling(now: datetime | None = None) -> int:
    """The hard 30-day re-login deadline for a NEW session family."""
    moment = now or _utc_now()
    return int(moment.timestamp()) + _tokens.REFRESH_TOKEN_TTL_SECONDS


def issue_token_pair(
    *,
    email: str,
    client_id: str,
    session_id: str,
    family_expires_at: int,
    first_party: bool = False,
    agent_context: bool | None = None,
    now: datetime | None = None,
) -> dict:
    """Issue one access + one refresh token under a single session family.

    Returns the values the RFC 6749 token response needs. The two wire values
    exist ONLY in this return value and in that single HTTP response.

    ``agent_context`` is passed straight through to both ``issue_token`` calls
    -- see that function's docstring for the tri-state (derive-vs-copy)
    contract. Both tokens in the pair always share the same resolved value:
    passing ``None`` here would derive it independently for each call, but
    since both share the same ``client_id`` and this function's window is a
    single request, the derived value is identical either way -- ``None`` is
    still forwarded unchanged rather than resolved once here, so the resolved
    value used to persist BOTH tokens is exactly what ``issue_token`` itself
    would compute for a caller using it directly.
    """
    moment = now or _utc_now()
    access_record, access_wire = issue_token(
        kind="access",
        email=email,
        client_id=client_id,
        session_id=session_id,
        family_expires_at=family_expires_at,
        first_party=first_party,
        agent_context=agent_context,
        now=moment,
    )
    _, refresh_wire = issue_token(
        kind="refresh",
        email=email,
        client_id=client_id,
        session_id=session_id,
        family_expires_at=family_expires_at,
        first_party=first_party,
        agent_context=agent_context,
        now=moment,
    )
    return {
        "access_token": access_wire,
        "refresh_token": refresh_wire,
        "expires_in": max(0, int(access_record["expires_at"]) - int(moment.timestamp())),
        "session_id": session_id,
    }


def find_revoked_refresh_session(full_value) -> str | None:
    """The session_id of a REVOKED refresh token whose secret verifies.

    This is the refresh-token-theft detector, and its narrowness is the whole
    point. It returns a session id ONLY when the presented value is a token we
    genuinely issued, whose secret verifies, and which has since been revoked
    -- i.e. a rotated-away token being replayed. A garbage string, an unknown
    id, or a wrong secret returns ``None``, so an attacker cannot use this
    endpoint to kill an arbitrary session by guessing ids.

    Kept as its own function (rather than derived from
    :func:`find_revoked_refresh_record` at every call site) because
    ``/oauth/token``'s theft response is pinned to call exactly this name --
    see that call site's comment on why a replay AT THE TOKEN ENDPOINT must
    keep killing the family unconditionally, with no client-binding check.
    """
    record = find_revoked_refresh_record(full_value)
    return record.get("session_id") if record is not None else None


def find_revoked_refresh_record(full_value) -> dict | None:
    """The full public record of a REVOKED refresh token whose secret
    verifies, or ``None``. Same theft-detector narrowness as
    :func:`find_revoked_refresh_session`, returning the record (which carries
    ``client_id`` alongside ``session_id``) rather than only the session id --
    /oauth/revoke's replay branch needs the owning client_id to enforce the
    same client-binding check its live-token branch already applies, which a
    bare session_id cannot support.
    """
    parsed = _tokens.parse_credential(full_value, _tokens.REFRESH_PREFIX)
    if parsed is None:
        return None
    token_id, secret = parsed
    record = _raw_token(token_id)
    if record is None or record.get("kind") != "refresh":
        return None
    if not record.get("revoked"):
        return None
    if not verify_secret(secret, record.get("salt", ""), record.get("token_hash", "")):
        return None
    return _public_token(record)


def revoke_tokens_for_email(email) -> int:
    """Revoke every live token for one person. See
    ``src.core.oauth_store.revoke_oauth_tokens_for_email`` -- the loop lives
    there because the SCIM de-provision worker (on the revoke Lambda) calls it
    and cannot import ``src/api/``."""
    return _oauth_core.revoke_oauth_tokens_for_email(email)
