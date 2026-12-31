"""Business logic and storage delegation for MCP OAuth, sitting between
``src/api/oauth/`` and the raw DynamoDB operations in ``src/services/dynamo.py``.

This module exists to satisfy the Global Constraint enforced by
``tests/api/test_api_layering.py``: ``src/api/`` must never write or scan
DynamoDB directly. Every persistence function below DELEGATES to a named
``src.services.dynamo`` function rather than calling a boto3 write/scan API in
its own body -- the same shape ``src/core/api_keys.py`` and
``src/core/scim_tokens.py`` already use. Keeping the delegation this thin (no
inline ``.put_item(``/``.update_item(``/``.scan(`` text here) is what keeps
these functions off the layering guard's forbidden-writer list.

ONE function here holds real logic rather than pure delegation:
``consume_oauth_bucket_token``. That is deliberate and matches
``src/core/api_keys.py::consume_bucket_token`` exactly -- the refill math is an
allow/deny DECISION, and decisions may not live in ``src/api/``. Only the
conditional write is delegated.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from decimal import Decimal

from src.services import dynamo, tombstones

logger = logging.getLogger(__name__)

#: One re-read on a lost ConditionExpression race, mirroring
#: src/core/api_keys.py's _BUCKET_CONTENTION_RETRIES.
_BUCKET_CONTENTION_RETRIES = 2


def put_oauth_client_record(item: dict) -> None:
    dynamo.put_oauth_client_item(item)


def get_oauth_client_record(client_id: str) -> dict | None:
    return dynamo.get_oauth_client_item(client_id)


def refresh_oauth_client_ttl_record(client_id: str, *, ttl: int) -> bool:
    return dynamo.refresh_oauth_client_ttl(client_id, ttl=ttl)


def put_oauth_flow_record(item: dict) -> None:
    dynamo.put_oauth_flow_item(item)


def get_oauth_flow_record(flow_id: str) -> dict | None:
    return dynamo.get_oauth_flow_item(flow_id)


def update_oauth_flow_record(flow_id: str, updates: dict) -> bool:
    return dynamo.update_oauth_flow_item(flow_id, updates)


def consume_oauth_flow_code_record(flow_id: str) -> bool:
    """Atomically claim a flow's single-use code. False on reuse or unknown."""
    return dynamo.mark_oauth_flow_code_used(flow_id)


def put_oauth_token_record(item: dict) -> None:
    dynamo.put_oauth_token_item(item)


def get_oauth_token_record(token_id: str) -> dict | None:
    return dynamo.get_oauth_token_item(token_id)


def revoke_oauth_token_record(token_id: str, revoked_at: str) -> bool:
    return dynamo.revoke_oauth_token_item(token_id, revoked_at)


def sign_in_closed(*, session_id: str | None = None, email: str | None = None, started_at: str | None = None) -> bool:
    """Whether offboarding has closed this session, or this unfinished sign-in.

    Pass ``session_id`` for a session, or ``email`` with ``started_at`` (the
    flow's ``created_at``) for a sign-in that has no session yet. Read errors
    propagate: the caller issues nothing it could not check.
    """
    if session_id is not None:
        return tombstones.is_token_family_tombstoned(session_id)
    closed_at = tombstones.sign_ins_closed_at(email)
    return closed_at is not None and not (started_at and started_at > closed_at)


def list_oauth_token_records() -> list[dict]:
    """Every token row. Off the hot path -- see dynamo.scan_oauth_token_items."""
    return dynamo.scan_oauth_token_items()


def revoke_oauth_tokens_for_email(email, *, covers=None) -> int:
    """Revoke every live token for one person. Returns how many were revoked.

    A blank/None email revokes NOTHING -- it must never become a wildcard that
    logs out the whole platform. The loop lives here rather than in
    ``src/api/oauth/store.py`` because ``src/services/scim_deprovision.py``
    (which runs on the REVOKE Lambda) calls it, and nothing in ``src/services/``
    may import ``src/api/``.

    ``covers`` limits an earlier address to one person's tokens: it is asked for
    each row's ``created_at``, and only ``True`` revokes.
    """
    normalized = email.strip().lower() if isinstance(email, str) else ""
    if not normalized:
        return 0
    revoked_at = datetime.now(UTC).isoformat()
    revoked = 0
    for record in list_oauth_token_records():
        if record.get("revoked"):
            continue
        row_email = record.get("email")
        row_email = row_email.strip().lower() if isinstance(row_email, str) else ""
        if row_email != normalized:
            continue
        if covers is not None and covers(record.get("created_at")) is not True:
            continue
        if revoke_oauth_token_record(record["token_id"], revoked_at):
            revoked += 1
    logger.info("oauth tokens revoked for user count=%d", revoked)
    return revoked


def consume_oauth_bucket_token(
    bucket_key: str,
    *,
    now: datetime,
    capacity: int,
    refill_per_second: float,
) -> bool:
    """Take one token from ``bucket_key``'s bucket. False when empty.

    Algorithmically identical to ``src.core.api_keys.consume_bucket_token``
    -- same refill math, same ``max(0.0, ...)`` clamp against a future-dated
    row minting extra tokens, same corrupt-row denial, same single retry on a
    lost race. It is a SEPARATE function rather than a shared one because the
    two differ in the one place that cannot be parameterized away: an API-key
    bucket may only exist on a real key row (unknown key -> deny), whereas an
    OAuth bucket key is an IP address or a client_id with no pre-existing row,
    so "no row yet" means "full bucket", not "deny". Collapsing the two would
    mean a flag that inverts the security-critical default in one of them.

    The bucket lives on the OauthClients table (see
    ``dynamo.write_oauth_bucket_tokens``), keyed by whatever ``bucket_key``
    the caller passes in. Callers MUST namespace that key (e.g.
    ``src.api.oauth.rate_limit.client_bucket_key``/``ip_bucket_key``) so it
    can never collide with a real client row's own ``client_id`` key on this
    same table -- see that module's docstring for the incident
    where a raw client_id bucket key stamped a TTL onto, and got a real
    client row deleted alongside, its own bucket state. A namespaced client
    bucket and an IP bucket are otherwise identical: both are self-GCing rows
    that TTL out an hour later.
    """
    moment = now.timestamp()
    for _attempt in range(_BUCKET_CONTENTION_RETRIES):
        item = dynamo.get_oauth_client_item(bucket_key)
        stored_tokens_raw = (item or {}).get("bucket_tokens")
        stored_at_raw = (item or {}).get("bucket_updated_at")
        if stored_tokens_raw is None or stored_at_raw is None:
            tokens = float(capacity)
            expected_tokens = None
            expected_at = None
        else:
            try:
                stored_tokens = float(stored_tokens_raw)
                stored_at = float(stored_at_raw)
            except (TypeError, ValueError, ArithmeticError):
                # A corrupt/crafted row is DENIED, never treated as "no bucket
                # yet" -- that direction would hand a broken row a fresh full
                # bucket forever.
                logger.warning("corrupt oauth rate limit bucket bucket_key=%s", bucket_key)
                return False
            # max(0.0, ...) stops a future-dated bucket_updated_at (clock skew
            # or a crafted row) from minting tokens via a negative refill.
            elapsed = max(0.0, moment - stored_at)
            tokens = min(float(capacity), stored_tokens + elapsed * refill_per_second)
            expected_tokens = Decimal(str(stored_tokens_raw))
            expected_at = Decimal(str(stored_at_raw))

        if tokens < 1.0:
            return False

        wrote = dynamo.write_oauth_bucket_tokens(
            bucket_key,
            tokens=Decimal(str(round(tokens - 1.0, 4))),
            updated_at=Decimal(str(moment)),
            expected_tokens=expected_tokens,
            expected_updated_at=expected_at,
        )
        if wrote:
            return True
        # Lost the race -- re-read the fresh state and retry once.

    logger.warning("oauth rate limit contention bucket_key=%s", bucket_key)
    return False
