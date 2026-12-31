"""Token bucket for OAuth callers, keyed by something that is not an API key.

``src/api/rate_limit.py``'s ``consume_token`` cannot serve these callers:
``src.core.api_keys.consume_bucket_token`` opens with
``dynamo.get_api_key_item(key_id)`` and returns False when that row is absent,
and its conditional write requires ``attribute_exists(key_id)`` on the
CloudAccess-ApiKeys table. An IP address and a ``mcpc_`` client id have no key
row, so routing them through that function would deny every caller
unconditionally. The ALGORITHM is reused (see
``src.core.oauth_store.consume_oauth_bucket_token``, which mirrors the API-key
version line for line); only the storage differs.

Bucket keys in use:
    ``ip:<source-address>``      POST /oauth/register (spec section 6)
    ``client:<client_id>``       POST /oauth/token, POST /oauth/revoke (spec section 6)
    ``sess:<session_id>``        per-identity limiting for OAuth principals
    ``authz:<source-address>``   GET /oauth/authorize, GET /oauth/callback

Every key is namespaced with a reserved prefix before it is ever used to write
a bucket row. This is not cosmetic: bucket rows live on the SAME DynamoDB
table (and same primary key, ``client_id``) as real registered OAuth clients
(see ``dynamo.write_oauth_bucket_tokens``). Before 2026-08-16 the per-client
bucket key WAS the raw ``client_id`` -- harmless while every client id had the
``mcpc_`` prefix, but the first-party console client is the bare string
``spa-console`` (terraform-seeded, deliberately no ``ttl``), so its first
token exchange upserted bucket attributes -- including a short ``ttl`` via
``if_not_exists`` -- directly onto the client row, and DynamoDB TTL deleted
it, killing console sign-in. ``client_bucket_key`` below closes that: no
registered client id (``mcpc_...`` or a terraform-seeded one) can ever equal
a bucket key, because bucket keys always carry a ``ip:``/``sess:``/``client:``
prefix that a bare client id never has.

Layering: this module is a thin pass-through, exactly like
``src/api/rate_limit.py``. The refill math is a decision and lives in core.
"""

from __future__ import annotations

from datetime import datetime, timezone

from src.core import oauth_store as _oauth_core

#: Registration is a rare, expensive-to-abuse operation -- a real client
#: registers once per install. 10 per IP with slow refill is generous for
#: legitimate use and useless for flooding the table.
REGISTER_CAPACITY = 10
REGISTER_REFILL_PER_SECOND = 0.05  # ~1 per 20s, full bucket in ~3.5 min

#: Token exchange happens once per login plus once per 12h refresh, per client.
TOKEN_CAPACITY = 30
TOKEN_REFILL_PER_SECOND = 0.5

#: Matches src/api/rate_limit.py's DEFAULT_CAPACITY/REFILL, so an OAuth session
#: gets the same per-identity budget an API key already gets.
SESSION_CAPACITY = 60
SESSION_REFILL_PER_SECOND = 1.0

#: /oauth/authorize and /oauth/callback are the anonymous browser legs of a
#: login. authorize WRITES a flow row per request, so both legs share one
#: per-IP bucket sized for a human retrying a login, not a scripted flood.
#: All steps of one login consume from the SAME bucket. A first-party login
#: costs TWO tokens (authorize, callback): capacity 30 = 15 back-to-back logins
#: per IP, refill 0.5/s = one sustained login per ~4s. A registered client login
#: costs THREE (the confirmation form POST too): 10 back-to-back, one per ~6s.
AUTHORIZE_CAPACITY = 30
AUTHORIZE_REFILL_PER_SECOND = 0.5


def ip_bucket_key(source_ip: str) -> str:
    return f"ip:{source_ip}"


def session_bucket_key(session_id: str) -> str:
    return f"sess:{session_id}"


def client_bucket_key(client_id: str) -> str:
    return f"client:{client_id}"


def authorize_bucket_key(source_ip: str) -> str:
    return f"authz:{source_ip}"


def consume_oauth_token(
    bucket_key: str,
    *,
    now: datetime | None = None,
    capacity: int,
    refill_per_second: float,
) -> bool:
    """Take one token. False when the bucket is empty.

    Unlike the API-key bucket, an ABSENT row means a full bucket rather than a
    denial: ``bucket_key`` is always a namespaced key produced by one of this
    module's ``*_bucket_key`` builders (``ip_bucket_key``,
    ``session_bucket_key``, ``client_bucket_key``, ``authorize_bucket_key``)
    -- never a raw IP or client id -- and that namespaced key legitimately has
    no row until its first request. See
    ``src.core.oauth_store.consume_oauth_bucket_token``'s docstring for why
    that difference is not parameterized into one shared function.
    """
    moment = now or datetime.now(timezone.utc)
    return _oauth_core.consume_oauth_bucket_token(
        bucket_key, now=moment, capacity=capacity, refill_per_second=refill_per_second
    )
