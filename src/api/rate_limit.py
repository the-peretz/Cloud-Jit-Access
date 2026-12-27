"""Per-key token bucket, consulted after API-key authentication.

Why not API Gateway usage plans: usage plans + API keys are an API Gateway
REST (v1) feature and are NOT available for HTTP APIs. HTTP APIs expose only
route- and stage-level throttling, which is shared by all callers -- one
agent's retry loop would starve every other key. Per-key isolation is the
entire point of scoped keys, so we keep the bucket ourselves. Note: today's
``infrastructure/terraform/api_gateway.tf`` actually provisions a REST API
(``aws_api_gateway_rest_api``), where usage plans WOULD be available -- but we
still prefer the token bucket even there, because a usage-plan key is a
second credential system with no knowledge of our scopes or ``owner_email``.
Stage-level throttling stays enabled as a coarse backstop against
total-volume abuse; the bucket below is what gives per-tenant isolation.

The bucket lives on the key's own row, so the cost is one conditional
UpdateItem against an item we already touch (``touch_last_used`` already
writes the same row). The ConditionExpression is the concurrency control: if
two Lambdas race, one write fails its condition and the caller retries once
-- see ``src.core.api_keys.consume_bucket_token`` for exactly what the
condition keys on and why a timestamp-only condition is not sufficient.

**Layering.** ``src/api/`` must never read-of-writer/scan/write DynamoDB
directly (``tests/api/test_api_layering.py``'s Global Constraint). All of the
bucket algorithm -- the read, the refill math, the capacity clamp, the
race retry -- lives in ``src.core.api_keys.consume_bucket_token``; the raw
conditional UpdateItem lives in ``src.services.dynamo.write_api_key_bucket_tokens``.
This module is a thin pass-through, mirroring the exact shape
``src/api/key_store.py`` already uses for API-key CRUD.

**Where the 429 is raised.** ``src.api.auth.PrincipalMiddleware.dispatch``
sits OUTSIDE Starlette's ``ExceptionMiddleware`` (see that class's own
docstring), so raising here or from ``authenticate_request`` would produce an
un-enveloped bare 500 instead of a structured error -- exactly the Task 5
review finding this task's brief calls out. So ``consume_token`` itself never
raises; ``authenticate_request`` calls it once per request (right after
``touch_last_used``) and, on exhaustion, only records
``request.state.rate_limited = True``. The actual ``ApiError("rate_limited",
..., 429)`` is raised from ``src.api.auth.require_principal`` -- a normal
FastAPI dependency evaluated inside the exception-handling stack -- exactly
mirroring how a bad/missing JWT already becomes a structured 401 there.

**MCP tool surface (Task 9 gap, CLOSED).** ``PrincipalMiddleware`` still
consumes a token on every request, including one that will be routed to an
MCP tool -- but the MCP tools resolve their caller by reading
``src.api.principal.get_principal()``/the ``current_principal`` ContextVar
directly (as ``src/api/principal.py``'s own docstring describes, precisely so
they can be exercised through the SDK's in-memory ``Client`` with no HTTP
layer) rather than going through ``auth.require_principal`` as a FastAPI
dependency, so an exhausted bucket recorded on ``request.state.rate_limited``
would never be read by anything on that path -- a /mcp POST is served by a
raw Starlette sub-app and evaluates no FastAPI dependencies at all. This is
closed by ``McpAppSlot.__call__`` (``src/api/mcp_server.py:285-287``): it
reads the same flag directly off ``scope["state"]["rate_limited"]`` (the
ASGI scope backing ``Request.state``) before forwarding to the MCP app, and
returns a JSON-RPC-shaped 429 when it is set -- the one place every /mcp
request must pass through regardless of which dependency graph, if any, a
given tool call evaluates. See that class's own docstring for the full
argument and why the check is positioned there rather than inside a tool.
"""

from __future__ import annotations

from datetime import datetime, timezone

from src.core import api_keys as _api_keys_core
from src.core import scim_tokens as _scim_tokens_core

DEFAULT_CAPACITY = 60
DEFAULT_REFILL_PER_SECOND = 1.0

SCIM_CAPACITY = 100
SCIM_REFILL_PER_SECOND = 10.0


class RateLimitExceeded(Exception):
    """Available for a caller that prefers an exception to a bool. Not raised
    by ``consume_token`` itself -- see the module docstring on why the 429
    is raised from ``auth.require_principal`` instead."""


def consume_token(
    key_id: str,
    now: datetime | None = None,
    capacity: int = DEFAULT_CAPACITY,
    refill_per_second: float = DEFAULT_REFILL_PER_SECOND,
) -> bool:
    """Take one token. Returns False when the bucket is empty (or the key is
    unknown) -- default-deny, matching ``key_store.authenticate``'s own
    unknown-key-denied stance."""
    moment = now or datetime.now(timezone.utc)
    return _api_keys_core.consume_bucket_token(
        key_id, now=moment, capacity=capacity, refill_per_second=refill_per_second
    )


def consume_scim_token(token_id: str, now: datetime | None = None) -> bool:
    """Take one token from a SCIM credential's bucket. See ``SCIM_CAPACITY``/
    ``SCIM_REFILL_PER_SECOND`` above for the burst/refill rationale."""
    moment = now or datetime.now(timezone.utc)
    return _scim_tokens_core.consume_bucket_token(
        token_id, now=moment, capacity=SCIM_CAPACITY, refill_per_second=SCIM_REFILL_PER_SECOND
    )
