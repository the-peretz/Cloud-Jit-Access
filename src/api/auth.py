"""Opaque-credential authentication for the v1 API, plus the JWKS/key-resolution
machinery the OAuth broker (``src/api/oauth/jumpcloud.py``) reuses for its own
ID-token verification.

Since the 2026-09-05 web-boundary split, this module no longer authenticates a
HUMAN at all. A logged-in person is recognised only by the KMS-signed
assertion the trusted web ingress attaches (``src/security/web_ingress.py``);
the human's OAuth token never reaches this process, and there is deliberately
no bearer branch that would accept one. API keys also use signed assertions
in Lambda; raw ``cab_`` authentication remains only for local compatibility.
SCIM provisioning retains its separate ``scim_`` credential path. There is no fallthrough for anything else; an
unrecognized bearer resolves to no principal.

The human branch moved rather than being duplicated: ``authenticate_human`` in
``src/security/web_ingress.py`` is the same lookup, the same principal
factory and the same session-keyed rate limit, running in the one process
trusted to hold the token table.

**Why the JWKS machinery lives here rather than moving to the broker module.**
``src/api/oauth/jumpcloud.py`` does ``from src.api import auth`` and calls
``auth._resolve_signing_key``/``auth.ALLOWED_ALGORITHMS``/
``auth.CLOCK_SKEW_LEEWAY_SECONDS`` directly for its own JumpCloud ID-token
verification (a different audience, a nonce check, no userinfo fallback -- see
that module's docstring). A second key-resolution implementation would be a
second thing to get wrong, so this hardened path -- TTL-cached JWKS, a
rate-limited forced refresh on an unknown ``kid``, an RS256-only allowlist that
defeats ``alg=none`` and HS256 algorithm confusion -- is kept here and reused,
not duplicated.

* ``LOCAL_DEV_BYPASS`` is structurally inert in Lambda: the runtime marker is
  checked before any bypass logic runs. Since the 2026-08-14 deletion it
  produces an ``oauth_user`` principal with ``first_party=True`` (see
  ``local_dev_principal``), the same principal shape production uses.
"""

import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

import jwt
from fastapi import Depends, Request
from fastapi.responses import JSONResponse
from jwt import PyJWKSet
from starlette.middleware.base import BaseHTTPMiddleware

from src.api import key_store, rate_limit
from src.api.errors import ApiError, error_body
from src.api.principal import (
    ADMIN_SCOPE,
    FIRST_PARTY_ADMIN_SCOPES,
    OAUTH_BASE_SCOPES,
    ApiPrincipal,
    current_principal,
    principal_from_key_record,
    require_agent_context_allowed,
)
from src.api.scim.auth import (
    enforce_path_binding,
    is_scim_path,
    principal_from_scim_token_record,
)
from src.api.scim.errors import scim_error_response
from src.api.scim.tokens import SCIM_TOKEN_PREFIX, authenticate_scim_token
from src.core import config as core_config
from src.core.audit import current_session_id
from src.core.errors import NotAuthorized
from src.core.safe_url import https_only_opener, require_https
from src.security.console_permissions import role_allows
from src.security.web_ingress import WEB_ASSERTION_HEADER as _WEB_ASSERTION_HEADER

logger = logging.getLogger(__name__)

# The prefix that marks a bearer credential as one of src/api/keys.py's
# scoped API keys rather than a JumpCloud JWT -- see keys.KEY_PREFIX (kept as
# a local constant, not imported, so this module never has to import
# src.api.keys just for one string literal already fixed by the "cab_<hex
# key_id>_<secret>" contract keys.py itself defines and tests).
API_KEY_PREFIX = "cab_"

# The prefix that marks a bearer credential as a SCIM provisioning token. Derived
# from src.api.scim.tokens.SCIM_TOKEN_PREFIX ("scim") rather than re-spelled, so
# the two can never drift apart.
SCIM_KEY_PREFIX = f"{SCIM_TOKEN_PREFIX}_"

# The header carrying the trusted web ingress's signed assertion. Must match
# src/security/web_ingress.py's WEB_ASSERTION_HEADER; imported from there
# rather than re-spelled so the two can never drift.
WEB_ASSERTION_HEADER = _WEB_ASSERTION_HEADER


# RS256 only. This allowlist is the control that blocks alg=none and HS256
# algorithm confusion -- never widen it, and never pass verify_signature=False.
ALLOWED_ALGORITHMS = ["RS256"]
JWKS_CACHE_TTL_SECONDS = 3600
JWKS_FETCH_TIMEOUT_SECONDS = 5
# Minimum interval between kid-miss forced refreshes of the same JWKS URL.
# Bounds an unknown-kid flood to one upstream fetch per window.
JWKS_FORCED_REFRESH_MIN_INTERVAL_SECONDS = 60
# Clock-skew tolerance for exp/nbf/iat. Small enough not to meaningfully extend
# a token's life, large enough to survive normal drift between JumpCloud and Lambda.
CLOCK_SKEW_LEEWAY_SECONDS = 30

LOCAL_DEV_BYPASS_ENV = "LOCAL_DEV_BYPASS"
LOCAL_DEV_EMAIL_HEADER = "x-local-dev-email"

# Single opaque 401 message: callers learn *that* they failed, never *why*.
UNAUTHORIZED_MESSAGE = "Authentication failed"

_jwks_cache: dict[str, tuple[float, dict]] = {}
_jwks_forced_at: dict[str, float] = {}


@dataclass
class Principal:
    email: str
    actor_type: str = "user"
    is_admin: bool = False
    claims: dict = field(default_factory=dict)
    #: Carried from ApiPrincipal.first_party so the three actor-type gates in
    #: routers/api_keys.py and routers/scim_admin.py -- all of which receive a
    #: Principal, not an ApiPrincipal -- can read it identically. Threading it
    #: here rather than having each gate reach into the ContextVar keeps ONE
    #: mechanism for a decision made in three places.
    first_party: bool = False
    #: Carried from ApiPrincipal.agent_context the same way first_party is,
    #: immediately above -- so require_admin below (and config.py's own
    #: _require_admin_actor, which depends on require_principal rather than
    #: require_admin) can refuse an agent-marked credential without reaching
    #: into the ContextVar a second time. Always False for a human/local-dev
    #: principal (see local_dev_principal below, which never sets it).
    agent_context: bool = False
    #: Boundary-signed scopes (incl. ``console:*``) carried from ApiPrincipal.scopes.
    scopes: frozenset[str] = frozenset()


def reset_jwks_cache() -> None:
    """Clear both the JWKS cache and the forced-refresh rate limiter."""
    _jwks_cache.clear()
    _jwks_forced_at.clear()


def _unauthorized(detail: str) -> ApiError:
    """Log the real reason; return the single opaque 401 the caller sees."""
    logger.info("Authentication rejected (detail=%s)", detail)
    return ApiError("unauthorized", UNAUTHORIZED_MESSAGE, 401)


def get_admin_emails() -> list[str]:
    """Admin allowlist, normalized. Delegates to core -- the API layer never
    decides who is an administrator, it only asks."""
    return core_config.get_admin_emails()


# Module-level so a redirect to a non-https target is refused (stdlib would follow it).
_OPENER = https_only_opener()


def _fetch_jwks_uncached(url: str) -> dict:
    with _OPENER.open(require_https(url), timeout=JWKS_FETCH_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


def fetch_jwks(url: str) -> dict:
    """TTL-cached JWKS. Lambda containers are reused, so this is a real saving."""
    cached = _jwks_cache.get(url)
    now = time.time()
    if cached is not None and now - cached[0] < JWKS_CACHE_TTL_SECONDS:
        return cached[1]
    jwks = _fetch_jwks_uncached(url)
    _jwks_cache[url] = (now, jwks)
    return jwks


def _force_jwks_refresh(url: str) -> dict | None:
    """Re-fetch a JWKS after a kid miss, at most once per rate-limit window.

    Returns the refreshed key set, or None when the refresh was rate limited.
    Without this, key rotation would break auth for a whole TTL; without the
    rate limit, a flood of bogus kids would be a DoS against our own IdP.
    """
    now = time.time()
    last = _jwks_forced_at.get(url)
    if last is not None and now - last < JWKS_FORCED_REFRESH_MIN_INTERVAL_SECONDS:
        return None

    # Stamp the floor BEFORE attempting, so the rate limit still bounds us when
    # the fetch fails -- otherwise a flaky IdP would be retried every request.
    _jwks_forced_at[url] = now
    previous = _jwks_cache.pop(url, None)
    try:
        return fetch_jwks(url)
    except Exception as error:
        # A transient IdP failure must not evict a known-good key set, and must
        # not escape as a 500. Restore and fall through to the standard 401.
        if previous is not None:
            _jwks_cache[url] = previous
        logger.warning("Forced JWKS refresh failed (exception_class=%s)", type(error).__name__)
        return None


def _token_kid(token: str) -> str:
    try:
        header = jwt.get_unverified_header(token)
    except Exception:
        raise _unauthorized("malformed token header")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        # Require an explicit kid so "unknown kid" is well-defined and we never
        # silently fall back to the first key in the set.
        raise _unauthorized("token header has no kid")
    return kid


def _key_for_kid(jwks: dict, kid: str):
    try:
        key_set = PyJWKSet.from_dict(jwks)
    except Exception:
        raise _unauthorized("identity provider keys unusable")
    for key in key_set.keys:
        if key.key_id == kid:
            return key.key
    return None


def _resolve_signing_key(token: str, jwks_url: str):
    """Find the JWKS key matching the token's kid, refreshing once on a miss."""
    kid = _token_kid(token)
    jwks = _load_jwks(jwks_url)

    key = _key_for_kid(jwks, kid)
    if key is not None:
        return key

    refreshed = _force_jwks_refresh(jwks_url)
    if refreshed is not None:
        key = _key_for_kid(refreshed, kid)
        if key is not None:
            return key
    raise _unauthorized("token signing key is not recognized")


def _load_jwks(jwks_url: str) -> dict:
    try:
        return fetch_jwks(jwks_url)
    except ApiError:
        raise
    except Exception as error:
        logger.error("JWKS fetch failed (exception_class=%s)", type(error).__name__)
        raise _unauthorized("identity provider keys unavailable")


def _is_lambda_runtime() -> bool:
    # Mirrors src/app.py:42-43. The bypass MUST be inert in Lambda.
    return bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))


def local_dev_principal(headers) -> Principal | None:
    """A Principal from the dev header, ONLY outside Lambda with the flag set.

    The runtime check is first and unconditional, so no amount of environment
    or header manipulation can reach the bypass inside Lambda.

    Since the 2026-08-14 JWT deletion this produces an ``oauth_user``
    principal with ``first_party=True`` rather than the deleted
    ``principal_from_claims``' ``"user"`` shape -- which is exactly what allows
    ``"user"`` to stop existing at runtime in the API layer, as the spec
    intends. Local development therefore exercises the SAME principal type
    production uses, instead of a shape nothing else produces.
    """
    if _is_lambda_runtime():
        return None
    flag = os.environ.get(LOCAL_DEV_BYPASS_ENV, "")
    if not (isinstance(flag, str) and flag.strip().casefold() == "true"):
        return None
    email = None
    if headers is not None:
        getter = getattr(headers, "get", None)
        if callable(getter):
            email = getter(LOCAL_DEV_EMAIL_HEADER)
    if not isinstance(email, str) or not email.strip():
        return None
    logger.warning("LOCAL_DEV_BYPASS active - never valid in a deployed environment")
    normalized = email.strip().casefold()
    allowlist = {entry.strip().casefold() for entry in get_admin_emails() if isinstance(entry, str)}
    return Principal(
        email=email.strip(),
        actor_type="oauth_user",
        is_admin=normalized in allowlist,
        claims={},
        first_party=True,
    )


_PRE_AUTHENTICATED_ACTOR_TYPES = ("api_key", "oauth_user")


def _principal_from_api_key_context() -> Principal | None:
    """If ``PrincipalMiddleware`` already resolved an API-key or OAuth caller
    for this request, adapt it to this module's ``Principal`` shape so every
    existing ``CurrentPrincipal``/``AdminPrincipal`` router keeps working for
    that caller with ZERO router changes.

    Deliberately narrow: only a principal type this middleware itself fully
    authenticated -- ``api_key`` or ``oauth_user`` -- is consulted here.
    """
    principal = current_principal.get()
    if principal is None or principal.actor_type not in _PRE_AUTHENTICATED_ACTOR_TYPES:
        return None
    return Principal(
        email=principal.email,
        actor_type=principal.actor_type,
        is_admin=principal.is_admin,
        claims={},
        first_party=principal.first_party,
        agent_context=principal.agent_context,
        scopes=principal.scopes,
    )


def require_principal(request: Request) -> Principal:
    """FastAPI dependency: the authenticated caller, or a structured 401/429.

    The rate-limit check is FIRST, before either the API-key short-circuit or
    the JWT path: ``PrincipalMiddleware`` already authenticated and consumed
    a token for this request (see ``authenticate_request``'s docstring on
    why the raise has to happen here rather than in ``dispatch``) and can
    only RECORD the outcome via ``request.state.rate_limited`` -- this
    dependency is the first point actually inside FastAPI's exception-handling
    stack, so it is where the structured ``ApiError("rate_limited", ..., 429)``
    is raised, exactly mirroring how a bad/missing JWT already becomes a
    structured 401 below.

    An API-key or OAuth caller (``cab_...``/``mat_...`` bearer, already
    authenticated once by ``PrincipalMiddleware`` and published on the
    ContextVar) short-circuits here rather than being re-verified -- a
    key/token credential is already fully authenticated by the middleware.
    The local-dev bypass is the only remaining caller. Since the 2026-08-14
    JWT deletion there is no fallthrough after that: an unrecognized
    credential raises the standard 401 here, exactly as a missing one always
    did.
    """
    if getattr(request.state, "rate_limited", False):
        raise ApiError("rate_limited", "API key rate limit exceeded", 429)

    from_key = _principal_from_api_key_context()
    if from_key is not None:
        return from_key

    bypass = local_dev_principal(request.headers)
    if bypass is not None:
        return bypass

    raise _unauthorized("no recognized credential")


def require_admin(request: Request) -> Principal:
    """FastAPI dependency behind ``src.api.deps.AdminPrincipal``, the shared
    choke point for admin-only routes: the rules, workflow and config writes.
    The reads a console role may open (audit log, workflow list, sandbox
    leases) use ``admin_or_role_allows``, and approve, deny and revoke use
    ``src.api.scopes.require_approver``, which applies this rule to anyone a
    ``requests: edit`` console role does not admit.

    Unauthenticated callers get 401 from ``require_principal``; authenticated
    non-admins get 403 via core's ``NotAuthorized``. An API key is "admin"
    here iff it holds the ``approvals:write`` scope (mirrors
    ``src/api/principal.py::ApiPrincipal.is_admin`` via
    ``principal_from_key_record``, which is what ``_principal_from_api_key_context``
    threads through as this ``Principal``'s ``is_admin``).

    **Agent-context refusal (2026-08-26 agent-access spec, section 9).** An
    agent-marked OAuth principal already has ``is_admin=False`` UNCONDITIONALLY
    (computed in ``principal_from_oauth_token_record``, ignoring the admin
    allowlist), so the ``is_admin`` check below would already refuse it with
    a generic 403. This explicit ``agent_context`` check runs FIRST anyway, to
    surface the specific, structured ``agent_context_forbidden`` code rather
    than the generic admin-denial message -- making the "an admin's agent
    token has no admin power" guarantee explicit and independently testable,
    not merely an accidental consequence of ``is_admin`` already being False.
    """
    return ensure_admin(require_principal(request))


def ensure_admin(principal: Principal) -> Principal:
    """``require_admin``'s rule for an already-authenticated principal."""
    require_agent_context_allowed(principal.agent_context)
    if not principal.is_admin:
        raise NotAuthorized("Administrator privileges are required")
    return principal


def is_admin_or_role(principal: Principal, route_key: str) -> bool:
    """Admin, or a console role holder for ``route_key``. Never raises."""
    return principal.is_admin or role_allows(principal, route_key)


def admin_or_role_allows(principal: Principal, route_key: str) -> Principal:
    """``require_admin``'s rule, plus a console role holder for ``route_key``.

    Agent refusal first, then ``is_admin``, then ``role_allows`` (a first-party
    console human holding the exact ``console:<area>:<level>`` scope).
    """
    require_agent_context_allowed(principal.agent_context)
    if not is_admin_or_role(principal, route_key):
        raise NotAuthorized("Administrator privileges are required")
    return principal


def admin_or_role(route_key: str):
    """Dependency factory over ``admin_or_role_allows``; goes through
    ``Depends(require_principal)`` so test dependency overrides apply."""

    def _dependency(principal: Principal = Depends(require_principal)) -> Principal:
        return admin_or_role_allows(principal, route_key)

    return _dependency


_web_assertion_verifier = None


def _get_web_assertion_verifier():
    """The KMS ``Verify``-only client for boundary assertions.

    Verification goes through the KMS API rather than any locally held key
    material, deliberately: ``kms:Verify`` is separable from ``kms:Sign`` in
    IAM, whereas anything this process could verify offline it could also
    forge. This role holds verify and nothing more.
    """
    global _web_assertion_verifier
    if _web_assertion_verifier is None:
        import boto3

        from src.security.web_ingress import WebAssertionVerifier

        _web_assertion_verifier = WebAssertionVerifier(
            kms_client=boto3.client("kms", region_name=os.environ.get("AWS_REGION", "us-east-1")),
            key_id=os.environ["WEB_ASSERTION_KEY_ID"],
        )
    return _web_assertion_verifier


def _assertion_event(request: Request) -> dict:
    """Rebuild the fields the assertion binds, from the ASGI scope.

    Reconstructed from the scope rather than read from ``scope["aws.event"]``
    so there is ONE code path in production and in tests -- an event-only path
    would be exercised by neither the TestClient suite nor most of the API
    tests, which is exactly how a gate ends up untested.

    ``scope["query_string"]`` is used rather than ``request.url.query``: the
    former is the raw bytes the gateway sent, the latter can re-encode. The
    path is passed through ``normalize_route`` on both sides, which
    percent-decodes -- matching what Mangum does to ``rawPath`` on its way
    into the scope.
    """
    scope = request.scope
    query = scope.get("query_string") or b""
    return {
        "rawPath": scope.get("path", ""),
        "rawQueryString": query.decode("latin-1") if isinstance(query, bytes) else str(query),
        "requestContext": {"http": {"method": scope.get("method", "")}},
        "body": getattr(request.state, "raw_body", b""),
        "isBase64Encoded": False,
    }


def _principal_from_web_assertion(request: Request) -> ApiPrincipal | None:
    """The human or API-key caller from a verified boundary assertion, or ``None``.

    Every field of the returned principal comes from the SIGNED payload --
    email, scopes, is_admin, first_party, agent_context. Nothing is
    recomputed here and ``get_admin_emails`` is deliberately not consulted:
    the boundary resolved the identity once, against the token record and
    the admin allowlist, and re-deriving any of it in this process would put
    a decision back inside the component that is assumed compromised.
    """
    token = ""
    for name, value in request.headers.items():
        if name.casefold() == WEB_ASSERTION_HEADER:
            token = value
            break
    if not token:
        return None

    from src.security.web_ingress import IngressRejected

    try:
        assertion = _get_web_assertion_verifier().verify(
            token,
            event=_assertion_event(request),
            now=datetime.now(UTC),
        )
    except IngressRejected as rejection:
        # ``.reason`` ONLY -- never str(exc), never exc_info, never
        # logger.exception: all three format __cause__, which can still carry
        # raw request material.
        logger.warning("Refused a web request assertion: %s", rejection.reason)
        return None
    except Exception as error:
        # Fail CLOSED on an infrastructure fault, matching the key-store
        # branches: a KMS blip is authentication failure, not a licence to
        # skip authentication. This middleware sits outside
        # ExceptionMiddleware, so an unwrapped fault would be a bare 500.
        logger.warning("web assertion verification error (exception_class=%s)", type(error).__name__)
        return None

    return ApiPrincipal(
        actor=assertion.audit_actor or assertion.email,
        actor_type=assertion.actor_type,
        email=assertion.email,
        scopes=frozenset(assertion.scopes),
        is_admin=assertion.is_admin,
        session_id=assertion.session_id,
        first_party=assertion.first_party,
        agent_context=assertion.agent_context,
    )


def authenticate_request(authorization: str | None, request: Request | None = None) -> ApiPrincipal | None:
    """Resolve the caller for ``PrincipalMiddleware``, or ``None`` (default-deny).

    A ``cab_``-prefixed bearer credential is verified against the API-key
    store; the plaintext credential is never logged, only the resolved
    ``key_id`` on success or nothing at all on failure. ``scim_``
    (provisioning) credentials are handled the same way, against their own
    store. There is no fallthrough after these two machine families: an
    unrecognized bearer, or no Authorization header at all, resolves to no
    principal here (the local-dev bypass is the
    one remaining exception, checked via ``require_principal`` when a route
    depends on it) -- a route with no ``require_scope``/``CurrentPrincipal``
    dependency at all (e.g. ``GET /v1/health``) stays reachable either way, and
    a route that DOES require auth still gets its own 401/403 from
    ``require_principal``/``require_admin``/``require_scope`` when it runs as
    a normal FastAPI dependency -- this function must never turn that into an
    unhandled 500 by letting an exception escape the middleware instead.

    ``request`` defaults to ``None`` so a caller resolving only a ``cab_``
    credential (the common case, and the one-argument shape this function was
    originally sketched with) never needs a live ``Request``.

    ``key_store.authenticate`` is wrapped in ``try/except Exception``, exactly
    like the ``scim_`` branch and the ``touch_last_used`` telemetry
    call -- this middleware sits OUTSIDE ``ExceptionMiddleware`` (see
    ``PrincipalMiddleware``'s own docstring), so an unwrapped Dynamo fault
    (throttle, timeout, ``ClientError`` from ``get_api_key``) would otherwise
    escape ``dispatch`` entirely and surface as a bare, un-enveloped 500
    instead of the structured 401 a downstream ``require_principal``/
    ``require_scope`` would raise for "no principal resolved". Fail closed:
    a storage fault during key lookup is authentication failure, not a
    license to skip it.

    **Rate limiting.** After a key authenticates, ``rate_limit.consume_token``
    is consulted exactly once per request (here, not inside
    ``require_principal``, which can be reached more than once per request via
    ``CurrentPrincipal``/``AdminPrincipal``/``require_scope``'s own
    ``Depends(require_principal)`` -- consuming a token once in the
    middleware, which always runs exactly once per HTTP request regardless of
    how many dependencies read the resulting principal, is what keeps the
    effective rate limit from depending on FastAPI's dependency-cache identity
    holding). An exhausted bucket does NOT raise here -- see this function's
    module (``src/api/rate_limit.py``)'s docstring for why raising from inside
    ``dispatch`` would bypass ``install_exception_handlers`` and produce a bare
    500. Instead ``request.state.rate_limited`` is set, and
    ``require_principal`` below raises the structured 429 the first time it is
    actually consulted by a route. A request with no ``Request`` object (the
    one-argument call shape) cannot record the flag and is treated as
    unlimited -- that shape is never used by the real middleware, only by
    tests exercising key resolution in isolation. A rate-limiter fault itself
    (Dynamo throttled, etc.) is swallowed exactly like the JWT/key-store calls
    above: fail OPEN on infrastructure failure here, since ``consume_token``'s
    own default-deny already fails closed for the cases that matter (unknown
    key, corrupt bucket row) and a Dynamo blip must not turn into a 500 on
    every request.

    **The human path is an ASSERTION, not a bearer** (2026-09-05 GitHub JIT
    design, section 4 point 2). A logged-in person is recognised only by the
    KMS-signed assertion the trusted web ingress attaches; this process never
    receives their token. Checked FIRST, and with no bearer fallback for a
    human credential, because there no longer is one.
    """
    if request is not None:
        principal = _principal_from_web_assertion(request)
        if principal is not None:
            return principal

    if authorization and authorization.strip().casefold().startswith("bearer "):
        credential = authorization.strip().split(" ", 1)[1].strip()
        if credential.startswith(SCIM_KEY_PREFIX):
            try:
                record = authenticate_scim_token(credential)
            except Exception as error:
                # Exception class only -- never any credential material.
                logger.warning(
                    "scim token authentication error (exception_class=%s)",
                    type(error).__name__,
                )
                return None
            if record is None:
                logger.warning("scim token authentication failed")  # no credential material
                return None
            principal = principal_from_scim_token_record(record)
            try:
                allowed = rate_limit.consume_scim_token(record["token_id"])
            except Exception:
                # Fail OPEN like the cab_ branch: a verified credential
                # must not be 429'd by a Dynamo blip.
                logger.warning("scim rate limit check failed")
                allowed = True
            if not allowed and request is not None:
                request.state.rate_limited = True
            return principal

        if credential.startswith(API_KEY_PREFIX):
            # Production keys are authenticated only by trusted ingress.
            # Raw bearer fallback would re-expose reusable policy credentials.
            if os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
                return None
            try:
                record = key_store.authenticate(credential)
            except Exception as error:
                # No credential material in the log -- exception class only,
                # matching this module's existing exception-logging style.
                logger.warning(
                    "api key authentication error (exception_class=%s)",
                    type(error).__name__,
                )
                return None
            if record is None:
                logger.warning("api key authentication failed")  # no credential material
                return None
            principal = principal_from_key_record(record)
            try:
                key_store.touch_last_used(principal.actor)
            except Exception:  # usage telemetry must never fail a request
                logger.warning("failed to update last_used key_id=%s", principal.actor)
            try:
                allowed = rate_limit.consume_token(principal.actor)
            except Exception:
                logger.warning("rate limit check failed key_id=%s", principal.actor)
                allowed = True  # fail open on infra fault; consume_token itself fails closed
            if not allowed and request is not None:
                request.state.rate_limited = True
            return principal

    # No recognized credential prefix. There is no fallthrough: this API
    # accepts exactly two opaque MACHINE credential families -- scim_
    # (provisioning) and cab_ (API keys) -- plus the local-dev bypass below,
    # which is structurally inert in Lambda. A human is recognised only by
    # the boundary assertion checked at the top of this function.
    # An unknown bearer resolves to no principal, and the route's own
    # dependency raises the same structured 401 it always did. Nothing is
    # raised HERE: this middleware sits outside ExceptionMiddleware, so a raise
    # would be a bare 500 (see PrincipalMiddleware's docstring).
    if request is None:
        return None
    bypass = local_dev_principal(request.headers)
    if bypass is None:
        return None
    return ApiPrincipal(
        actor=bypass.email,
        actor_type=bypass.actor_type,
        email=bypass.email,
        scopes=OAUTH_BASE_SCOPES | ({ADMIN_SCOPE} | FIRST_PARTY_ADMIN_SCOPES if bypass.is_admin else set()),
        is_admin=bypass.is_admin,
        session_id="local-dev",
        first_party=True,
    )


class PrincipalMiddleware(BaseHTTPMiddleware):
    """Publish the caller (key or human) on the ``ApiPrincipal`` ContextVar
    for the duration of one request.

    Authentication failures are still never *raised* from here -- an
    unresolvable credential leaves the ContextVar at its default ``None`` and
    ``call_next`` runs, so ``GET /v1/health`` and ``/docs`` stay reachable with
    no Authorization header and every ordinary error stays on the existing,
    tested ``ApiError`` -> structured-401/403 path driven by the route's own
    dependencies (``CurrentPrincipal``/``AdminPrincipal``/``require_scope``).
    Raising from ``dispatch`` would bypass ``install_exception_handlers`` and
    surface as a bare 500 -- ``_CorrelationIdApp`` places user middleware inside
    ``ServerErrorMiddleware`` but outside ``ExceptionMiddleware``.

    The ONE rejection that must happen here is the SCIM path binding
    (``src.api.scim.auth.enforce_path_binding``): it cannot be delegated to a
    dependency, because several /v1 read routes gate on ``CurrentPrincipal``
    alone and a scope-less SCIM principal would satisfy them. So the guard runs
    for every request -- and, precisely because of the 500 problem above, its
    ``ApiError`` is caught here and converted into a Response rather than
    re-raised: a SCIM-shaped body on a ``/scim/*`` path (JumpCloud can only
    parse that), and ``src.api.errors``' own ``{code, message, request_id}``
    envelope everywhere else.

    It also publishes ``src.core.audit.current_session_id`` for the duration of
    the request, so every audit row emitted anywhere below -- including from
    ``src/core/`` functions that have no idea an HTTP request exists -- carries
    the OAuth session family that drove it (2026-08-14 spec section 4, closing
    the ledgered gap from the MCP OAuth phase).
    """

    async def dispatch(self, request, call_next):
        # The assertion binds the exact body digest, so the body must be read
        # HERE -- authenticate_request is sync and cannot await it. Starlette
        # caches the body on the request, so reading it in the middleware does
        # not consume it: downstream handlers still get the same bytes
        # (verified against this Starlette version before relying on it).
        try:
            request.state.raw_body = await request.body()
        except Exception:
            # A client that disconnects mid-body must not become a bare 500
            # from outside ExceptionMiddleware. No body means no digest match,
            # which fails closed at verification.
            request.state.raw_body = b""

        principal = authenticate_request(request.headers.get("Authorization"), request)
        # Both ContextVars are set BEFORE the guard runs and reset in `finally`
        # whichever way the guard goes, so neither a rejected SCIM principal nor
        # an OAuth session id can leak into whatever request reuses this
        # thread/task next.
        token = current_principal.set(principal)
        session_token = current_session_id.set(getattr(principal, "session_id", "") or "")
        try:
            try:
                enforce_path_binding(principal, request.url.path)
            except ApiError as error:
                return self._binding_rejection(request, error)
            # SCIM routes never depend on require_principal (the dependency
            # that converts request.state.rate_limited into a 429 for /v1),
            # so the exhausted-bucket rejection must happen here, SCIM-shaped.
            if getattr(principal, "actor_type", "") == "scim" and getattr(request.state, "rate_limited", False):
                return scim_error_response(429, "Too many requests")
            return await call_next(request)
        finally:
            current_session_id.reset(session_token)
            current_principal.reset(token)

    @staticmethod
    def _binding_rejection(request, error: ApiError):
        """Render a path-binding ``ApiError`` without raising it.

        ``error.status`` -- ``ApiError`` has no ``status_code`` attribute.
        """
        if is_scim_path(request.url.path):
            return scim_error_response(error.status, error.message)
        return JSONResponse(
            status_code=error.status,
            content=error_body(
                error.code,
                error.message,
                getattr(request.state, "request_id", "unknown"),
            ),
        )
