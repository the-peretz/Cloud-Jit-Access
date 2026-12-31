"""SCIM provisioning, served by the trusted boundary and by nothing else.

Design section 4 point 4 requires that identity inputs be protected: "a
read-only authority consuming public-writable policy would still be
bypassable." The DIRECTORY is such an input, and the most direct one there is.
Eligibility resolves through ``core.policies``, which reads the SCIM user row
and its ``group_ids``; anything that can write those rows can make any person
a member of any group, and every downstream policy decision then agrees with
it. No check inside the general API can fix that -- a check the compromised
process runs is a check the compromised process can skip.

SAME MOVE AS TASK 7's OAuth ROUTER, for the same reason and by the same
mechanism. The general API previously held write access to the SCIM tables AND
the SCIM token table, either of which alone is a complete directory forgery:
write the user rows directly, or mint a provisioning token and drive the real
routers with it. So ``src/api/app.py`` no longer mounts these routers at all --
not behind a flag, not behind a runtime gate, because a gate is a fallback and
a fallback is the thing this task removes.

WHAT IS *NOT* DUPLICATED HERE. The routers, the RFC 7644 resource semantics,
the PATCH operation parser, the store's fail-closed write ordering, the wire
log and the token verification are all the EXISTING modules, imported
unchanged. A second implementation of SCIM's semantics is how the two drift
until one of them is wrong. Only the PROCESS running them moved.

TOKENS ARE PROTECTED BY IAM, NOT BY A COPIED DIGEST. A SCIM bearer is
``scim_<token_id>_<secret>`` verified against a per-token salt and hash by
``src.api.scim.tokens.authenticate_scim_token``. That function is called here,
unchanged. Copying a differently-shaped digest into the policy-authority table
would have meant re-issuing the token the IdP already holds -- a provisioning
outage dressed as a hardening.

TO BE PRECISE ABOUT WHAT IS AND IS NOT TRUE TODAY: this process has now been
GRANTED the SCIM table access it needs, but the general API has not yet had
its own grants REMOVED -- ``scim_admin.router`` still lives there and still
mints and revokes tokens. So the current guarantee is that the provisioning
ROUTES run only here; exclusivity of the underlying capability arrives with
the deferred IAM commit (task-8-report.md section 10).

DEPROVISIONING MUST KEEP WORKING, and it has TWO HALVES that fail
independently. ``PATCH active=false`` flips one attribute ``core.policies``
reads on the eligibility path, which stops NEW access; separately, the routers
enqueue ``process_scim_deprovision``, which tears down ALREADY-ISSUED cloud
grants, OAuth tokens, token families and agent-session grants. The second half
is the one a departing employee notices, and it is the one this move nearly
broke: the routers came here, ``REVOKE_LAMBDA_NAME`` and the invoke grant did
not, ``enqueue_scim_deprovision`` raised, and the routers swallowed it BY
DESIGN so the IdP still saw its 200. Both halves are now wired and pinned in
``tests/terraform``.

MOVING THE PROCESS IS NOT A NO-OP, and an earlier version of this docstring
claimed it was. Everything those routers reach -- the revoke Lambda, the audit
log, the SCIM tables -- has to be reachable FROM HERE, in IAM and in the
environment, or it fails in whatever way that dependency happens to fail. Three
of them failed silently. ``tests/api/scim/test_deprovision_integration.py``
(28 tests, Task 13) passes unchanged and proves the LOGIC survived the move; it
cannot prove the infrastructure did, because moto authorizes everything.
"""

from __future__ import annotations

import logging

from src.security.log_token_guard import ALARM_TOKEN_EXTRA

logger = logging.getLogger(__name__)

#: Anchored, with the trailing slash: "/scimulator/..." must not match, and
#: bare "/scim" is not a resource path. The same constant
#: ``src/api/scim/auth.py`` uses, imported there rather than re-spelled.
SCIM_PATH_PREFIX = "/scim/"

#: Logged once per AUTHENTICATED SCIM request without token or user
#: identifiers. The staged ``scim_liveness`` alarm in alarms.tf counts it; the filter
#: pattern is pinned to this string by tests/terraform/test_scim_liveness_alarm.py.
SCIM_REQUEST_AUTHENTICATED_EVENT = "cloud_access.scim.request_authenticated"


def create_scim_app():
    """The boundary's SCIM app: the existing routers, in a trusted process."""
    from fastapi import FastAPI

    from src.api.errors import install_exception_handlers
    from src.api.scim.errors import install_scim_exception_handlers
    from src.api.scim.routers import discovery as scim_discovery
    from src.api.scim.routers import groups as scim_groups
    from src.api.scim.routers import users as scim_users

    app = FastAPI(
        title="Cloud Access SCIM Boundary",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    # NO CORS, deliberately, unlike the OAuth app. SCIM is a server-to-server
    # protocol driven by JumpCloud; no browser calls it, so an Access-Control
    # header here would only advertise the surface to one.
    install_exception_handlers(app)

    # The authentication middleware, before the routers see anything.
    app.middleware("http")(_scim_request)

    app.state.offboard_api_keys = offboard_api_keys

    app.include_router(scim_discovery.router)
    app.include_router(scim_users.router)
    app.include_router(scim_groups.router)

    # AFTER install_exception_handlers, exactly as in src/api/app.py: this
    # deliberately REPLACES the ApiError handler with one that reshapes the
    # body to an RFC 7644 Error document. Registered the other way round, the
    # /v1 handler wins and JumpCloud receives an envelope it cannot parse.
    install_scim_exception_handlers(app)
    return app


async def _scim_request(request, call_next):
    """Keep unexpected errors out of the generic API and adapter traceback logs."""
    from fastapi.responses import JSONResponse

    from src.api.errors import error_body
    from src.api.scim.wirelog import log_scim_outcome

    try:
        response = await _authenticate_scim_request(request, call_next)
    except Exception:
        # Preserve the general API's unhandled-error response shape.
        response = JSONResponse(
            status_code=500,
            content=error_body(
                "internal_error", "Internal server error", getattr(request.state, "request_id", "unknown")
            ),
        )
    template = getattr(request.scope.get("route"), "path", "")
    log_scim_outcome(request.method, template, response.status_code)
    return response


def offboard_api_keys(email: str | None, *, reason: str, **period) -> list[str]:
    """Revoke the API keys of a SCIM user who was just deactivated or deleted.

    Dark behind ``api_keys.revoke_on_offboarding``: off (or killed) returns
    ``[]`` without touching key storage. Covers keys the user owns and keys the
    user created, whoever owns them. ``period`` (``covers``, ``unclear``)
    applies to an earlier address: see ``revoke_keys_for_owner``.
    """
    from src.core.flags import is_enabled
    from src.security.api_key_authority import revoke_keys_for_owner

    if not is_enabled("api_keys.revoke_on_offboarding"):
        return []
    return revoke_keys_for_owner(email, reason=reason, **period)


async def _authenticate_scim_request(request, call_next):
    """Authenticate the ORIGINAL bearer, here, against the protected table.

    THE POINT OF THE WHOLE MODULE IS IN THIS FUNCTION. The credential is
    verified by the process that will act on it, from the bytes the IdP sent,
    against a table no other role can read. Nothing downstream is asked to
    trust a claim made by an upstream caller -- which is what the brief means
    by "validating the ORIGINAL credential and action; a downstream caller's
    claim is not sufficient".

    The principal is published on the ContextVar the routers already use, so
    ``require_scim_principal`` re-reads and re-asserts it exactly as it does in
    the general API. That dependency fails closed when the ContextVar is
    empty, which is what makes a routing mistake here a 401 rather than an
    anonymous provisioning call.
    """
    from src.api import auth as api_auth
    from src.api.principal import current_principal
    from src.api.scim.auth import principal_from_scim_token_record

    token = None
    header = request.headers.get("authorization")
    if isinstance(header, str) and header.lower().startswith("bearer "):
        token = header[len("bearer ") :].strip()

    # Resolved through ``src.api.auth`` rather than imported directly from
    # ``src.api.scim.tokens``, and looked up at CALL time rather than bound at
    # import. That module is where the general API already reads this function,
    # so there is ONE seam for the whole system instead of two bindings of the
    # same name that a change (or a test stub) could move independently -- the
    # "patched one import path while the code binds another" failure this
    # feature has already been bitten by.
    record = api_auth.authenticate_scim_token(token) if token else None
    principal = principal_from_scim_token_record(record) if record else None
    if record is not None:
        # Only a verified token counts: a revoked or forged one must leave the
        # liveness alarm free to fire.
        # Keep the deployed metric filter's exact prefix without disclosing token IDs.
        logger.info("%s token_id=[redacted]", SCIM_REQUEST_AUTHENTICATED_EVENT, extra=ALARM_TOKEN_EXTRA)
        try:
            from datetime import datetime, timezone

            from src.core import scim_tokens

            scim_tokens.touch_scim_token_record_last_used(
                record["token_id"], last_used=record.get("last_used"), now=datetime.now(timezone.utc)
            )
        except Exception as error:
            # Usage tracking is best effort: it must never refuse or slow a SCIM request.
            logger.warning("scim token usage update unavailable (exception_class=%s)", type(error).__name__)

    # Set unconditionally -- including to None -- so a principal left behind
    # by a previous request in the same worker cannot authenticate this one.
    reset = current_principal.set(principal)
    try:
        return await call_next(request)
    finally:
        current_principal.reset(reset)


def is_scim_path(path) -> bool:
    """Whether this request is one the boundary serves itself.

    Prefix-matched on the NORMALIZED path, for the reason ``is_oauth_path``
    gives: a percent-encoded spelling would otherwise slip past this test and
    be forwarded to a general handler that no longer has a route for it --
    turning a provisioning call into a 404 instead of a 200.
    """
    from src.security.web_ingress import normalize_route

    if not isinstance(path, str):
        return False
    normalized = normalize_route(path)
    return normalized == SCIM_PATH_PREFIX.rstrip("/") or normalized.startswith(SCIM_PATH_PREFIX)
