"""The OAuth flow, served by the trusted boundary and by nothing else.

Design section 4 point 2: "Web identity must be established by independently
validating the existing JumpCloud OIDC flow in this boundary... A
session/token minted by a compromised general API cannot alone be accepted.
Keep identity/session signing authority outside that API."

WHY THE ROUTER MOVED RATHER THAN BEING GATED. The general API previously
held everything needed to *be* any human: the JumpCloud client secret (so it
could complete a login as anyone) and write access to the OAuth token table
(so it could write a session row naming anyone and then authenticate against
it). Neither can be fixed by a check inside that process -- a check the
compromised process runs is a check the compromised process can skip.

So ``src/api/app.py`` no longer includes this router AT ALL. Not behind a
flag, not behind a runtime gate: a gate is a fallback, and a fallback is the
thing this task exists to remove. The general API cannot serve ``/oauth/*``
because the code is not mounted there, and its IAM no longer reaches the
broker secret or the token table because nothing in it needs to. Both halves
are pinned by tests -- ``tests/security/test_oauth_boundary.py`` asserts the
absence structurally, not merely that a request 404s.

WHAT IS *NOT* DUPLICATED HERE. The router itself, the JumpCloud ID-token
verification, the JWKS/algorithm policy, the PKCE rules, the redirect
validation and the token store are all the EXISTING modules, imported
unchanged. That is deliberate and the brief requires it: a second algorithm
policy is how these get weakened. Only the *process* that runs them moved.

TOKEN RESPONSES GO STRAIGHT TO THE BROWSER. This app is served directly by
API Gateway through its own Mangum adapter, so ``/oauth/token``'s response
never passes through a general handler. There is no relay to compromise.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

logger = logging.getLogger(__name__)

#: Paths this boundary serves itself and never forwards.
OAUTH_PATH_PREFIX = "/oauth/"


def create_oauth_app() -> FastAPI:
    """The boundary's OAuth app: the existing router, in a trusted process."""
    from src.api.errors import install_exception_handlers
    from src.api.routers import oauth
    from src.api.spa_origins import spa_origins

    app = FastAPI(
        title="Cloud Access OAuth Boundary",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    # The SAME origin source the general app uses, not a copy of the list.
    # The console POSTs cross-origin to /oauth/token and /oauth/revoke, so a
    # divergence here does not degrade the console -- it makes signing in
    # impossible.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=spa_origins(),
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["authorization", "content-type", "x-request-id"],
        max_age=300,
    )

    install_exception_handlers(app)
    app.include_router(oauth.router)
    return app


def is_oauth_path(path: str) -> bool:
    """Whether this request is one the boundary serves itself.

    Prefix-matched on the NORMALIZED path so ``/oauth/token`` and a
    percent-encoded spelling of it route identically -- otherwise an encoded
    path would slip past this test and be forwarded to a general handler that
    no longer has a route for it.
    """
    from src.security.web_ingress import normalize_route

    normalized = normalize_route(path if isinstance(path, str) else "")
    return normalized == OAUTH_PATH_PREFIX.rstrip("/") or normalized.startswith(OAUTH_PATH_PREFIX)


def invalidate_pre_cutover_sessions(*, dry_run: bool = True) -> dict:
    """Revoke every first-party human token family minted before the cutover.

    WHY THIS EXISTS. Before the cutover the general API held the token table
    and saw every human bearer on every request. Any token issued in that
    era may already have been exposed to a process that is no longer trusted
    with it, so the brief requires those families be invalidated and the
    humans made to reauthenticate before the new routing is trusted.

    WHY IT DEFAULTS TO ``dry_run=True``. Running this signs out every live
    console user. It is a CUTOVER STEP with a runbook (see the task report),
    deliberately not something a stray import or a test can perform. The
    caller must pass ``dry_run=False`` explicitly and in a maintenance
    window, after the routes have been migrated -- migrate, then deny old
    sessions, then mint new ones, in that order, or a session minted between
    the migration and the denial is invalidated the moment it is issued.

    Returns a summary either way, so the dry run reports exactly what the
    real run would revoke.
    """
    from src.api.oauth.store import revoke_session
    from src.core.oauth_store import list_oauth_token_records

    # Session families, not individual tokens: revoking an access token alone
    # leaves the refresh token able to mint a replacement, which is not
    # invalidation. ``revoke_session`` kills the whole family.
    families: list[str] = []
    for record in list_oauth_token_records():
        if record.get("revoked"):
            continue
        # FIRST-PARTY human families only. A third-party MCP client's token
        # was never handled by the console path this cutover is about, and
        # signing those out would break automation for no security gain.
        if not record.get("first_party"):
            continue
        session_id = record.get("session_id")
        if isinstance(session_id, str) and session_id and session_id not in families:
            families.append(session_id)

    revoked = 0
    if not dry_run:
        for session_id in families:
            revoked += revoke_session(session_id)

    logger.warning(
        "pre-cutover session invalidation dry_run=%s families=%d tokens_revoked=%d",
        dry_run,
        len(families),
        revoked,
    )
    return {"dry_run": dry_run, "families": len(families), "tokens_revoked": revoked}
