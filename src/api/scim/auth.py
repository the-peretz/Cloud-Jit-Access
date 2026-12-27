"""Binding a credential to a path space.

The rule (spec section 3): a SCIM token is authorized on ``/scim/*`` and nowhere
else, and a ``/v1`` API key or a human JWT is never a provisioning credential.

Why this is a PATH guard and not a scope. Phase 5's ``require_scope`` is
additive -- it grants a route to a principal holding a named scope -- but several
/v1 routes are open to any authenticated caller (``src/api/routers/accounts.py``
gates on ``CurrentPrincipal``, deliberately, so non-admin requesters can load the
pickers). A SCIM principal carries no scopes, so a scope-only expression of the
rule would still let it read ``GET /v1/accounts``. The binding therefore has to be
stated over the request PATH, in one place, for every principal type -- which is
what ``enforce_path_binding`` is.

Both directions raise, and they raise DIFFERENT statuses on purpose: a wrong
credential presented to ``/scim/*`` is an authentication failure (401 -- the IdP
should re-check its bearer token), while a SCIM token reaching ``/v1`` is an
authenticated principal doing something it may never do (403).
"""

from __future__ import annotations

import logging

from fastapi import Request

from src.api.errors import ApiError
from src.api.principal import ApiPrincipal, get_principal, require_not_agent

logger = logging.getLogger(__name__)

#: Anchored, and with the trailing slash: "/scimulator/..." must not match, and
#: bare "/scim" is not a resource path.
SCIM_PATH_PREFIX = "/scim/"

SCIM_ACTOR_TYPE = "scim"
_SCIM_ACTOR_PREFIX = "scim-"

# One opaque message, exactly like src/api/auth.py: a caller learns THAT it
# failed, never WHY (no credential-type enumeration oracle).
_UNAUTHORIZED_MESSAGE = "Authentication failed"
_FORBIDDEN_MESSAGE = "This credential is not authorized for this API"


def is_scim_path(path) -> bool:
    """True iff ``path`` is inside the SCIM path space.

    ``startswith`` on the anchored prefix -- NOT ``in`` -- so "/x/scim/v2/Users"
    and "/scimulator/v2/Users" are both outside it.
    """
    return isinstance(path, str) and path.startswith(SCIM_PATH_PREFIX)


def principal_from_scim_token_record(record: dict) -> ApiPrincipal:
    """Build the SCIM principal. It holds NO scopes, ever.

    ``email`` is blank because a SCIM token is not a person: nothing it can do
    is scoped to a requester identity, and giving it an email would make it
    eligible for "my access"-shaped queries by accident.
    """
    token_id = record["token_id"]
    return ApiPrincipal(
        actor=f"{_SCIM_ACTOR_PREFIX}{token_id}",
        actor_type=SCIM_ACTOR_TYPE,
        email="",
        scopes=frozenset(),
        is_admin=False,
    )


def enforce_path_binding(principal, path: str) -> None:
    """Raise unless ``principal`` is the right KIND of credential for ``path``.

    Called from the middleware for EVERY request, so the binding cannot be
    forgotten on a new route. Ordering: the /scim side is checked first and
    treats *anything* that is not a SCIM principal -- including an admin JWT and
    including ``None`` -- as a 401.
    """
    if is_scim_path(path):
        if principal is None or principal.actor_type != SCIM_ACTOR_TYPE:
            logger.info(
                "Rejected non-SCIM credential on a SCIM path (actor_type=%s)",
                getattr(principal, "actor_type", None),
            )
            raise ApiError("unauthorized", _UNAUTHORIZED_MESSAGE, 401)
        return

    if principal is not None and principal.actor_type == SCIM_ACTOR_TYPE:
        logger.info("Rejected SCIM credential outside the SCIM path space")
        raise ApiError("forbidden", _FORBIDDEN_MESSAGE, 403)


def require_scim_principal(request: Request) -> ApiPrincipal:
    """FastAPI dependency for every SCIM route.

    The middleware has already enforced the binding; this re-reads the
    ContextVar and re-asserts it, so a SCIM router mounted without the
    middleware fails closed rather than serving anonymously.

    **Agent-context refusal (2026-08-26 agent-access spec, section 9).** A
    SCIM token is never an OAuth token -- ``principal_from_scim_token_record``
    above never sets ``agent_context`` (its field default, ``False``, is the
    only value this path can produce), and ``enforce_path_binding`` above has
    already rejected any non-SCIM-actor-type principal (including any OAuth
    one, agent-marked or not) with a 401 before this dependency even runs. So
    this check is structurally unreachable today -- defense-in-depth against
    a future change to either of those two facts, not a live path, and kept
    here (rather than only at the two facts above) so this dependency states
    the guarantee explicitly for whoever reads it next.
    """
    principal = get_principal()
    enforce_path_binding(principal, request.url.path)
    require_not_agent(principal)
    return principal
