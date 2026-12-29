"""Per-route scope enforcement. Default-deny: no declaration means unreachable.

**Additive, not a replacement.** Every existing auth-protected route keeps its
existing guard (``CurrentPrincipal``/``AdminPrincipal`` -> ``require_principal``/
``require_admin`` in ``src/api/auth.py``). ``require_scope`` exists so a *key*
or *OAuth* principal (``ApiPrincipal.actor_type`` in ``_SCOPE_CHECKED_ACTOR_TYPES``
-- ``"api_key"`` or ``"oauth_user"``, carried on the ``current_principal``
ContextVar by ``PrincipalMiddleware``) can be gated to exactly the scopes it
holds. So this dependency:

* denies outright (401) when no principal was resolved at all (default-deny);
* contains an ``actor_type == "user"`` bypass that is now PRODUCTION-UNREACHABLE
  (see the dependency body below) -- retained only because a test double could
  still construct a ``Principal`` of that shape, and default-deny must not
  silently change behavior for such a fixture;
* for a key or OAuth caller (``actor_type`` in ``_SCOPE_CHECKED_ACTOR_TYPES``)
  requires ``has_scope(scope)``, else 403.

Since the 2026-08-14 JWT deletion, nothing in the shipped code produces
``actor_type == "user"`` any more -- a human is now an ``oauth_user`` token
(the terraform-seeded console client, or the local-dev bypass, which produces
the identical shape). ``"user"`` stays out of ``_SCOPE_CHECKED_ACTOR_TYPES``
so that if it were ever reintroduced by a future change, it would keep the
same fail-open bypass this module has always given it, rather than silently
starting to enforce scopes against a principal type nothing here was ever
tested to gate.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends

from src.api.auth import Principal, ensure_admin, require_principal
from src.api.errors import ApiError
from src.api.principal import get_principal
from src.security.console_permissions import role_allows

# The audited route -> required-scope map. `tests/api/test_scope_matrix.py` fails the
# build if a mutating /v1 route is absent here AND from
# src.security.console_permissions.ROUTE_PERMISSIONS (console-role routes), so adding a
# route forces a decision.
# POST /v1/api-keys, DELETE /v1/api-keys/{key_id} and PUT /v1/config/auto-approve are
# declared now even though their routers land in Tasks 7-8 (forward declaration is
# safe: the default-deny test only requires declared routes to be a SUPERSET of the
# real ones).
ROUTE_SCOPES: dict[str, str] = {
    "POST /v1/requests": "requests:create",
    "POST /v1/requests/{request_id}/approve": "approvals:write",
    "POST /v1/requests/{request_id}/deny": "approvals:write",
    "POST /v1/grants/{request_id}/revoke": "approvals:write",
    "POST /v1/api-keys": "approvals:write",
    "DELETE /v1/api-keys/{key_id}": "approvals:write",
    "PUT /v1/config/auto-approve": "approvals:write",
    # Task 6: PUT /v1/rules replaces the three per-row policy mutations and
    # the policy-default posture toggle with one whole-document conditional
    # write. Same scope as its predecessors.
    #
    # AN approvals:write KEY NO LONGER DRIVES THIS ROUTE ON ITS OWN, and the
    # sentence that said it could has been removed rather than softened.
    # Authoring is served by the trusted boundary and gated by
    # src/security/admin_gate.py::require_admin, which requires an api_key to
    # hold config:write EXPLICITLY -- precisely so a key issued to approve
    # requests cannot rewrite the policy those approvals are judged against.
    # The declaration here remains approvals:write because ROUTE_SCOPES exists
    # to satisfy the default-deny matrix for the route as the general API
    # declares it; holding it is necessary and, for authoring, not sufficient -- it is AdminPrincipal-gated plus
    # src/api/routers/rules.py::_require_rules_admin_actor, nothing more.
    #
    # The SCIM-token mutations and manual account sync are declared in
    # src.security.console_permissions.ROUTE_PERMISSIONS, not here: a console
    # role holder never carries an approvals:write key scope, and console:*
    # scopes must never become members of this map. They stay human-only (an
    # api_key is refused by the credential rule in scim_admin.py /
    # account_sync.py) and are pinned by
    # tests/api/test_scim_admin_router.py::TestScimTokenRoutesAreHumanOnly.
    "PUT /v1/rules": "approvals:write",
    # Task 10 (approval workflows): admin CRUD + reorder over /v1/workflows.
    # AdminPrincipal-gated like policies above, plus the narrower
    # _require_workflow_admin_actor actor gate declared in
    # src/api/routers/workflows.py (Ruling 22) -- holding this scope is
    # necessary but not sufficient for a non-first-party oauth_user.
    "POST /v1/workflows": "approvals:write",
    "PUT /v1/workflows/{workflow_id}": "approvals:write",
    "DELETE /v1/workflows/{workflow_id}": "approvals:write",
    "PUT /v1/workflows/order": "approvals:write",
    # AWS sandbox leases (Plan 2 Task 7). Necessary but not sufficient: both routes also require a
    # signed-in first-party human via src/api/routers/sandbox.py::_require_sandbox_human, and both are
    # in HUMAN_ONLY_ROUTES below.
    "POST /v1/sandbox/leases": "requests:create",
    "POST /v1/sandbox/leases/{lease_id}/extend": "requests:create",
}

# NECESSARY BUT NOT SUFFICIENT. ROUTE_SCOPES above lists "approvals:write" for
# these two key-management routes because SOME scope must be declared for the
# default-deny matrix -- but holding that scope must never be enough to reach
# them. Key management is human-admin-only, full stop: an api_key principal
# must be rejected outright, regardless of what scopes it carries. Without
# this, an approvals:write-scoped key could mint itself a fresh, differently
# -scoped key (or revoke the very key an admin is trying to use to shut it
# down) -- a privilege-containment break, not merely a missing feature.
#
# Task 7 implements POST /v1/api-keys and DELETE /v1/api-keys/{key_id}; those
# routes MUST additionally check `actor_type != "api_key"` (e.g. via
# AdminPrincipal, which already only accepts a human/JWT-derived admin -- see
# auth.py::require_admin -- PLUS an explicit rejection of an api_key
# Principal, since require_admin alone would accept an approvals:write key
# exactly as it accepts a human admin today). test_scope_matrix.py pins
# HUMAN_ONLY_ROUTES as a non-empty subset of ROUTE_SCOPES so the two
# declarations cannot silently drift apart.
HUMAN_ONLY_ROUTES: frozenset[str] = frozenset(
    {
        "POST /v1/api-keys",
        "DELETE /v1/api-keys/{key_id}",
        # A sandbox is requested by a signed-in person only (C3, ruling 18).
        "POST /v1/sandbox/leases",
        "POST /v1/sandbox/leases/{lease_id}/extend",
    }
)

_SCOPE_CHECKED_ACTOR_TYPES = ("api_key", "oauth_user")


def require_scope(scope: str):
    """FastAPI dependency factory: demand a principal holding ``scope``.

    Layered deliberately on ``Depends(require_principal)`` -- the SAME
    dependency ``CurrentPrincipal``/``AdminPrincipal`` already use -- rather
    than reading the ContextVar alone for the identity/401 check:

    * ``require_principal`` raises the existing structured 401 for no/bad
      credentials, so this dependency inherits that behavior for free instead
      of re-implementing "no principal -> 401".
    * It is FastAPI's own ``dependency_overrides`` seam, so
      ``tests/api/conftest.py::make_client`` -- which every existing router
      test uses -- keeps working unchanged for the human/JWT cases.

    A principal with ``actor_type == "user"`` always passes here unconditionally
    -- but since the 2026-08-14 JWT deletion this branch is PRODUCTION-UNREACHABLE:
    nothing in the shipped code produces that actor_type any more (a human is
    now an ``oauth_user`` token). The branch is kept rather than removed
    because a test double could still construct a ``Principal`` of that shape,
    and removing it would silently start enforcing scopes against a principal
    type this module was never exercised against.

    A key or OAuth principal (``actor_type`` in ``_SCOPE_CHECKED_ACTOR_TYPES``)
    is checked against the ``ApiPrincipal`` ContextVar -- populated ONLY by the
    real ``PrincipalMiddleware`` from a verified ``cab_...``/``mat_...``
    credential -- and MUST hold ``scope``, full stop. There is deliberately no
    fallback here: a ``Principal`` of one of these types reaching this
    dependency with an empty (or mismatched) ContextVar is not a real,
    weaker-but-valid caller to be waved through -- in the shipped code the ONLY
    way ``require_principal`` ever returns such a ``Principal`` is via
    ``auth.py::_principal_from_api_key_context``, which requires the
    ContextVar to already hold a matching ``ApiPrincipal`` of the same type. So
    an empty ContextVar at this point can only mean a test double stood up such
    a ``Principal`` without going through the real key/middleware path --
    correctly a 403, not a pass: default-deny does not get relaxed for a
    fixture's convenience.
    """

    def dependency(principal: Principal = Depends(require_principal)) -> None:
        if principal.actor_type not in _SCOPE_CHECKED_ACTOR_TYPES:
            return
        ctx = get_principal()
        if ctx is None or ctx.actor_type != principal.actor_type or not ctx.has_scope(scope):
            raise ApiError("not_authorized", f"This credential is missing the '{scope}' scope", 403)

    return dependency


@dataclass(frozen=True)
class Approver:
    principal: Principal
    #: True when a console role, not admin power, admitted the caller.
    via_role: bool


def require_approver(route_key: str):
    """Dependency for approve, deny and revoke: a ``requests: edit`` console role, or today's two checks.

    Everyone the role does not admit is judged as before, in the same order: the ``approvals:write``
    scope, then the admin rule. ``role_allows`` is false for admins, API keys, MCP and agents.
    """
    check_scope = require_scope("approvals:write")

    def dependency(principal: Principal = Depends(require_principal)) -> Approver:
        if role_allows(principal, route_key):
            return Approver(principal, via_role=True)
        check_scope(principal)
        return Approver(ensure_admin(principal), via_role=False)

    return dependency
