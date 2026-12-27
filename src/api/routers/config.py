"""Admin config endpoints. Currently just the global auto-approve toggle.

**Why the write goes through ``src.core.config.set_auto_approve_enabled``, not
``src.services.dynamo.set_config_value`` directly.** ``set_config_value`` is on
``tests/api/test_api_layering.py``'s ``FORBIDDEN_DYNAMO_WRITERS`` list -- every
mutation of DynamoDB from ``src/api/`` must go through a named core delegate,
the same shape Task 7's ``src/core/api_keys.py`` already uses for the API-key
writers. ``src.core.config`` is on that guard's ``ALLOWED_MODULE_PREFIXES``.

**Why the write is a native bool, not a JSON string.** Both existing readers
(``handlers/actions.py`` and ``services/submission_delivery.py``) already
delegate to ``src.core.config.auto_approve_enabled``, which type-discriminates
its result rather than reading it as a bare truthy value, so today's two named
call sites do not themselves misread a stored ``"false"`` string as enabled.
The native bool is still the contract this write must hold, for two
reasons that do not depend on those two call sites' current implementation:
(1) it is what keeps this config item's stored type consistent for any future
or third-party reader that treats the value truthily, which is the failure
mode this whole task guards against, and (2) it is what
``set_config_value`` naturally produces when given a real ``bool`` with no
JSON encoding in between -- see ``set_auto_approve_enabled``'s own docstring
(``src/core/config.py``) for how that write avoids ever JSON-encoding it.

**Authorization.** ``GET`` requires any authenticated principal (picker/status
data, no secrets). ``PUT`` requires admin -- human admin OR an
``approvals:write``-scoped key (``ApiPrincipal.is_admin`` is True for either,
see ``src/api/principal.py::principal_from_key_record``). ``require_scope``
alone is NOT sufficient for the admin gate: it unconditionally passes any
human (``actor_type == "user"``), admin or not, by design (see its own
docstring) -- so ``_require_admin_actor`` below does the actual admin check,
exactly like ``admin_actions.py``/``api_keys.py`` build their own local
dependency on top of ``Depends(require_principal)`` rather than relying on
``AdminPrincipal`` alone. ``require_scope("approvals:write")`` is layered on
top purely so this route matches the declared shape in
``src/api/scopes.py::ROUTE_SCOPES`` (which some other test enumerates), and so
an ``approvals:write``-scoped key is admitted the same way ``POST
/v1/requests/{id}/approve`` admits one.

**Audit fires even when the value does not change.** An admin explicitly
asserting "auto-approve is ON" is a fact worth recording on its own, not only
a transition.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from src.api.audit_identity import audit_identity
from src.api.auth import Principal, require_principal
from src.api.errors import ApiError
from src.api.principal import require_agent_context_allowed
from src.api.scopes import require_scope

# BLOCKER 1 (WRITE SIDE): ``set_auto_approve_enabled`` AND ``emit`` ARE NO
# LONGER IMPORTED HERE. The toggle is authored through the trusted boundary
# (src/security/admin_workflows.py), which writes the PROTECTED document and
# then projects this public row; the audit row moved with it. Keeping a live
# import of the writer in a Lambda that loses the grant at stage 2 of the
# cutover would be an invitation for the next handler added here to call it
# and reintroduce the divergence silently.
# test_this_router_no_longer_IMPORTS_the_public_config_writer pins the absence.
from src.core.config import auto_approve_enabled
from src.core.errors import NotAuthorized

router = APIRouter(tags=["config"])


class AutoApproveResponse(BaseModel):
    auto_approve: bool


class AutoApproveUpdate(BaseModel):
    enabled: bool


def _current_auto_approve() -> bool:
    """Missing config item -> False, never a 500 -- ``auto_approve_enabled``
    already fails closed on a missing item and on any read exception."""
    return auto_approve_enabled()


_CONFIG_ADMIN_ACTOR_TYPES = ("oauth_user", "api_key")


def _require_admin_actor(principal: Principal = Depends(require_principal)) -> Principal:
    """Admin only. ``require_principal`` alone accepts any authenticated
    caller; this is the layer that turns a non-admin human OR a
    non-``approvals:write`` key into a 403 rather than a 200.

    ``actor_type`` is checked FIRST and unconditionally, before ``is_admin``:
    an OAuth admin's ``is_admin`` is also True (computed live from the same
    admin allowlist a human's JWT is checked against), so an ``is_admin``-only
    check would let it through -- see ``_CONFIG_ADMIN_ACTOR_TYPES`` above. A
    non-first-party ``oauth_user`` (a DCR/MCP client) is rejected next, before
    ``is_admin``, for the same reason.
    """
    if principal.actor_type not in _CONFIG_ADMIN_ACTOR_TYPES:
        raise NotAuthorized("This credential type cannot change platform configuration")
    if principal.actor_type == "oauth_user" and not principal.first_party:
        raise NotAuthorized("This credential type cannot change platform configuration")
    require_agent_context_allowed(principal.agent_context)
    if not principal.is_admin:
        raise NotAuthorized("Administrator privileges are required")
    return principal


# Re-exported so existing call sites/tests (e.g. tests/api/test_config_routes.py)
# that import ``_audit_identity`` from this module keep working unchanged --
# the real implementation now lives in src/api/audit_identity.py, shared with
# write_requests.py and admin_actions.py rather than copy-pasted a third and
# fourth time. See that module's docstring for the full rationale.
_audit_identity = audit_identity


@router.get(
    "/v1/config/auto-approve",
    response_model=AutoApproveResponse,
    summary="Read the global auto-approve toggle",
)
def read_auto_approve(_principal: Principal = Depends(require_principal)) -> AutoApproveResponse:
    return AutoApproveResponse(auto_approve=_current_auto_approve())


@router.put(
    "/v1/config/auto-approve",
    response_model=AutoApproveResponse,
    summary="Flip the global auto-approve toggle",
    dependencies=[Depends(require_scope("approvals:write"))],
)
def update_auto_approve(
    body: AutoApproveUpdate,
    principal: Principal = Depends(_require_admin_actor),
) -> AutoApproveResponse:
    # BLOCKER 1 (WRITE SIDE): THIS HANDLER NO LONGER FLIPS THE TOGGLE.
    #
    # ``auto_approve`` removes the human approval rung entirely, and the
    # GitHub authority reads it from PROTECTED storage that only the trusted
    # boundary may write. The boundary intercepts PUT /v1/config/auto-approve
    # above this Lambda (src/security/admin_workflows.py), so in normal
    # operation this body is unreachable -- the console never gets here.
    #
    # IT REFUSES EXPLICITLY RATHER THAN BEING LEFT AS DEAD CODE, which is why
    # the route is kept. ONE caller can still arrive: the general API's DEFAULT
    # ENDPOINT, which is directly invocable and therefore bypasses the boundary
    # entirely.
    #
    # AN ADMIN API KEY IS NO LONGER SUCH A CALLER, and the comment that said it
    # was has been corrected rather than deleted, because the correction is the
    # point. That claim described the state the owner rejected: an admin key
    # met this 409 and lost the ability to flip the toggle at all. The boundary
    # now AUTHENTICATES a cab_ key on this route and serves it
    # (src/security/web_ingress.py::authenticate_api_key), authorized on the
    # config:write scope. A key lacking the scope is refused 403 THERE, by the
    # same guard a non-admin human meets -- not 409 here.
    #
    # SO THIS 409 IS ABOUT THE ENDPOINT, NOT ABOUT THE CALLER. Reaching it means
    # the request went round the boundary, and after the stage-2 IAM revocation
    # this Lambda cannot write the row at all -- the alternative would be an
    # opaque AccessDenied 500.
    #
    # THE READ ABOVE IS UNCHANGED and still served here, deliberately: GET is
    # not intercepted, and the public row is current because the boundary
    # projects it.
    raise ApiError(
        "authoring_moved",
        "The global auto-approve toggle is set through the trusted boundary, "
        "not through this endpoint, which is reachable only by bypassing it.",
        409,
    )
