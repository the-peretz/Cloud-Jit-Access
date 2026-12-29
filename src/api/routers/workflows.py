"""Admin CRUD, reorder, for ordered auto-approve rules ("workflows").

**Route-body discipline.** Authorize, call the ``src.core.workflows`` entry
point, serialize, return -- the same discipline ``policies.py`` documents.
There is no eligibility or approval decision here: this module authors the
RULES a request is later judged against, it never applies one. In particular
it does not import ``check_eligibility``, ``validate_role_policy`` or
``evaluate`` -- all three are on
``tests/api/test_api_layering.py::FORBIDDEN_DECISION_SYMBOLS``, and
``evaluate`` specifically is the pure decision function this router's whole
job is to never reach: the boundary where a workflow is APPLIED stays
``services.submission_delivery._resolve_submission_snapshot``, outside
``src/api/``.

**Why POST reads before it writes.** ``core.workflows.put_workflow`` is an
upsert with no conflict detection of its own. A workflow has no natural key
(unlike a policy's ``(provider, permission, account_id)``), so POST instead
scans ``list_workflows()`` and refuses a case-insensitively-equal, trimmed
``name`` with 409, telling the admin to PUT. That read-then-write is
ADDRESSING, not business logic -- the same ruling ``policies.py``'s docstring
already makes for its own duplicate check.

**The actor gate (Ruling 22, resolved from source).** Neither shipped gate
transfers verbatim:

* ``policies.py::_POLICY_ADMIN_ACTOR_TYPES = ("user", "api_key")`` would lock
  the web console out -- post-JWT-deletion a first-party console admin is an
  ``oauth_user``, and Tasks 11-12 depend on the console authoring workflows.
* ``api_keys.py::_KEY_ADMIN_ACTOR_TYPES = ("oauth_user",)`` would lock admin
  API keys out, which this router must admit.

The resolved predicate: allowlist ``("oauth_user", "api_key")``; if
``actor_type == "oauth_user"`` additionally require ``principal.first_party``
(this is what refuses a DCR/MCP client -- it holds ``approvals:write`` for
approve/deny, and authoring the rules an approval is judged against is a
materially larger capability the MCP OAuth spec never grants that token);
then require ``is_admin``. Structured as an ALLOWLIST (not a denylist) so a
future actor type is denied by default, and checked in the order
actor_type -> first_party -> is_admin, mirroring
``api_keys.py::_require_human_admin``'s documented ordering discipline.

**``PUT /v1/workflows/order`` is declared BEFORE ``PUT
/v1/workflows/{workflow_id}``.** FastAPI matches routes in declaration order;
the other order would make it bind the literal path segment ``order`` as a
``workflow_id`` path parameter, and the reorder endpoint would be silently
unreachable -- not a startup error, not a test collection failure, just a 400
(unknown workflow id "order") or, worse, a genuine attempt to look up a
workflow literally named ``order``.

**Audit is emitted from here, not from ``core.workflows``.** That module is
documented PURE and I/O-free for :func:`evaluate`, which runs on every Slack
submission -- an audit row per evaluation would bury the log. The three
``workflow.*`` lifecycle rows are emitted from these routes instead, exactly
as ``policies.py`` emits its own ``policy.*`` rows. ``details`` on every row
carries the FULL rule content (``workflow_id``, ``name``, ``enabled``,
``priority``, ``conditions``, ``action``): a row that only says "a workflow
was created" cannot answer "what did it say" once the rule is edited or
deleted. Reordering emits one ``workflow.updated`` row per moved rule.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel, field_validator, model_validator

from src.api.auth import Principal, admin_or_role, require_principal
from src.api.deps import AdminPrincipal
from src.api.errors import ApiError
from src.api.scopes import require_scope
from src.core.errors import NotAuthorized
from src.core.policies import SCIM_ID_PATTERN
from src.core.workflows import (
    TRIGGER_REQUEST_CREATED,
    list_workflows,
)
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS

router = APIRouter(tags=["workflows"])

#: Principal types allowed to author workflows. Deliberately an ALLOWLIST
#: (Ruling 22): "oauth_user" is admitted only in combination with
#: first_party, checked separately in the guard below, so a future actor
#: type is denied by default rather than needing to be added to a denylist.
_WORKFLOW_ADMIN_ACTOR_TYPES = ("oauth_user", "api_key")


def _require_workflow_admin_actor(principal: Principal = Depends(require_principal)) -> None:
    """No-return guard, added to every mutating route's own ``dependencies=[...]``
    alongside ``require_scope("approvals:write")``.

    Checked in this order, unconditionally (mirrors
    ``api_keys.py::_require_human_admin``'s documented ordering):

    1. ``actor_type`` not in the allowlist -> 403, regardless of scopes.
    2. ``oauth_user`` without ``first_party`` -> 403 (a DCR/MCP client).
    3. (``is_admin`` is enforced by the ``AdminPrincipal`` body parameter
       these routes already take, so it is not re-checked here.)
    """
    if principal.actor_type not in _WORKFLOW_ADMIN_ACTOR_TYPES:
        raise NotAuthorized("This credential type cannot manage approval workflows")
    if principal.actor_type == "oauth_user" and not principal.first_party:
        raise NotAuthorized("This credential type cannot manage approval workflows")


class WorkflowConditions(BaseModel):
    """The edge half of the double validation whose authoritative half is
    ``core.workflows.put_workflow`` (``_validate_conditions``). Every key is
    Optional; a model-level validator requires at least one non-empty
    condition, matching the core guard's own "a workflow requires at least
    one condition" rule so a hollow rule is rejected as a 422 before core is
    ever reached.
    """

    requester_group_ids: list[str] | None = None
    providers_in: list[str] | None = None
    providers_not_in: list[str] | None = None
    account_ids_in: list[str] | None = None
    account_ids_not_in: list[str] | None = None
    permissions_in: list[str] | None = None
    requested_duration_gte: int | None = None
    requested_duration_lte: int | None = None

    @field_validator("requester_group_ids")
    @classmethod
    def _scim_ids_only(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        cleaned = []
        for entry in value:
            candidate = entry.strip() if isinstance(entry, str) else ""
            if not SCIM_ID_PATTERN.match(candidate):
                raise ValueError("requester_group_ids must contain SCIM group ids, never display names")
            cleaned.append(candidate)
        return cleaned

    @field_validator("providers_in", "providers_not_in")
    @classmethod
    def _known_providers_only(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        for entry in value:
            if entry not in SUPPORTED_CLOUD_PROVIDERS:
                raise ValueError(f"provider must be one of {sorted(SUPPORTED_CLOUD_PROVIDERS)}")
        return value

    @model_validator(mode="after")
    def _at_least_one_condition(self):
        if not any(value not in (None, [], {}, "") for value in self.__dict__.values()):
            raise ValueError("a workflow requires at least one condition")
        return self

    def to_core_dict(self) -> dict:
        """Only the fields actually SET, so an absent key stays absent rather
        than becoming an explicit ``null`` core has to special-case."""
        return {key: value for key, value in self.__dict__.items() if value is not None}


class WorkflowAction(BaseModel):
    auto_approve: bool
    duration_hours: int | None = None

    @field_validator("auto_approve")
    @classmethod
    def _must_be_true(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("action.auto_approve must be true -- v1 has exactly one action")
        return value

    def to_core_dict(self) -> dict:
        body = {"auto_approve": self.auto_approve}
        if self.duration_hours is not None:
            body["duration_hours"] = self.duration_hours
        return body


class WorkflowSummary(BaseModel):
    workflow_id: str
    name: str
    description: str | None = None
    enabled: bool
    priority: int
    trigger: str = TRIGGER_REQUEST_CREATED
    conditions: dict
    action: dict
    created_by: str | None = None
    created_at: str | None = None
    updated_by: str | None = None
    updated_at: str | None = None


class WorkflowListResponse(BaseModel):
    items: list[WorkflowSummary]
    # Always null today, mirroring PolicyListResponse: the table holds one row
    # per authored rule -- tens, not pages. Present so this endpoint speaks the
    # same envelope as every other list route.
    next_token: str | None = None


class WorkflowWriteRequest(BaseModel):
    name: str
    description: str | None = None
    enabled: bool = True
    priority: int
    conditions: WorkflowConditions
    action: WorkflowAction

    @field_validator("name")
    @classmethod
    def _non_blank_name(cls, value: str) -> str:
        candidate = value.strip() if isinstance(value, str) else ""
        if not candidate:
            raise ValueError("name must be a non-blank string")
        return candidate


class WorkflowReorderRequest(BaseModel):
    workflow_ids: list[str]


def _summary(record: dict) -> WorkflowSummary:
    return WorkflowSummary(
        workflow_id=record.get("workflow_id", ""),
        name=record.get("name", ""),
        description=record.get("description"),
        enabled=record.get("enabled") is True,
        priority=record.get("priority", 0),
        trigger=record.get("trigger") or TRIGGER_REQUEST_CREATED,
        conditions=record.get("conditions") or {},
        action=record.get("action") or {},
        created_by=record.get("created_by"),
        created_at=record.get("created_at"),
        updated_by=record.get("updated_by"),
        updated_at=record.get("updated_at"),
    )


def _audit_details(record: dict) -> dict:
    """The full rule content, so the log can answer "what did it say" after
    the rule is edited or deleted."""
    return {
        "workflow_id": record.get("workflow_id"),
        "name": record.get("name"),
        "enabled": record.get("enabled") is True,
        "priority": record.get("priority"),
        "conditions": record.get("conditions") or {},
        "action": record.get("action") or {},
    }


# BLOCKER 1 (WRITE SIDE): ``_name_conflicts`` AND ``_write`` WERE DELETED HERE.
#
# They were the write half of POST and PUT -- the duplicate-name scan and the
# shared put_workflow/audit/serialize path. Both moved to
# ``src/security/admin_workflows.py``, which authors the PROTECTED document
# and then projects the public copy, because the workflow rows are an input
# the GitHub authority evaluates and only the trusted boundary may write them.
#
# DELETED RATHER THAN LEFT UNREACHABLE. An unused writer in this module is a
# live import of ``put_workflow`` in a Lambda whose IAM grant for that table
# disappears at stage 2 of the cutover -- and, worse, an invitation for the
# next handler added here to call it and reintroduce the divergence silently.
# ``test_this_router_no_longer_IMPORTS_the_public_workflow_writers`` pins the
# absence structurally rather than trusting review.


@router.get(
    "/v1/workflows",
    response_model=WorkflowListResponse,
    summary="List approval workflows",
)
def list_approval_workflows(
    principal: Principal = Depends(admin_or_role("GET /v1/workflows")),
) -> WorkflowListResponse:
    return WorkflowListResponse(items=[_summary(row) for row in list_workflows()], next_token=None)


@router.post(
    "/v1/workflows",
    status_code=status.HTTP_201_CREATED,
    response_model=WorkflowSummary,
    summary="Create an approval workflow",
    dependencies=[
        Depends(require_scope("approvals:write")),
        Depends(_require_workflow_admin_actor),
    ],
)
def create_approval_workflow(body: WorkflowWriteRequest, principal: AdminPrincipal) -> WorkflowSummary:
    # BLOCKER 1 (WRITE SIDE): THIS HANDLER NO LONGER AUTHORS WORKFLOWS.
    #
    # The workflow rows are an input the GitHub authority evaluates (they
    # decide whether a grant needs a human), and they live in PROTECTED
    # storage only the trusted boundary may write. The boundary intercepts
    # this route above this Lambda (src/security/admin_workflows.py), so in
    # normal operation this body is unreachable -- the console never gets
    # here.
    #
    # IT REFUSES EXPLICITLY RATHER THAN BEING LEFT AS DEAD CODE, and that is
    # why the route is kept at all. ONE caller can still arrive: the general
    # API's DEFAULT ENDPOINT, which is directly invocable and therefore
    # bypasses the boundary entirely.
    #
    # AN ADMIN API KEY IS NO LONGER SUCH A CALLER, and the comment that said it
    # was has been corrected rather than deleted, because the correction is the
    # point. That claim ("the boundary forwards a machine credential rather
    # than serving it") described the state the owner rejected: an admin key
    # met this 409 and lost the ability to author platform configuration at
    # all. The boundary now AUTHENTICATES a cab_ key on these routes and serves
    # it (src/security/web_ingress.py::authenticate_api_key), authorized on the
    # config:write scope. A key that lacks the scope is refused 403 THERE, by
    # the same guard a non-admin human meets -- not 409 here.
    #
    # SO THIS 409 IS ABOUT THE ENDPOINT, NOT ABOUT THE CALLER. Reaching it means
    # the request went round the boundary, and after the stage-2 IAM revocation
    # this Lambda cannot write the table at all -- the alternative would be an
    # opaque AccessDenied 500 sending an operator to hunt a database fault.
    raise ApiError(
        "authoring_moved",
        "Approval workflows are authored through the trusted boundary, not "
        "through this endpoint, which is reachable only by bypassing it.",
        409,
    )


# PUT /v1/workflows/order is declared BEFORE PUT /v1/workflows/{workflow_id}.
# FastAPI matches routes in declaration order: the other order would bind the
# literal path segment "order" as a workflow_id, silently making this route
# unreachable -- no startup error, no obvious symptom beyond a 400/wrong
# behavior at request time. Pinned by
# TestReorder::test_the_order_route_is_not_shadowed_by_the_id_route.
@router.put(
    "/v1/workflows/order",
    response_model=WorkflowListResponse,
    summary="Reorder approval workflows",
    dependencies=[
        Depends(require_scope("approvals:write")),
        Depends(_require_workflow_admin_actor),
    ],
)
def reorder_approval_workflows(body: WorkflowReorderRequest, principal: AdminPrincipal) -> WorkflowListResponse:
    # BLOCKER 1 (WRITE SIDE): THIS HANDLER NO LONGER AUTHORS WORKFLOWS.
    #
    # The workflow rows are an input the GitHub authority evaluates (they
    # decide whether a grant needs a human), and they live in PROTECTED
    # storage only the trusted boundary may write. The boundary intercepts
    # this route above this Lambda (src/security/admin_workflows.py), so in
    # normal operation this body is unreachable -- the console never gets
    # here.
    #
    # IT REFUSES EXPLICITLY RATHER THAN BEING LEFT AS DEAD CODE, and that is
    # why the route is kept at all. ONE caller can still arrive: the general
    # API's DEFAULT ENDPOINT, which is directly invocable and therefore
    # bypasses the boundary entirely.
    #
    # AN ADMIN API KEY IS NO LONGER SUCH A CALLER, and the comment that said it
    # was has been corrected rather than deleted, because the correction is the
    # point. That claim ("the boundary forwards a machine credential rather
    # than serving it") described the state the owner rejected: an admin key
    # met this 409 and lost the ability to author platform configuration at
    # all. The boundary now AUTHENTICATES a cab_ key on these routes and serves
    # it (src/security/web_ingress.py::authenticate_api_key), authorized on the
    # config:write scope. A key that lacks the scope is refused 403 THERE, by
    # the same guard a non-admin human meets -- not 409 here.
    #
    # SO THIS 409 IS ABOUT THE ENDPOINT, NOT ABOUT THE CALLER. Reaching it means
    # the request went round the boundary, and after the stage-2 IAM revocation
    # this Lambda cannot write the table at all -- the alternative would be an
    # opaque AccessDenied 500 sending an operator to hunt a database fault.
    raise ApiError(
        "authoring_moved",
        "Approval workflows are authored through the trusted boundary, not "
        "through this endpoint, which is reachable only by bypassing it.",
        409,
    )


@router.put(
    "/v1/workflows/{workflow_id}",
    response_model=WorkflowSummary,
    summary="Replace an approval workflow",
    dependencies=[
        Depends(require_scope("approvals:write")),
        Depends(_require_workflow_admin_actor),
    ],
)
def replace_approval_workflow(
    workflow_id: str, body: WorkflowWriteRequest, principal: AdminPrincipal
) -> WorkflowSummary:
    # A caller-supplied path id must be a usable (non-blank) shape before it
    # is ever passed to core -- put_workflow does not itself validate a
    # caller-supplied workflow_id's shape (forward obligation #6, Phase 3
    # ledger); the server-generated path (POST, workflow_id=None) is fine.
    # BLOCKER 1 (WRITE SIDE): THIS HANDLER NO LONGER AUTHORS WORKFLOWS.
    #
    # The workflow rows are an input the GitHub authority evaluates (they
    # decide whether a grant needs a human), and they live in PROTECTED
    # storage only the trusted boundary may write. The boundary intercepts
    # this route above this Lambda (src/security/admin_workflows.py), so in
    # normal operation this body is unreachable -- the console never gets
    # here.
    #
    # IT REFUSES EXPLICITLY RATHER THAN BEING LEFT AS DEAD CODE, and that is
    # why the route is kept at all. ONE caller can still arrive: the general
    # API's DEFAULT ENDPOINT, which is directly invocable and therefore
    # bypasses the boundary entirely.
    #
    # AN ADMIN API KEY IS NO LONGER SUCH A CALLER, and the comment that said it
    # was has been corrected rather than deleted, because the correction is the
    # point. That claim ("the boundary forwards a machine credential rather
    # than serving it") described the state the owner rejected: an admin key
    # met this 409 and lost the ability to author platform configuration at
    # all. The boundary now AUTHENTICATES a cab_ key on these routes and serves
    # it (src/security/web_ingress.py::authenticate_api_key), authorized on the
    # config:write scope. A key that lacks the scope is refused 403 THERE, by
    # the same guard a non-admin human meets -- not 409 here.
    #
    # SO THIS 409 IS ABOUT THE ENDPOINT, NOT ABOUT THE CALLER. Reaching it means
    # the request went round the boundary, and after the stage-2 IAM revocation
    # this Lambda cannot write the table at all -- the alternative would be an
    # opaque AccessDenied 500 sending an operator to hunt a database fault.
    raise ApiError(
        "authoring_moved",
        "Approval workflows are authored through the trusted boundary, not "
        "through this endpoint, which is reachable only by bypassing it.",
        409,
    )


@router.delete(
    "/v1/workflows/{workflow_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an approval workflow",
    dependencies=[
        Depends(require_scope("approvals:write")),
        Depends(_require_workflow_admin_actor),
    ],
)
def remove_approval_workflow(workflow_id: str, principal: AdminPrincipal) -> Response:
    # delete_workflow is idempotent and returns False for an absent row.
    # Reporting 404 rather than a cheerful 204 keeps an admin from believing
    # they removed a rule that in fact still auto-approves requests under a
    # different id.
    # BLOCKER 1 (WRITE SIDE): THIS HANDLER NO LONGER AUTHORS WORKFLOWS.
    #
    # The workflow rows are an input the GitHub authority evaluates (they
    # decide whether a grant needs a human), and they live in PROTECTED
    # storage only the trusted boundary may write. The boundary intercepts
    # this route above this Lambda (src/security/admin_workflows.py), so in
    # normal operation this body is unreachable -- the console never gets
    # here.
    #
    # IT REFUSES EXPLICITLY RATHER THAN BEING LEFT AS DEAD CODE, and that is
    # why the route is kept at all. ONE caller can still arrive: the general
    # API's DEFAULT ENDPOINT, which is directly invocable and therefore
    # bypasses the boundary entirely.
    #
    # AN ADMIN API KEY IS NO LONGER SUCH A CALLER, and the comment that said it
    # was has been corrected rather than deleted, because the correction is the
    # point. That claim ("the boundary forwards a machine credential rather
    # than serving it") described the state the owner rejected: an admin key
    # met this 409 and lost the ability to author platform configuration at
    # all. The boundary now AUTHENTICATES a cab_ key on these routes and serves
    # it (src/security/web_ingress.py::authenticate_api_key), authorized on the
    # config:write scope. A key that lacks the scope is refused 403 THERE, by
    # the same guard a non-admin human meets -- not 409 here.
    #
    # SO THIS 409 IS ABOUT THE ENDPOINT, NOT ABOUT THE CALLER. Reaching it means
    # the request went round the boundary, and after the stage-2 IAM revocation
    # this Lambda cannot write the table at all -- the alternative would be an
    # opaque AccessDenied 500 sending an operator to hunt a database fault.
    raise ApiError(
        "authoring_moved",
        "Approval workflows are authored through the trusted boundary, not "
        "through this endpoint, which is reachable only by bypassing it.",
        409,
    )
