"""AWS sandbox lease routes: request, extend, my lease, and the admin list.

All decisions (the flag, the one-lease rule, the ruleset, idempotency, the extension
window) live in ``src.core.sandbox.leases``; this module only guards the caller, parses
the body, maps core outcomes to HTTP and serialises an allow-listed view. It reaches the
lease table through ``leases`` alone (``tests/api/test_api_layering.py``).

**The POSTs are web-only.** ``_require_sandbox_human`` is the shape of
``write_requests._require_github_human`` without the provider condition: a first-party
``oauth_user`` with no agent context, else 403 ``sandbox_requires_human``. It is a
dependency, so it fires before body validation and before the Idempotency-Key check.
``source`` is hardcoded ``"web"`` here; core refuses anything else too (C3).

**The flag gates acceptance only.** Both GETs, and a replay of an accepted POST, work
while paused; a NEW request or extension is a 422 with the paused copy.

**The read routes.** ``GET /v1/sandbox/leases/mine`` is also human-only: an api key's
``owner_email`` is a registration field, not a verified identity, and keys get no lease
operation (C3). ``GET /v1/admin/sandbox/leases`` admits an admin or the console
``sandboxes`` console role.
"""

from __future__ import annotations

from typing import Optional, Union

from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, Header, Path, status
from pydantic import BaseModel, ConfigDict, Field

from src.api.auth import Principal, admin_or_role, require_principal
from src.api.errors import ApiError
from src.api.pagination import decode_token, encode_token
from src.api.scopes import require_scope
from src.core.sandbox import leases

router = APIRouter(tags=["sandbox"])

REQUIRES_HUMAN = "sandbox_requires_human"
_NEXT_TOKEN_INVALID = "next_token is not valid"


class SandboxExtension(BaseModel):
    """ONLY the status and the target: the extension's key (an idempotency key) and its
    attempt bookkeeping never leave the server."""

    model_config = ConfigDict(extra="ignore")

    status: Optional[str] = None
    target_expires_at: Optional[str] = None


class SandboxGrant(BaseModel):
    model_config = ConfigDict(extra="ignore")

    email: str
    role: str
    expires_at: Optional[str] = None


class SandboxLease(BaseModel):
    model_config = ConfigDict(extra="ignore")

    lease_id: str
    status: str
    end_reason: Optional[str] = None
    holder_email: str
    team: Optional[str] = None
    account_id: Optional[str] = None
    account_name: Optional[str] = None
    justification: Optional[str] = None
    jira_ref: Optional[str] = None
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    expires_at: Optional[str] = None
    extension: Optional[SandboxExtension] = None
    provisioning_delayed: bool = False
    can_extend: bool = False
    last_spend_usd: Optional[float] = None
    last_spend_at: Optional[str] = None
    #: Who has access now. Null = not loaded (every list and every write response) or unreadable.
    grants: Optional[list[SandboxGrant]] = None


class SandboxTerms(BaseModel):
    lease_days: Union[int, float]
    extend_total_days: Union[int, float]
    notice_usd: Union[int, float]
    freeze_usd: Union[int, float]


class MySandbox(BaseModel):
    model_config = ConfigDict(extra="ignore")

    lease: Optional[SandboxLease] = None
    #: Null = the directory could not be read (retry), never an empty list (which means "no team").
    teams: Optional[list[str]] = None
    terms: SandboxTerms
    accepting: bool
    #: The role to preselect when requesting access on an active lease; null when not known.
    default_role: Optional[str] = None


class PoolSummary(BaseModel):
    total: Optional[int] = None
    leased: Optional[int] = None
    idle: Optional[int] = None


class AdminSandboxLeases(BaseModel):
    items: list[SandboxLease]
    next_token: Optional[str] = None
    pool: PoolSummary


class CreateLeaseBody(BaseModel):
    justification: str = Field(max_length=2000)
    jira_ref: Optional[str] = Field(default=None, max_length=500)
    team: Optional[str] = Field(default=None, max_length=200)


def _require_sandbox_human(principal: Principal = Depends(require_principal)) -> Principal:
    """A signed-in person in the web console: ``oauth_user``, first party, no agent context.

    POSITIVE rule (allow only that shape) rather than a denylist, for the reason
    ``_require_github_human`` gives. The agent-context check is inline, not delegated to
    ``require_agent_context_allowed``, so an agent hears ``sandbox_requires_human`` too.
    """
    if principal.actor_type == "oauth_user" and principal.first_party and not principal.agent_context:
        return principal
    raise ApiError(REQUIRES_HUMAN, leases.WEB_ONLY_MESSAGE, 403)


#: A key becomes part of a DynamoDB partition key (2048 bytes max): refuse a hostile length here, as a 400,
#: instead of letting the store raise a ValidationException (a 500).
_MAX_KEY_LENGTH = 200


def _require_idempotency_key(raw: Optional[str]) -> str:
    if raw is None or not raw.strip():
        raise ApiError("missing_idempotency_key", "Idempotency-Key header is required", 400)
    if len(raw.strip()) > _MAX_KEY_LENGTH:
        raise ApiError("invalid_idempotency_key", f"Idempotency-Key must be at most {_MAX_KEY_LENGTH} characters", 400)
    return raw.strip()


def _present(lease: dict, principal: Principal) -> SandboxLease:
    return SandboxLease(**leases.present_lease(lease, viewer_email=principal.email))


@router.post(
    "/v1/sandbox/leases",
    response_model=SandboxLease,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request an AWS sandbox",
    dependencies=[Depends(require_scope("requests:create"))],
)
def post_lease(
    body: CreateLeaseBody,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    principal: Principal = Depends(_require_sandbox_human),
) -> SandboxLease:
    token = _require_idempotency_key(idempotency_key)
    try:
        lease = leases.request_lease(
            holder_email=principal.email,
            source="web",
            justification=body.justification,
            jira_ref=body.jira_ref,
            team=body.team,
            idempotency_key=token,
        )
    except ClientError as error:
        # A throttle on the create transaction itself propagates raw from the store.
        retryable = leases.retryable_from(error)
        if retryable is None:
            raise
        raise retryable from error
    return _present(lease, principal)


@router.post(
    "/v1/sandbox/leases/{lease_id}/extend",
    response_model=SandboxLease,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Extend an AWS sandbox once",
    dependencies=[Depends(require_scope("requests:create"))],
)
def post_extend(
    lease_id: str = Path(max_length=_MAX_KEY_LENGTH),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    principal: Principal = Depends(_require_sandbox_human),
) -> SandboxLease:
    token = _require_idempotency_key(idempotency_key)
    try:
        lease = leases.extend_lease(
            holder_email=principal.email,
            source="web",
            lease_id=lease_id,
            idempotency_key=token,
        )
    except ClientError as error:
        retryable = leases.retryable_from(error)
        if retryable is None:
            raise
        raise retryable from error
    return _present(lease, principal)


@router.get(
    "/v1/sandbox/leases/mine",
    response_model=MySandbox,
    summary="The caller's sandbox, their teams, the displayed terms, and whether requests are open",
    dependencies=[Depends(require_scope("requests:read"))],
)
def get_my_sandbox(principal: Principal = Depends(_require_sandbox_human)) -> MySandbox:
    try:
        return MySandbox(**leases.mine(principal.email))
    except ClientError as error:
        retryable = leases.retryable_from(error)
        if retryable is None:
            raise
        raise retryable from error


@router.get(
    "/v1/admin/sandbox/leases",
    response_model=AdminSandboxLeases,
    summary="Every sandbox lease, newest first, with pool health",
)
def get_admin_leases(
    principal: Principal = Depends(admin_or_role("GET /v1/admin/sandbox/leases")),
    next_token: Optional[str] = None,
) -> AdminSandboxLeases:
    start_key = decode_token(next_token)
    try:
        page = leases.admin_page(start_key)
    except leases.InvalidCursor as error:
        raise ApiError("invalid_next_token", _NEXT_TOKEN_INVALID, 400) from error
    return AdminSandboxLeases(
        items=[SandboxLease(**item) for item in page["items"]],
        next_token=encode_token(page["next_key"]),
        pool=PoolSummary(**page["pool"]),
    )
