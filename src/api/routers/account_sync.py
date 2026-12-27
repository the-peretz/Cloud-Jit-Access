"""Admin routes for manual cloud-account sync.

``POST /v1/admin/account-sync`` queues a sync; ``GET`` reads the last request,
its cooldown and each provider's latest outcome. All decisions (cooldown,
enqueue, audit) live in ``src.core.account_sync``; this module only gates the
caller and maps the result to HTTP.

Both routes use ``_role_gate``: the same credential allowlist as the SCIM token
routes in ``scim_admin.py`` (``oauth_user`` only, first-party only, no agent
context), then ``is_admin`` OR the ``account_sync`` console role. API keys,
MCP/DCR clients and agent tokens are 403. ``_require_human_admin`` is the
admin-only form, kept for direct callers.
"""

from __future__ import annotations

from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel

from src.api.audit_identity import audit_identity
from src.api.auth import Principal, require_principal
from src.api.errors import ApiError
from src.api.principal import require_agent_context_allowed
from src.core.account_sync import account_sync_status, request_account_sync
from src.core.errors import NotAuthorized
from src.security.console_permissions import role_allows

router = APIRouter()

_ACCOUNT_SYNC_ADMIN_ACTOR_TYPES = ("oauth_user",)


class AccountSyncQueued(BaseModel):
    status: str
    requested_at: str
    cooldown_until: str


class LastSyncRequest(BaseModel):
    at: str
    by: str


class ProviderSyncStatus(BaseModel):
    provider: str
    display_name: str
    status: Literal["completed", "failed"]
    at: str
    details: dict[str, Any]


class AccountSyncStatus(BaseModel):
    last_requested: Optional[LastSyncRequest]
    cooldown_until: Optional[str]
    providers: list[ProviderSyncStatus]


def _require_human_admin(principal: Principal = Depends(require_principal)) -> Principal:
    """Only a first-party (console) OAuth admin may request or read a cloud-account sync.

    Checked in this order, unconditionally:
    1. ``actor_type`` not in the allowlist -> 403, regardless of scopes.
    2. ``oauth_user`` without ``first_party`` -> 403 (an MCP/DCR client).
    3. agent context -> 403 (an agent token is never a human).
    4. not ``is_admin`` -> 403.
    """
    if principal.actor_type not in _ACCOUNT_SYNC_ADMIN_ACTOR_TYPES:
        raise ApiError("not_authorized", "This credential type cannot manage account sync", 403)
    if not principal.first_party:
        raise ApiError("not_authorized", "This credential type cannot manage account sync", 403)
    require_agent_context_allowed(principal.agent_context)
    if not principal.is_admin:
        raise NotAuthorized("Administrator privileges are required")
    return principal


def _role_gate(route_key: str):
    """Credential rule (first-party human, no agent), then admin OR the console role."""

    def _dependency(principal: Principal = Depends(require_principal)) -> Principal:
        if principal.actor_type not in _ACCOUNT_SYNC_ADMIN_ACTOR_TYPES:
            raise ApiError("not_authorized", "This credential type cannot manage account sync", 403)
        if not principal.first_party:
            raise ApiError("not_authorized", "This credential type cannot manage account sync", 403)
        require_agent_context_allowed(principal.agent_context)
        if not (principal.is_admin or role_allows(principal, route_key)):
            raise NotAuthorized("Administrator privileges are required")
        return principal

    return _dependency


@router.post(
    "/v1/admin/account-sync",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=AccountSyncQueued,
    summary="Queue a manual cloud-account sync",
)
def post_account_sync(principal: Principal = Depends(_role_gate("POST /v1/admin/account-sync"))) -> AccountSyncQueued:
    actor, actor_type = audit_identity(principal)
    result = request_account_sync(actor=actor, actor_type=actor_type)
    return AccountSyncQueued(**result)


@router.get(
    "/v1/admin/account-sync",
    response_model=AccountSyncStatus,
    summary="Last manual account sync request and per-provider outcome",
)
def get_account_sync(principal: Principal = Depends(_role_gate("GET /v1/admin/account-sync"))) -> AccountSyncStatus:
    return AccountSyncStatus(**account_sync_status())
