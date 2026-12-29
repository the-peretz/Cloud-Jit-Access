"""Identity echo and health. No business logic (Global Constraints)."""

from fastapi import APIRouter

from src.api.auth import is_admin_or_role
from src.api.deps import CurrentPrincipal
from src.api.schemas import Identity, SandboxCapability
from src.core.sandbox import leases
from src.security.console_permissions import effective_levels

router = APIRouter(tags=["meta"])


@router.get("/v1/health", summary="Liveness probe (unauthenticated)")
def health() -> dict:
    return {"status": "ok"}


@router.get("/v1/me", response_model=Identity, summary="Echo the caller's identity")
def me(principal: CurrentPrincipal) -> Identity:
    sees_all_leases = is_admin_or_role(principal, "GET /v1/admin/sandbox/leases")
    return Identity(
        email=principal.email,
        actor_type=principal.actor_type,
        is_admin=principal.is_admin,
        sandbox=SandboxCapability(**leases.sandbox_capability(principal.email, sees_all_leases=sees_all_leases)),
        permissions=effective_levels(principal),
    )
