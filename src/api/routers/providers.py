"""Read-only provider catalog for API clients."""

from fastapi import APIRouter, Request

from src.api.auth import admin_or_role_allows, require_principal
from src.api.deps import CurrentPrincipal
from src.api.errors import ApiError
from src.core.provider_catalog import all_providers
from src.core.provider_registry import enabled_providers

router = APIRouter(tags=["catalog"])


@router.get("/v1/providers")
def list_providers(
    request: Request,
    _principal: CurrentPrincipal,
    scope: str = "enabled",
) -> dict[str, list[dict[str, str | None]]]:
    if scope == "all":
        admin_or_role_allows(require_principal(request), "GET /v1/providers?scope=all")
        providers = all_providers()
    elif scope == "enabled":
        providers = enabled_providers()
    else:
        raise ApiError("invalid_filter", f"Unknown scope '{scope}'", 422)

    return {
        "items": [
            {
                "id": entry.id,
                "display_name": entry.display_name,
                "family": entry.family,
                "group": entry.group,
                "group_label": entry.group_label,
            }
            for entry in providers
        ]
    }
