"""Console role vocabulary, route permission table and role check.

A LEAF: it imports nothing first-party, because both the boundary Lambda and
the api read it and neither may inherit the other's closure. Pinned by
``test_the_console_permissions_module_stays_a_leaf``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

SETTINGS_AREAS: tuple[str, ...] = ("api_keys", "rules", "scim_tokens", "account_sync")
# Admin pages outside Settings. Every area takes every level; this split exists for storage only:
# the role store keeps these apart from the Settings areas (see console_roles._stored_form).
VIEW_AREAS: tuple[str, ...] = ("audit", "workflows", "requests", "sandboxes")
AREAS: tuple[str, ...] = SETTINGS_AREAS + VIEW_AREAS
LEVELS: tuple[str, ...] = ("none", "read", "edit")

# Edit on these lets the holder widen their own access (or decide others' requests), so they are
# treated as admin-equivalent.
ADMIN_EQUIVALENT: frozenset[tuple[str, str]] = frozenset(
    {("rules", "edit"), ("scim_tokens", "edit"), ("workflows", "edit"), ("requests", "edit")}
)

# The only scopes an API key minted from the console may carry.
DELEGATED_KEY_SCOPES: frozenset[str] = frozenset({"requests:create", "requests:read"})

ROUTE_PERMISSIONS: dict[str, tuple[str, str]] = {
    "GET /v1/api-keys": ("api_keys", "read"),
    "POST /v1/api-keys": ("api_keys", "edit"),
    "DELETE /v1/api-keys/{key_id}": ("api_keys", "edit"),
    "GET /v1/rules": ("rules", "read"),
    "PUT /v1/rules": ("rules", "edit"),
    "PUT /v1/config/auto-approve": ("rules", "edit"),
    "GET /v1/admin/permissions": ("rules", "read"),
    "GET /v1/scim/groups": ("rules", "read"),
    "GET /v1/providers?scope=all": ("rules", "read"),
    "GET /v1/scim-tokens": ("scim_tokens", "read"),
    "GET /v1/scim/health": ("scim_tokens", "read"),
    "POST /v1/scim-tokens": ("scim_tokens", "edit"),
    "DELETE /v1/scim-tokens/{token_id}": ("scim_tokens", "edit"),
    "GET /v1/admin/account-sync": ("account_sync", "read"),
    "POST /v1/admin/account-sync": ("account_sync", "edit"),
    "GET /v1/audit": ("audit", "read"),
    "GET /v1/workflows": ("workflows", "read"),
    "POST /v1/workflows": ("workflows", "edit"),
    "PUT /v1/workflows/order": ("workflows", "edit"),
    "PUT /v1/workflows/{workflow_id}": ("workflows", "edit"),
    "DELETE /v1/workflows/{workflow_id}": ("workflows", "edit"),
    "POST /v1/requests/{request_id}/approve": ("requests", "edit"),
    "POST /v1/requests/{request_id}/deny": ("requests", "edit"),
    "POST /v1/grants/{request_id}/revoke": ("requests", "edit"),
    "GET /v1/requests?scope=all": ("requests", "read"),
    "GET /v1/requests/{request_id}?scope=all": ("requests", "read"),
    "GET /v1/grants?scope=all": ("requests", "read"),
    "GET /v1/admin/sandbox/leases": ("sandboxes", "read"),
}

# Lookups a page needs for readable names: ``read`` or ``edit`` on any of these areas passes too.
SUPPORT_READS: dict[str, tuple[str, ...]] = {
    "GET /v1/providers?scope=all": ("audit", "workflows", "requests"),
    "GET /v1/scim/groups": ("workflows",),
    "GET /v1/admin/permissions": ("workflows",),
}

_PREFIX = "console:"


def levels_allowed(area: str) -> tuple[str, ...]:
    return LEVELS


def scope_for(area: str, level: str) -> str:
    if area not in AREAS:
        raise ValueError(f"unknown console area: {area!r}")
    if level == "none" or level not in levels_allowed(area):
        raise ValueError(f"unknown console scope level: {level!r}")
    return f"{_PREFIX}{area}:{level}"


def scopes_for_levels(levels: Mapping[str, str]) -> frozenset[str]:
    out: set[str] = set()
    for area, level in levels.items():
        if area not in AREAS:
            raise ValueError(f"unknown console area: {area!r}")
        if level not in levels_allowed(area):
            raise ValueError(f"unknown console level: {level!r}")
        if level in ("read", "edit"):
            out.add(scope_for(area, "read"))
        if level == "edit":
            out.add(scope_for(area, "edit"))
    return frozenset(out)


def strip_console_scopes(scopes: Iterable[str]) -> frozenset[str]:
    return frozenset(s for s in scopes if not s.startswith(_PREFIX))


def is_console_human(principal: Any) -> bool:
    """A first-party, non-agent ``oauth_user``; the same rule as ``web_github.is_console_human``."""
    return bool(
        getattr(principal, "actor_type", None) == "oauth_user"
        and getattr(principal, "first_party", False)
        and not getattr(principal, "agent_context", False)
    )


def delegated_levels(principal: Any) -> dict[str, str]:
    none = {area: "none" for area in AREAS}
    if not is_console_human(principal) or getattr(principal, "is_admin", False):
        return none
    held = getattr(principal, "scopes", None) or ()
    for area in AREAS:
        for level in levels_allowed(area)[1:]:  # ascending, so the highest held wins
            if scope_for(area, level) in held:
                none[area] = level
    return none


def effective_levels(principal: Any) -> dict[str, str]:
    if getattr(principal, "is_admin", False):
        return {area: "edit" for area in AREAS}
    return delegated_levels(principal)


def role_allows(principal: Any, route_key: str) -> bool:
    """True only via the delegated path; an admin passes elsewhere, never here."""
    area, level = ROUTE_PERMISSIONS[route_key]
    held = delegated_levels(principal)
    if LEVELS.index(held[area]) >= LEVELS.index(level):
        return True
    return any(held[support] != "none" for support in SUPPORT_READS.get(route_key, ()))
