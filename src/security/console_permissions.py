"""Console role vocabulary, route permission table and role check.

A LEAF: it imports nothing first-party, because both the boundary Lambda and
the api read it and neither may inherit the other's closure. Pinned by
``test_the_console_permissions_module_stays_a_leaf``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

AREAS: tuple[str, ...] = ("api_keys", "rules", "scim_tokens", "account_sync")
LEVELS: tuple[str, ...] = ("none", "read", "edit")

# Edit on these lets the holder widen their own access, so they are treated as admin-equivalent.
ADMIN_EQUIVALENT: frozenset[tuple[str, str]] = frozenset({("rules", "edit"), ("scim_tokens", "edit")})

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
}

_PREFIX = "console:"


def scope_for(area: str, level: str) -> str:
    if area not in AREAS:
        raise ValueError(f"unknown console area: {area!r}")
    if level not in ("read", "edit"):
        raise ValueError(f"unknown console scope level: {level!r}")
    return f"{_PREFIX}{area}:{level}"


def scopes_for_levels(levels: Mapping[str, str]) -> frozenset[str]:
    out: set[str] = set()
    for area, level in levels.items():
        if area not in AREAS:
            raise ValueError(f"unknown console area: {area!r}")
        if level not in LEVELS:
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
        if scope_for(area, "edit") in held:
            none[area] = "edit"
        elif scope_for(area, "read") in held:
            none[area] = "read"
    return none


def effective_levels(principal: Any) -> dict[str, str]:
    if getattr(principal, "is_admin", False):
        return {area: "edit" for area in AREAS}
    return delegated_levels(principal)


def role_allows(principal: Any, route_key: str) -> bool:
    """True only via the delegated path; an admin passes elsewhere, never here."""
    area, level = ROUTE_PERMISSIONS[route_key]
    held = delegated_levels(principal)[area]
    return LEVELS.index(held) >= LEVELS.index(level)
