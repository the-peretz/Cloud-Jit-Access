from types import SimpleNamespace as P

import pytest

from src.security import console_permissions as cp

HUMAN = dict(actor_type="oauth_user", first_party=True, agent_context=False, is_admin=False)


def _p(scopes=(), **kw):
    return P(**{**HUMAN, **kw, "scopes": frozenset(scopes)})


def test_vocabulary_is_the_spec_vocabulary():
    """Changed by the edit areas design (2026-12-23): Edit exists everywhere; workflows and requests Edit is admin-equivalent."""
    assert cp.SETTINGS_AREAS == ("api_keys", "rules", "scim_tokens", "account_sync")
    assert cp.VIEW_AREAS == ("audit", "workflows", "requests", "sandboxes")
    assert cp.AREAS == cp.SETTINGS_AREAS + cp.VIEW_AREAS
    assert cp.LEVELS == ("none", "read", "edit")
    assert cp.ADMIN_EQUIVALENT == {
        ("rules", "edit"),
        ("scim_tokens", "edit"),
        ("workflows", "edit"),
        ("requests", "edit"),
    }
    assert cp.DELEGATED_KEY_SCOPES == {"requests:create", "requests:read"}


def test_edit_implies_read_in_scopes():
    assert cp.scopes_for_levels({"api_keys": "edit", "rules": "read", "scim_tokens": "none"}) == {
        "console:api_keys:read",
        "console:api_keys:edit",
        "console:rules:read",
    }


@pytest.mark.parametrize("levels", [{"billing": "read"}, {"rules": "write"}, {"rules": "admin"}])
def test_unknown_area_or_level_is_rejected(levels):
    """``audit`` became a real (view-only) area on 2026-12-23, so the unknown example is ``billing``."""
    with pytest.raises(ValueError):
        cp.scopes_for_levels(levels)


@pytest.mark.parametrize("area,level", [("billing", "read"), ("rules", "none"), ("rules", "admin")])
def test_scope_for_rejects_bad_input(area, level):
    """``audit`` became a real (view-only) area on 2026-12-23, so the unknown example is ``billing``."""
    with pytest.raises(ValueError):
        cp.scope_for(area, level)


def test_every_route_maps_to_a_known_area_and_a_real_level():
    assert cp.ROUTE_PERMISSIONS["GET /v1/providers?scope=all"] == ("rules", "read")
    assert "GET /v1/roles" not in cp.ROUTE_PERMISSIONS and "GET /v1/accounts" not in cp.ROUTE_PERMISSIONS
    for area, level in cp.ROUTE_PERMISSIONS.values():
        assert area in cp.AREAS and level in ("read", "edit")


@pytest.mark.parametrize("route,area,level", [(r, a, lv) for r, (a, lv) in cp.ROUTE_PERMISSIONS.items()])
def test_role_allows_exactly_the_mapped_level(route, area, level):
    assert cp.role_allows(
        _p({f"console:{area}:{level}"} | ({f"console:{area}:read"} if level == "edit" else set())), route
    )
    assert not cp.role_allows(_p(), route)
    if level == "edit":
        assert not cp.role_allows(_p({f"console:{area}:read"}), route)


@pytest.mark.parametrize(
    "who",
    [dict(actor_type="api_key"), dict(first_party=False), dict(agent_context=True), dict(actor_type="user")],
)
def test_only_a_first_party_console_human_can_use_a_role_scope(who):
    everything = cp.scopes_for_levels({a: cp.levels_allowed(a)[-1] for a in cp.AREAS})
    assert not cp.role_allows(_p(everything, **who), "GET /v1/rules")
    assert cp.delegated_levels(_p(everything, **who)) == {a: "none" for a in cp.AREAS}


def test_admin_effective_levels_are_edit_everywhere_and_never_delegated():
    admin = _p(is_admin=True)
    assert cp.effective_levels(admin) == {a: "edit" for a in cp.AREAS}
    assert cp.delegated_levels(admin) == {a: "none" for a in cp.AREAS}


def test_strip_removes_only_console_scopes():
    assert cp.strip_console_scopes({"requests:read", "console:rules:edit"}) == {"requests:read"}


def test_unknown_route_key_is_a_programming_error():
    """``GET /v1/audit`` became a mapped view route on 2026-12-23, so the unmapped example changed."""
    with pytest.raises(KeyError):
        cp.role_allows(_p(), "GET /v1/unmapped")


def test_console_human_agrees_with_the_github_rule():
    from src.security.web_github import is_console_human as github_rule

    for kw in ({}, dict(actor_type="api_key"), dict(first_party=False), dict(agent_context=True)):
        assert cp.is_console_human(_p(**kw)) == github_rule(_p(**kw))


# --- Admin-page areas -----------------------------------------------------------

VIEW = ("audit", "workflows", "requests", "sandboxes")
VIEW_ROUTES = {
    "GET /v1/audit": "audit",
    "GET /v1/workflows": "workflows",
    "GET /v1/requests?scope=all": "requests",
    "GET /v1/requests/{request_id}?scope=all": "requests",
    "GET /v1/grants?scope=all": "requests",
    "GET /v1/admin/sandbox/leases": "sandboxes",
}
SUPPORT = {
    "GET /v1/providers?scope=all": ("audit", "workflows", "requests"),
    "GET /v1/scim/groups": ("workflows",),
    "GET /v1/admin/permissions": ("workflows",),
}


@pytest.mark.parametrize("area", VIEW)
def test_every_admin_page_area_has_an_edit_level(area):
    assert cp.levels_allowed(area) == ("none", "read", "edit")
    assert cp.scope_for(area, "edit") == f"console:{area}:edit"
    assert cp.scopes_for_levels({area: "edit"}) == {f"console:{area}:read", f"console:{area}:edit"}
    assert cp.delegated_levels(_p({f"console:{area}:read", f"console:{area}:edit"}))[area] == "edit"


@pytest.mark.parametrize("area", ["api_keys", "rules", "scim_tokens", "account_sync"])
def test_a_settings_area_keeps_every_level(area):
    assert cp.levels_allowed(area) == ("none", "read", "edit")


WRITE_ROUTES = {
    "POST /v1/workflows": "workflows",
    "PUT /v1/workflows/order": "workflows",
    "PUT /v1/workflows/{workflow_id}": "workflows",
    "DELETE /v1/workflows/{workflow_id}": "workflows",
    "POST /v1/requests/{request_id}/approve": "requests",
    "POST /v1/requests/{request_id}/deny": "requests",
    "POST /v1/grants/{request_id}/revoke": "requests",
}


@pytest.mark.parametrize("route,area", list(WRITE_ROUTES.items()))
def test_a_write_route_needs_edit_on_its_own_area(route, area):
    assert cp.ROUTE_PERMISSIONS[route] == (area, "edit")
    assert cp.role_allows(_p(cp.scopes_for_levels({area: "edit"})), route)
    others = {a: "edit" for a in cp.AREAS if a != area}
    assert not cp.role_allows(_p(cp.scopes_for_levels({**others, area: "read"})), route)


@pytest.mark.parametrize("route,support", list(SUPPORT.items()))
def test_an_edit_holder_keeps_every_support_read(route, support):
    for area in support:
        assert cp.role_allows(_p(cp.scopes_for_levels({area: "edit"})), route), area


@pytest.mark.parametrize("route,area", list(VIEW_ROUTES.items()))
def test_a_view_route_is_allowed_for_its_own_area_only(route, area):
    assert cp.ROUTE_PERMISSIONS[route] == (area, "read")
    assert cp.role_allows(_p({f"console:{area}:read"}), route)
    others = {f"console:{a}:read" for a in cp.AREAS if a != area}
    others |= {f"console:{a}:edit" for a in cp.SETTINGS_AREAS}
    assert not cp.role_allows(_p(others), route)


@pytest.mark.parametrize("route,support", list(SUPPORT.items()))
def test_a_support_read_is_allowed_for_exactly_its_areas_and_its_primary(route, support):
    primary = cp.ROUTE_PERMISSIONS[route][0]
    for area in cp.AREAS:
        assert cp.role_allows(_p({f"console:{area}:read"}), route) is (area == primary or area in support), area


def test_support_reads_only_widen_mapped_reads_to_view_areas():
    assert cp.SUPPORT_READS == SUPPORT
    for route, areas in cp.SUPPORT_READS.items():
        assert cp.ROUTE_PERMISSIONS[route][1] == "read"
        assert set(areas) <= set(cp.VIEW_AREAS)


def test_an_admin_is_edit_on_the_view_areas_too():
    assert {a: cp.effective_levels(_p(is_admin=True))[a] for a in VIEW} == dict.fromkeys(VIEW, "edit")


@pytest.mark.parametrize(
    "who",
    [dict(actor_type="api_key"), dict(first_party=False), dict(agent_context=True), dict(is_admin=True)],
)
def test_support_and_view_reads_are_never_delegated_to_other_principals(who):
    everything = {f"console:{a}:read" for a in VIEW}
    for route in [*VIEW_ROUTES, *SUPPORT]:
        assert not cp.role_allows(_p(everything, **who), route), route
