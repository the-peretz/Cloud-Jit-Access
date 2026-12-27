from types import SimpleNamespace as P

import pytest

from src.security import console_permissions as cp

HUMAN = dict(actor_type="oauth_user", first_party=True, agent_context=False, is_admin=False)


def _p(scopes=(), **kw):
    return P(**{**HUMAN, **kw, "scopes": frozenset(scopes)})


def test_vocabulary_is_the_spec_vocabulary():
    assert cp.AREAS == ("api_keys", "rules", "scim_tokens", "account_sync")
    assert cp.LEVELS == ("none", "read", "edit")
    assert cp.ADMIN_EQUIVALENT == {("rules", "edit"), ("scim_tokens", "edit")}
    assert cp.DELEGATED_KEY_SCOPES == {"requests:create", "requests:read"}


def test_edit_implies_read_in_scopes():
    assert cp.scopes_for_levels({"api_keys": "edit", "rules": "read", "scim_tokens": "none"}) == {
        "console:api_keys:read",
        "console:api_keys:edit",
        "console:rules:read",
    }


@pytest.mark.parametrize("levels", [{"audit": "read"}, {"rules": "write"}, {"rules": "admin"}])
def test_unknown_area_or_level_is_rejected(levels):
    with pytest.raises(ValueError):
        cp.scopes_for_levels(levels)


@pytest.mark.parametrize("area,level", [("audit", "read"), ("rules", "none"), ("rules", "admin")])
def test_scope_for_rejects_bad_input(area, level):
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
    everything = cp.scopes_for_levels({a: "edit" for a in cp.AREAS})
    assert not cp.role_allows(_p(everything, **who), "GET /v1/rules")
    assert cp.delegated_levels(_p(everything, **who)) == {a: "none" for a in cp.AREAS}


def test_admin_effective_levels_are_edit_everywhere_and_never_delegated():
    admin = _p(is_admin=True)
    assert cp.effective_levels(admin) == {a: "edit" for a in cp.AREAS}
    assert cp.delegated_levels(admin) == {a: "none" for a in cp.AREAS}


def test_strip_removes_only_console_scopes():
    assert cp.strip_console_scopes({"requests:read", "console:rules:edit"}) == {"requests:read"}


def test_unknown_route_key_is_a_programming_error():
    with pytest.raises(KeyError):
        cp.role_allows(_p(), "GET /v1/audit")


def test_console_human_agrees_with_the_github_rule():
    from src.security.web_github import is_console_human as github_rule

    for kw in ({}, dict(actor_type="api_key"), dict(first_party=False), dict(agent_context=True)):
        assert cp.is_console_human(_p(**kw)) == github_rule(_p(**kw))
