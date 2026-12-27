"""Rules-area / scim-token reads on the api admit a console role holder."""

import pytest

RULES_READS = ["/v1/rules", "/v1/admin/permissions", "/v1/scim/groups", "/v1/providers?scope=all"]
HOLDER = dict(email="dana@example.com", actor_type="oauth_user", first_party=True, is_admin=False)


@pytest.fixture(autouse=True)
def _empty_core_reads(monkeypatch):
    from src.api.routers import accounts, rules, scim_admin

    monkeypatch.setattr(rules, "get_ruleset", lambda: None)
    monkeypatch.setattr(rules, "list_group_records", lambda: [])
    monkeypatch.setattr(scim_admin, "list_group_records", lambda: [])
    monkeypatch.setattr(scim_admin, "list_user_records", lambda: [])
    monkeypatch.setattr(scim_admin, "list_scim_tokens", lambda: [])
    monkeypatch.setattr(scim_admin, "latest_scim_push_at", lambda: None)
    monkeypatch.setattr(accounts, "get_accounts_by_provider", lambda *a, **k: [])
    monkeypatch.setattr(accounts, "_role_catalog", lambda *a, **k: {})
    monkeypatch.setattr(accounts, "configured_permission_names", lambda *a, **k: set())


@pytest.mark.parametrize("path", RULES_READS)
@pytest.mark.parametrize(
    "scopes,status",
    [
        ((), 403),
        (("console:rules:read",), 200),
        (("console:rules:read", "console:rules:edit"), 200),
        (("console:api_keys:edit", "console:api_keys:read"), 403),
    ],
)
def test_rules_reads_follow_the_rules_level(make_client, path, scopes, status):
    assert make_client(**HOLDER, console_scopes=scopes).get(path).status_code == status


@pytest.mark.parametrize("path", RULES_READS)
@pytest.mark.parametrize(
    "who",
    [
        dict(actor_type="oauth_user", first_party=False),
        dict(actor_type="oauth_user", first_party=True, agent_context=True),
    ],
)
def test_non_console_principals_holding_rules_scopes_are_refused(make_client, path, who):
    client = make_client(**{**HOLDER, **who}, console_scopes=("console:rules:read",))
    assert client.get(path).status_code == 403


@pytest.mark.parametrize("path", RULES_READS)
def test_full_admin_unchanged(make_client, path):
    client = make_client(email="admin@example.com", actor_type="oauth_user", first_party=True, is_admin=True)
    assert client.get(path).status_code == 200


@pytest.mark.parametrize("path", ["/v1/scim/groups", "/v1/scim-tokens", "/v1/scim/health"])
def test_scim_reads_still_admit_an_admin_api_key(make_client, path):
    assert make_client(actor_type="api_key", first_party=True, is_admin=True).get(path).status_code == 200


@pytest.mark.parametrize(
    "path,scopes,status",
    [
        ("/v1/scim-tokens", ("console:rules:read",), 403),
        ("/v1/scim/health", ("console:rules:read",), 403),
        ("/v1/scim-tokens", ("console:scim_tokens:read",), 200),
        ("/v1/scim/health", ("console:scim_tokens:read",), 200),
        ("/v1/scim/groups", ("console:scim_tokens:read",), 403),
    ],
)
def test_scim_reads_are_split_by_area(make_client, path, scopes, status):
    assert make_client(**HOLDER, console_scopes=scopes).get(path).status_code == status


def test_accounts_is_already_open_to_every_signed_in_human(make_client):
    assert make_client(**HOLDER).get("/v1/accounts").status_code == 200


# --- Task 6: SCIM-token and account-sync routes ------------------------------

API_SERVED = {
    "GET /v1/rules",
    "GET /v1/admin/permissions",
    "GET /v1/scim/groups",
    "GET /v1/scim-tokens",
    "GET /v1/scim/health",
    "POST /v1/scim-tokens",
    "DELETE /v1/scim-tokens/{token_id}",
    "GET /v1/admin/account-sync",
    "POST /v1/admin/account-sync",
}


def test_console_routes_and_scope_routes_overlap_only_on_dead_api_twins():
    from src.api.scopes import ROUTE_SCOPES
    from src.security.console_permissions import ROUTE_PERMISSIONS

    assert set(ROUTE_SCOPES) & set(ROUTE_PERMISSIONS) == {
        "POST /v1/api-keys",
        "DELETE /v1/api-keys/{key_id}",
        "PUT /v1/rules",
        "PUT /v1/config/auto-approve",
    }


def test_every_api_served_permission_route_is_mounted():
    from src.api.app import create_app
    from tests.api.test_scope_matrix import _iter_routes

    mounted = set()
    for route in _iter_routes(create_app().router):
        for method in getattr(route, "methods", None) or ():
            mounted.add(f"{method} {getattr(route, 'path', '')}")
    assert API_SERVED <= mounted
    assert "GET /v1/providers" in mounted  # "GET /v1/providers?scope=all" is the same route


AREA_ROUTES = {
    "scim_tokens": [
        ("GET", "/v1/scim-tokens", 200),
        ("GET", "/v1/scim/health", 200),
        ("POST", "/v1/scim-tokens", 201),
        ("DELETE", "/v1/scim-tokens/" + "a" * 16, 204),
    ],
    "account_sync": [("GET", "/v1/admin/account-sync", 200), ("POST", "/v1/admin/account-sync", 202)],
}


@pytest.fixture
def _mutation_stubs(monkeypatch):
    from src.api.routers import account_sync, scim_admin

    monkeypatch.setattr(
        scim_admin,
        "create_scim_token",
        lambda who: ({"token_id": "a" * 16, "created_at": "2026-12-01T00:00:00Z"}, "scim_" + "a" * 16 + "_x"),
    )
    monkeypatch.setattr(scim_admin, "revoke_scim_token", lambda token_id, who: True)
    monkeypatch.setattr(
        account_sync,
        "request_account_sync",
        lambda **kw: {"status": "queued", "requested_at": "A", "cooldown_until": "B"},
    )
    monkeypatch.setattr(
        account_sync,
        "account_sync_status",
        lambda: {"last_requested": None, "cooldown_until": None, "providers": []},
    )


@pytest.mark.parametrize(
    "area,method,path,ok",
    [(a, m, p, s) for a, rs in AREA_ROUTES.items() for m, p, s in rs],
)
@pytest.mark.parametrize("level", ["none", "read", "edit"])
def test_role_holder_level_matrix(make_client, _mutation_stubs, area, method, path, ok, level):
    from src.security.console_permissions import scopes_for_levels

    scopes = tuple(scopes_for_levels({area: level}))
    response = make_client(**HOLDER, console_scopes=scopes).request(method, path)
    allowed = (method == "GET" and level != "none") or level == "edit"
    assert response.status_code == (ok if allowed else 403), response.text


@pytest.mark.parametrize("path", ["/v1/scim-tokens", "/v1/scim/health", "/v1/scim/groups"])
def test_non_admin_api_key_with_console_scopes_is_refused_on_scim_reads(make_client, path):
    client = make_client(
        actor_type="api_key",
        first_party=True,
        is_admin=False,
        console_scopes=("console:scim_tokens:read", "console:scim_tokens:edit", "console:rules:read"),
    )
    assert client.get(path).status_code == 403


WHO = {
    "api_key_admin": dict(actor_type="api_key", first_party=True, is_admin=True),
    "mcp_admin": dict(actor_type="oauth_user", first_party=False, is_admin=True),
    "agent_admin": dict(actor_type="oauth_user", first_party=True, is_admin=True, agent_context=True),
}


@pytest.mark.parametrize("who", sorted(WHO))
@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/v1/scim-tokens"),
        ("DELETE", "/v1/scim-tokens/" + "a" * 16),
        ("POST", "/v1/admin/account-sync"),
        ("GET", "/v1/admin/account-sync"),
    ],
)
def test_scim_and_sync_mutations_still_refuse_non_console_credentials(make_client, _mutation_stubs, who, method, path):
    client = make_client(
        **{**HOLDER, **WHO[who]}, console_scopes=("console:scim_tokens:edit", "console:account_sync:edit")
    )
    assert client.request(method, path).status_code == 403


def test_role_holder_is_the_audit_actor_for_a_scim_mint(make_client, monkeypatch):
    from unittest.mock import patch

    client = make_client(**HOLDER, console_scopes=("console:scim_tokens:read", "console:scim_tokens:edit"))
    with (
        patch("src.api.scim.tokens._scim_tokens_core.put_scim_token_record"),
        patch("src.api.scim.tokens.emit") as emit,
    ):
        response = client.post("/v1/scim-tokens")
    assert response.status_code == 201, response.text
    assert emit.call_args.args[:3] == ("scim.token_created", "dana@example.com", "user")


def test_role_holder_is_the_audit_actor_for_sync_now(make_client):
    from unittest.mock import patch

    client = make_client(**HOLDER, console_scopes=("console:account_sync:read", "console:account_sync:edit"))
    with (
        patch("src.core.account_sync._recent_sync_rows", return_value=([], None)),
        patch("src.core.account_sync.enqueue_account_sync"),
        patch("src.core.account_sync.audit.emit", return_value={"ok": 1}) as emit,
    ):
        response = client.post("/v1/admin/account-sync")
    assert response.status_code == 202, response.text
    assert emit.call_args.args[:3] == ("sync.requested", "dana@example.com", "oauth_user")


# --- Task 9: GET /v1/me reports per-area permissions -------------------------
NONE_EVERYWHERE = {"api_keys": "none", "rules": "none", "scim_tokens": "none", "account_sync": "none"}


def test_me_for_a_role_holder(make_client):
    scopes = ("console:rules:read", "console:api_keys:read", "console:api_keys:edit")
    body = make_client(**HOLDER, console_scopes=scopes).get("/v1/me").json()
    assert body["permissions"] == {"api_keys": "edit", "rules": "read", "scim_tokens": "none", "account_sync": "none"}


def test_me_for_a_full_admin_is_edit_everywhere(make_client):
    client = make_client(email="admin@example.com", actor_type="oauth_user", first_party=True, is_admin=True)
    assert client.get("/v1/me").json()["permissions"] == {a: "edit" for a in NONE_EVERYWHERE}


def test_me_for_a_plain_user_is_none_everywhere(make_client):
    assert make_client(**HOLDER).get("/v1/me").json()["permissions"] == NONE_EVERYWHERE


@pytest.mark.parametrize(
    "who",
    [
        dict(actor_type="oauth_user", first_party=False),
        dict(actor_type="oauth_user", first_party=True, agent_context=True),
    ],
)
def test_me_ignores_console_scopes_on_non_console_principals(make_client, who):
    client = make_client(**{**HOLDER, **who}, console_scopes=("console:rules:edit", "console:api_keys:read"))
    assert client.get("/v1/me").json()["permissions"] == NONE_EVERYWHERE


# --- Task 10: console scopes buy nothing outside the Settings areas ----------
OUTSIDE = [
    ("GET", "/v1/audit?from_date=2026-12-01&to_date=2026-12-01"),
    ("POST", "/v1/requests/r-1/approve"),
    ("POST", "/v1/requests/r-1/deny"),
    ("POST", "/v1/grants/r-1/revoke"),
    ("GET", "/v1/workflows"),
    ("GET", "/v1/admin/sandbox/leases"),
]


def _every_console_scope():
    from src.security.console_permissions import AREAS, scopes_for_levels

    return sorted(scopes_for_levels({a: "edit" for a in AREAS}))


@pytest.mark.parametrize("method,path", OUTSIDE)
def test_every_console_scope_buys_nothing_outside_settings(make_client, method, path):
    client = make_client(**HOLDER, console_scopes=_every_console_scope())
    assert client.request(method, path, json={}).status_code == 403


def test_role_holder_cannot_reach_the_admin_branch_of_has_scope():
    from src.api.principal import ApiPrincipal

    principal = ApiPrincipal(
        actor="dana@example.com",
        actor_type="user",
        email="dana@example.com",
        scopes=frozenset(_every_console_scope()),
        is_admin=False,
        first_party=True,
    )
    assert principal.has_scope("approvals:write") is False


def test_real_api_require_admin_refuses_a_maximal_console_holder(monkeypatch):
    # GET /v1/workflows and GET /v1/admin/sandbox/leases are gated only by
    # AdminPrincipal, and make_client stubs auth.require_admin, so the route
    # cases above never reach the real dependency. Call it directly.
    from src.api import auth
    from src.core.errors import NotAuthorized

    holder = auth.Principal(
        email=HOLDER["email"],
        actor_type="oauth_user",
        is_admin=False,
        claims={"email": HOLDER["email"]},
        first_party=True,
        agent_context=False,
        scopes=frozenset(_every_console_scope()),
    )
    monkeypatch.setattr(auth, "require_principal", lambda request: holder)
    with pytest.raises(NotAuthorized):
        auth.require_admin(object())
