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


def test_console_routes_and_scope_routes_overlap_only_on_dead_api_twins_and_the_admin_actions():
    """The three admin actions are served by the api itself (``require_approver``); the rest are dead twins."""
    from src.api.scopes import ROUTE_SCOPES
    from src.security.console_permissions import ROUTE_PERMISSIONS

    assert set(ROUTE_SCOPES) & set(ROUTE_PERMISSIONS) == {
        "POST /v1/api-keys",
        "DELETE /v1/api-keys/{key_id}",
        "PUT /v1/rules",
        "PUT /v1/config/auto-approve",
        "POST /v1/workflows",
        "PUT /v1/workflows/order",
        "PUT /v1/workflows/{workflow_id}",
        "DELETE /v1/workflows/{workflow_id}",
        "POST /v1/requests/{request_id}/approve",
        "POST /v1/requests/{request_id}/deny",
        "POST /v1/grants/{request_id}/revoke",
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
# Eight areas since 2026-12-23: the four view-only areas are always reported too.
NONE_EVERYWHERE = dict.fromkeys(
    ("api_keys", "rules", "scim_tokens", "account_sync", "audit", "workflows", "requests", "sandboxes"), "none"
)


def test_me_for_a_role_holder(make_client):
    """All eight areas are reported since 2026-12-23 (view-only areas)."""
    scopes = ("console:rules:read", "console:api_keys:read", "console:api_keys:edit")
    body = make_client(**HOLDER, console_scopes=scopes).get("/v1/me").json()
    assert body["permissions"] == {**NONE_EVERYWHERE, "api_keys": "edit", "rules": "read"}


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
    """Each area at its highest level; view areas have no ``edit`` (2026-12-23)."""
    from src.security.console_permissions import AREAS, levels_allowed, scopes_for_levels

    return sorted(scopes_for_levels({a: levels_allowed(a)[-1] for a in AREAS}))


def _every_settings_scope():
    from src.security.console_permissions import SETTINGS_AREAS, scopes_for_levels

    return sorted(scopes_for_levels({a: "edit" for a in SETTINGS_AREAS}))


@pytest.mark.parametrize("method,path", OUTSIDE)
def test_every_console_scope_buys_nothing_outside_settings(make_client, method, path):
    """Settings scopes only since 2026-12-23: view scopes exist to open some of these reads."""
    client = make_client(**HOLDER, console_scopes=_every_settings_scope())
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
    # The write routes are gated by AdminPrincipal, and make_client stubs
    # auth.require_admin, so the route cases above never reach the real
    # dependency. Call it directly. (GET /v1/workflows and
    # GET /v1/admin/sandbox/leases moved to admin_or_role on 2026-12-23: view roles.)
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


# --- View-only areas: the read gates (2026-12-23) -----------------------------
# Every client below drops make_client's dependency overrides, so the caller is
# whatever the middleware verified from the real signed assertion.
VIEWER = dict(HOLDER, email="dana@example.com")
ADMIN = dict(email="admin@example.com", actor_type="oauth_user", first_party=True, is_admin=True)
NON_CONSOLE = {
    "mcp": dict(actor_type="oauth_user", first_party=False),
    "agent": dict(actor_type="oauth_user", first_party=True, agent_context=True),
}
AUDIT = "/v1/audit?from_date=2026-12-01&to_date=2026-12-01"
LEASES = "/v1/admin/sandbox/leases"


def _view(*areas):
    return tuple(f"console:{area}:read" for area in areas)


ALL_VIEWS = _view("audit", "workflows", "requests", "sandboxes")


@pytest.fixture
def signed(make_client):
    def _make(**who):
        client = make_client(**who)
        client.app.dependency_overrides.clear()
        return client

    return _make


@pytest.fixture
def _empty_view_reads(monkeypatch):
    from src.api.routers import audit, sandbox, workflows

    monkeypatch.setattr(audit, "query_audit_events_for_date", lambda *a, **k: ([], None))
    monkeypatch.setattr(workflows, "list_workflows", lambda: [])
    monkeypatch.setattr(sandbox.leases, "admin_page", lambda key: {"items": [], "next_key": None, "pool": {}})


@pytest.mark.parametrize("area,path", [("audit", AUDIT), ("workflows", "/v1/workflows"), ("sandboxes", LEASES)])
def test_a_view_role_opens_its_page_and_nobody_else_does(signed, _empty_view_reads, area, path):
    assert signed(**VIEWER, console_scopes=_view(area)).get(path).status_code == 200
    assert signed(**VIEWER).get(path).status_code == 403
    others = tuple(a for a in ("audit", "workflows", "requests", "sandboxes") if a != area)
    assert signed(**VIEWER, console_scopes=_view(*others)).get(path).status_code == 403
    assert signed(**ADMIN).get(path).status_code == 200


@pytest.mark.parametrize("who", sorted(NON_CONSOLE))
@pytest.mark.parametrize("path", [AUDIT, "/v1/workflows", LEASES])
def test_forged_view_scopes_open_nothing_for_non_console_principals(signed, _empty_view_reads, who, path):
    client = signed(**{**VIEWER, **NON_CONSOLE[who]}, console_scopes=ALL_VIEWS)
    assert client.get(path).status_code == 403


@pytest.mark.parametrize(
    "scopes,status",
    [(["approvals:write"], 403), (["audit:read"], 403), (["approvals:write", "audit:read"], 200)],
)
def test_api_keys_on_the_audit_log_are_unchanged(make_client, monkeypatch, _empty_view_reads, scopes, status):
    from tests.support.web_assertions import authenticate_as_api_key

    client = make_client(unauthenticated=True)
    authenticate_as_api_key(
        monkeypatch,
        client,
        {"key_id": "d" * 16, "owner_email": "bot@example.com", "scopes": scopes, "first_party": True},
    )
    assert client.get(AUDIT).status_code == status


@pytest.mark.parametrize(
    "area,expected",
    [
        ("audit", (200, 403, 403)),
        ("requests", (200, 403, 403)),
        ("workflows", (200, 200, 200)),
        ("sandboxes", (403, 403, 403)),
    ],
)
def test_supporting_lookups_follow_the_view_areas(signed, area, expected):
    client = signed(**VIEWER, console_scopes=_view(area))
    paths = ("/v1/providers?scope=all", "/v1/scim/groups", "/v1/admin/permissions")
    assert tuple(client.get(p).status_code for p in paths) == expected


_WORKFLOW = {"name": "Rule", "priority": 10, "conditions": {"providers_in": ["aws"]}, "action": {"auto_approve": True}}
WRITES = [
    ("POST", "/v1/requests/r-1/approve", None),
    ("POST", "/v1/requests/r-1/deny", {"reason": "no"}),
    ("POST", "/v1/grants/r-1/revoke", {}),
    ("POST", "/v1/workflows", _WORKFLOW),
    ("PUT", "/v1/workflows/order", {"workflow_ids": []}),
    ("PUT", "/v1/workflows/wf_abc123", _WORKFLOW),
    ("DELETE", "/v1/workflows/wf_abc123", None),
    (
        "POST",
        "/v1/requests",
        {
            "provider": "aws",
            "account_id": "1",
            "role": "ReadOnly",
            "justification": "x",
            "requester_email": "bob@example.com",
        },
    ),
]


@pytest.mark.parametrize("method,path,body", WRITES)
def test_a_holder_of_every_view_area_can_write_nothing(signed, method, path, body):
    client = signed(**VIEWER, console_scopes=ALL_VIEWS)
    response = client.request(method, path, json=body, headers={"Idempotency-Key": "k-1"})
    assert response.status_code == 403, response.text


# --- Everyone's requests and grants -------------------------------------------
def _rows():
    from tests.api.test_requests_endpoints import _request

    return [
        _request(request_id="mine", user_email="alice@example.com", created_at="2026-12-01T09:00:00+00:00"),
        _request(request_id="theirs", user_email="malice@example.com", created_at="2026-12-01T08:00:00+00:00"),
        _request(request_id="other", user_email="bob@example.com", created_at="2026-12-01T07:00:00+00:00"),
    ]


@pytest.fixture
def _three_rows(monkeypatch):
    from src.api.routers import requests
    from src.core import grants

    def _page(status, *, limit, start_key=None, **_window):
        if status != "granted":
            return [], None
        return _rows(), (None if start_key else {"request_id": "other"})

    monkeypatch.setattr(requests, "query_requests_by_status", _page)
    monkeypatch.setattr(grants, "list_requests_by_status_newest_first", _page)
    monkeypatch.setattr(requests, "get_access_request", lambda rid: {r.request_id: r for r in _rows()}.get(rid))
    monkeypatch.setattr(requests, "query_audit_events_for_request", lambda *a, **k: [])


def _ids(client, path):
    response = client.get(path)
    assert response.status_code == 200, response.text
    return [i["request_id"] for i in response.json()["items"]]


LISTS = ["/v1/requests", "/v1/grants"]


@pytest.mark.parametrize("path", LISTS)
def test_a_requests_viewer_gets_exactly_the_admin_rows(signed, _three_rows, path):
    viewer = signed(**{**VIEWER, "email": "alice@example.com"}, console_scopes=_view("requests"))
    admin = signed(**ADMIN)
    for query in ("", "?requester=alice", "?requester=bob", "?provider=aws", "?provider=gcp"):
        assert viewer.get(path + query).json() == admin.get(path + query).json()
    assert _ids(viewer, path) == ["mine", "theirs", "other"]
    assert _ids(viewer, path + "?requester=alice") == ["mine", "theirs"]
    assert _ids(viewer, path + "?requester=bob") == ["other"]
    token = viewer.get(path).json()["next_token"]
    assert token
    assert viewer.get(f"{path}?next_token={token}").json() == admin.get(f"{path}?next_token={token}").json()


def test_a_requests_viewer_reads_another_persons_detail(signed, _three_rows):
    viewer = signed(**VIEWER, console_scopes=_view("requests"))
    response = viewer.get("/v1/requests/other")
    assert response.status_code == 200
    assert response.json() == signed(**ADMIN).get("/v1/requests/other").json()


@pytest.mark.parametrize("scopes", [(), _view("audit", "workflows", "sandboxes")])
@pytest.mark.parametrize("path", LISTS)
def test_without_the_requests_area_only_own_rows(signed, _three_rows, path, scopes):
    client = signed(**{**VIEWER, "email": "alice@example.com"}, console_scopes=scopes)
    for query in ("", "?requester=malice", "?requester=alice@", "?requester=bob"):
        assert _ids(client, path + query) == ["mine"]
    assert client.get("/v1/requests/theirs").status_code == 404


@pytest.mark.parametrize("who", sorted(NON_CONSOLE))
@pytest.mark.parametrize("path", LISTS)
def test_forged_requests_scope_does_not_widen_non_console_principals(signed, _three_rows, who, path):
    base = {**VIEWER, **NON_CONSOLE[who], "email": "alice@example.com"}
    plain = signed(**base)
    forged = signed(**base, console_scopes=_view("requests"))
    assert _ids(forged, path) == _ids(plain, path) == ["mine"]
    assert forged.get("/v1/requests/theirs").status_code == 404


# --- API keys never get anything from a view scope ----------------------------
def _sign_as_key_with_view_scopes(make_client, monkeypatch, scopes):
    """A key assertion that carries console scopes the key factory would have stripped."""
    import dataclasses

    from src.api import auth
    from src.api.principal import principal_from_key_record
    from src.security.web_ingress import WebIdentity
    from tests.support.web_assertions import install_assertion_hook, minting

    client = make_client(unauthenticated=True)
    identity = WebIdentity.from_principal(
        principal_from_key_record(
            {"key_id": "e" * 16, "owner_email": "alice@example.com", "scopes": scopes, "first_party": True}
        )
    )
    identity = dataclasses.replace(identity, scopes=tuple(sorted({*identity.scopes, *ALL_VIEWS})))
    context = minting()
    minter = context.__enter__()
    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier)
    install_assertion_hook(client, minter, identity)
    return client, context


@pytest.fixture
def forged_key(make_client, monkeypatch):
    client, context = _sign_as_key_with_view_scopes(make_client, monkeypatch, ["requests:read", "audit:read"])
    yield client
    context.__exit__(None, None, None)


@pytest.mark.parametrize(
    "path",
    [AUDIT, "/v1/workflows", LEASES, "/v1/providers?scope=all", "/v1/scim/groups", "/v1/admin/permissions"],
)
def test_an_api_key_with_view_scopes_opens_no_admin_read(forged_key, _empty_view_reads, path):
    assert forged_key.get(path).status_code == 403


@pytest.mark.parametrize("path", LISTS)
def test_an_api_key_with_view_scopes_sees_only_its_owners_rows(forged_key, _three_rows, path):
    assert _ids(forged_key, path) == ["mine"]
    assert _ids(forged_key, path + "?requester=malice") == ["mine"]
    assert forged_key.get("/v1/requests/theirs").status_code == 404


# --- The audit log for a viewer -----------------------------------------------
def test_an_audit_viewer_gets_the_admin_rows_filters_and_pages(signed, monkeypatch):
    from src.api.routers import audit
    from tests.api.test_audit_endpoint import _event

    def _row(event_id, **extra):
        return _event(event_id=event_id, date="2026-12-01", event_time="2026-12-01T10:00:00+00:00", **extra)

    def _page(day, *, limit, start_key=None):
        if start_key:
            return [_row("e3")], None
        return [_row("e1"), _row("e2", actor="bob@example.com")], {"date": day, "timestamp": "t#e2"}

    monkeypatch.setattr(audit, "query_audit_events_for_date", _page)
    viewer = signed(**VIEWER, console_scopes=_view("audit"))
    admin = signed(**ADMIN)

    for query in ("", "&actor=bob@example.com", "&action=request.approved", "&action=request.denied"):
        assert viewer.get(AUDIT + query).json() == admin.get(AUDIT + query).json()
    first = viewer.get(AUDIT).json()
    assert sorted(i["event_id"] for i in first["items"]) == ["e1", "e2"]
    assert [i["event_id"] for i in viewer.get(AUDIT + "&actor=bob@example.com").json()["items"]] == ["e2"]
    second = viewer.get(f"{AUDIT}&next_token={first['next_token']}")
    assert second.status_code == 200, second.text
    assert [i["event_id"] for i in second.json()["items"]] == ["e3"]
    assert second.json()["next_token"] is None
