"""Default-deny: every mutating /v1 route must declare a scope.

**Route enumeration note.** The installed FastAPI/Starlette wraps each
``app.include_router(...)`` call in an internal ``_IncludedRouter`` node
rather than flattening child routes onto ``app.routes`` directly -- a plain
``for route in app.routes`` (as the original brief sketch assumed) finds only
the three FastAPI-internal docs/openapi routes and none of this app's own
``/v1/...`` endpoints. ``_iter_routes`` below recurses into
``route.original_router.routes`` for that wrapper shape so every real,
registered route is actually visited.
"""

import pathlib
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.api.keys import SCOPES
from src.api.scopes import HUMAN_ONLY_ROUTES, ROUTE_SCOPES
from src.security.console_permissions import ROUTE_PERMISSIONS

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _iter_routes(router):
    """Yield every leaf route reachable from ``router``, recursing through
    the ``_IncludedRouter`` wrapper ``app.include_router(...)`` produces."""
    for route in router.routes:
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _iter_routes(nested)
        else:
            yield route


@pytest.fixture(scope="module")
def app():
    return create_app()


def test_route_enumeration_actually_finds_the_real_v1_routes(app):
    """Guard the guard: prove _iter_routes sees real app routes, not just the
    FastAPI-internal docs/openapi ones -- otherwise the default-deny test
    below would trivially pass by finding nothing to check."""
    paths = {getattr(route, "path", None) for route in _iter_routes(app.router)}
    assert "/v1/requests" in paths
    assert "/v1/requests/{request_id}/approve" in paths


def test_every_mutating_route_declares_a_scope(app):
    undeclared = []
    for route in _iter_routes(app.router):
        methods = getattr(route, "methods", set()) or set()
        path = getattr(route, "path", "")
        if not (methods & MUTATING_METHODS) or not path.startswith("/v1"):
            continue
        for method in methods & MUTATING_METHODS:
            key = f"{method} {path}"
            if key not in ROUTE_SCOPES and key not in ROUTE_PERMISSIONS:
                undeclared.append(key)
    assert undeclared == [], f"routes missing a scope declaration (default-deny): {undeclared}"


def test_console_scopes_never_enter_the_key_scope_matrix():
    assert not any(str(scope).startswith("console:") for scope in ROUTE_SCOPES.values())
    assert not any(str(scope).startswith("console:") for scope in SCOPES)
    for key in (
        "POST /v1/scim-tokens",
        "DELETE /v1/scim-tokens/{token_id}",
        "POST /v1/admin/account-sync",
    ):
        assert key not in ROUTE_SCOPES
        assert key in ROUTE_PERMISSIONS


def test_the_role_admitting_dependency_guards_exactly_the_three_actions(app):
    """``require_approver`` lets a console role stand in for ``approvals:write``; no other route may use it."""

    def _gates(dependant):
        for dependency in dependant.dependencies:
            yield getattr(dependency.call, "__qualname__", "")
            yield from _gates(dependency)

    guarded = {
        f"{method} {route.path}"
        for route in _iter_routes(app.router)
        if getattr(route, "dependant", None) is not None
        and any(name.startswith("require_approver.") for name in _gates(route.dependant))
        for method in route.methods
    }
    assert guarded == {
        "POST /v1/requests/{request_id}/approve",
        "POST /v1/requests/{request_id}/deny",
        "POST /v1/grants/{request_id}/revoke",
    }
    for key in guarded:
        assert ROUTE_SCOPES[key] == "approvals:write"
        assert ROUTE_PERMISSIONS[key] == ("requests", "edit")


def test_declared_scopes_are_all_known(app):
    unknown = {scope for scope in ROUTE_SCOPES.values() if scope not in SCOPES}
    assert unknown == set()


@pytest.mark.parametrize(
    "route_key,expected",
    [
        ("POST /v1/requests", "requests:create"),
        ("POST /v1/requests/{request_id}/approve", "approvals:write"),
        ("POST /v1/requests/{request_id}/deny", "approvals:write"),
        ("POST /v1/grants/{request_id}/revoke", "approvals:write"),
        ("POST /v1/sandbox/leases", "requests:create"),
        ("POST /v1/sandbox/leases/{lease_id}/extend", "requests:create"),
    ],
)
def test_scope_matrix_is_pinned(route_key, expected):
    assert ROUTE_SCOPES[route_key] == expected


def test_human_only_routes_are_declared_and_coupled_to_route_scopes():
    """Reviewer-flagged finding: ROUTE_SCOPES declares "approvals:write" for
    the two key-management routes (Task 7's POST /v1/api-keys and DELETE
    /v1/api-keys/{key_id}) because the default-deny matrix requires SOME
    scope -- but that scope is necessary, NOT sufficient. A key must never
    mint or revoke keys regardless of what it holds (privilege containment:
    an approvals:write key could otherwise mint itself a fresh key or revoke
    the very key being used to shut it down). HUMAN_ONLY_ROUTES is the
    structural pin: it must be non-empty, must name exactly the two
    key-management routes, and must always be a subset of ROUTE_SCOPES so the
    two declarations cannot silently drift apart for a future implementer."""
    assert HUMAN_ONLY_ROUTES == {
        "POST /v1/api-keys",
        "DELETE /v1/api-keys/{key_id}",
        # Plan 2 Task 7 (ruling 18): a sandbox is requested by a signed-in person only.
        "POST /v1/sandbox/leases",
        "POST /v1/sandbox/leases/{lease_id}/extend",
    }
    assert HUMAN_ONLY_ROUTES <= set(ROUTE_SCOPES)


class TestEndToEndScopeEnforcementOnRealRoutes:
    """The matrix above is a *declaration*; these prove ``require_scope`` is
    actually wired to the real routes it declares -- through the real
    ``create_app()``, the real ``PrincipalMiddleware``, and a real (stubbed
    only at the ``key_store.authenticate`` seam) ``cab_`` credential. A
    declaration with nothing enforcing it would still pass every test above.
    """

    KEY_RECORD = {
        "key_id": "b" * 16,
        "owner_email": "agent@acme.example",
        "scopes": ["requests:read"],  # deliberately NOT requests:create
    }
    CREDENTIAL = f"cab_{'b' * 16}_secret"

    @pytest.fixture
    def client(self, app):
        return TestClient(app, raise_server_exceptions=False)

    def test_under_scoped_key_is_403_on_post_requests(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=self.KEY_RECORD),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.post(
                "/v1/requests",
                json={"provider": "aws", "account_id": "1", "role": "ReadOnly", "justification": "x"},
                headers={"Authorization": f"Bearer {self.CREDENTIAL}", "Idempotency-Key": "tok-scope-test"},
            )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_under_scoped_key_is_403_on_audit(self, client):
        """Closes the gap an approvals:write-scoped key would otherwise have:
        without require_scope("audit:read") here, an admin-equivalent key
        could read the audit log holding only approvals:write."""
        record = dict(self.KEY_RECORD, scopes=["approvals:write"])
        with (
            patch("src.api.auth.key_store.authenticate", return_value=record),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.get(
                "/v1/audit?from_date=2026-08-08&to_date=2026-08-08",
                headers={"Authorization": f"Bearer {self.CREDENTIAL}"},
            )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_correctly_scoped_key_reaches_the_route(self, client):
        record = dict(self.KEY_RECORD, scopes=["requests:create"])
        with (
            patch("src.api.auth.key_store.authenticate", return_value=record),
            patch("src.api.auth.key_store.touch_last_used"),
            patch("src.api.routers.write_requests.create_request") as mock_create,
            patch("src.api.routers.write_requests.get_slack_client"),
        ):
            from unittest.mock import MagicMock

            mock = MagicMock()
            mock.request_id = "r-1"
            mock.status = "pending"
            mock.source = "api"
            mock_create.return_value = mock
            response = client.post(
                "/v1/requests",
                json={"provider": "aws", "account_id": "1", "role": "ReadOnly", "justification": "x"},
                headers={"Authorization": f"Bearer {self.CREDENTIAL}", "Idempotency-Key": "tok-scope-test-2"},
            )
        assert response.status_code == 201

    def test_requests_create_only_key_is_403_on_deny(self, client):
        """Optional minor from review: the three approvals:write route gates
        on approve/deny/revoke were wired but never individually pinned by an
        end-to-end test -- test_under_scoped_key_is_403_on_post_requests only
        proves POST /v1/requests. A requests:create-only key must not be able
        to deny a request."""
        record = dict(self.KEY_RECORD, scopes=["requests:create"])
        with (
            patch("src.api.auth.key_store.authenticate", return_value=record),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.post(
                "/v1/requests/r-1/deny",
                json={"reason": "not justified"},
                headers={"Authorization": f"Bearer {self.CREDENTIAL}"},
            )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"


class TestReadRouteScopeEnforcement:
    """Important finding from review: requests:read was declared as a real
    scope in src/api/keys.py's SCOPES set but enforced on ZERO routes. Because
    ``is_admin`` on ``ApiPrincipal`` is True for ANY key holding
    ``approvals:write`` (see principal.py::principal_from_key_record), and
    GET /v1/requests, GET /v1/requests/{id}, and GET /v1/grants all branch on
    ``principal.is_admin`` to decide whether to see EVERY user's rows, an
    approvals:write-only key (minted only to approve/deny/revoke) could read
    every requester's requests and grants org-wide with no requests:read
    scope at all -- a real read-side privilege escalation, not merely an
    unused label.

    Fixed by wiring ``require_scope("requests:read")`` onto exactly these
    three routes (the ``CurrentPrincipal`` reads that expose OTHER users'
    records). ``GET /v1/accounts``/``GET /v1/roles`` are deliberately left
    ungated: both are shared catalog/picker data with no per-user records
    (accounts.py's own module docstring), so there is no cross-user read to
    gate. ``GET /v1/me`` is the caller's own identity echo, also with no
    cross-user surface. ``require_scope`` is the SAME dependency already
    proven to leave a human's authorization untouched (it always passes for
    ``actor_type == "user"``), so the non-admin-human check below is the
    no-regression proof, not merely a sanity check.
    """

    APPROVALS_ONLY_KEY = {
        "key_id": "c" * 16,
        "owner_email": "approver-bot@acme.example",
        "scopes": ["approvals:write"],  # is_admin=True, but NOT requests:read
    }
    READ_SCOPED_KEY = {
        "key_id": "d" * 16,
        "owner_email": "reader-bot@acme.example",
        "scopes": ["requests:read"],
    }
    APPROVALS_ONLY_CREDENTIAL = f"cab_{'c' * 16}_secret"
    READ_SCOPED_CREDENTIAL = f"cab_{'d' * 16}_secret"

    @pytest.fixture
    def client(self, app):
        return TestClient(app, raise_server_exceptions=False)

    @pytest.fixture(autouse=True)
    def _empty_reads(self):
        """No real Dynamo call should happen in ANY of these cases: a 403
        must short-circuit before core is ever reached, and the 200 cases
        only need to prove reachability, not real data. Patching return
        ([], None)/[] proves both -- a stray call would raise (real dynamo,
        unconfigured) rather than silently returning real rows."""
        with (
            patch(
                "src.api.routers.requests.query_requests_by_status",
                return_value=([], None),
            ),
            patch("src.api.routers.grants.list_active_grants", return_value=([], None)),
        ):
            yield

    @pytest.mark.parametrize("path", ["/v1/requests", "/v1/grants"])
    def test_approvals_only_key_is_403_without_requests_read(self, client, path):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=self.APPROVALS_ONLY_KEY),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.get(path, headers={"Authorization": f"Bearer {self.APPROVALS_ONLY_CREDENTIAL}"})
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_approvals_only_key_is_403_on_request_detail(self, client):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=self.APPROVALS_ONLY_KEY),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.get(
                "/v1/requests/r-1",
                headers={"Authorization": f"Bearer {self.APPROVALS_ONLY_CREDENTIAL}"},
            )
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    @pytest.mark.parametrize("path", ["/v1/requests", "/v1/grants"])
    def test_requests_read_key_is_allowed(self, client, path):
        with (
            patch("src.api.auth.key_store.authenticate", return_value=self.READ_SCOPED_KEY),
            patch("src.api.auth.key_store.touch_last_used"),
        ):
            response = client.get(path, headers={"Authorization": f"Bearer {self.READ_SCOPED_CREDENTIAL}"})
        assert response.status_code == 200

    @pytest.mark.parametrize("path", ["/v1/requests", "/v1/grants"])
    def test_non_admin_human_jwt_is_unaffected_by_the_new_gate(self, path, make_client):
        """The no-regression proof: a plain non-admin human, exactly as
        every pre-existing router test exercises them, must keep getting 200
        -- require_scope("requests:read") always passes actor_type == "user"
        regardless of scopes, which humans never carry."""
        client = make_client(email="alice@acme.example", is_admin=False)
        response = client.get(path)
        assert response.status_code == 200


def test_no_secret_material_referenced_in_api_logging():
    """Constraint: secrets never logged. Grep the API package for the obvious sins.

    Anti-vacuity guard: ``api_dir`` is derived from ``parents[2]`` off this
    file's own path, so a future move of this test file (or of ``src/api/``)
    could silently make ``rglob`` walk an empty/nonexistent directory, and
    the assertion below would then pass forever having checked nothing. The
    two asserts before it pin that the walk actually visited real files,
    including a specific file (``auth.py``) known to exist in the package --
    the same "guard the guard" shape ``test_route_enumeration_actually_finds_the_real_v1_routes``
    already uses for this file's route-enumeration helper.
    """
    api_dir = pathlib.Path(__file__).resolve().parents[2] / "src" / "api"
    scanned = sorted(api_dir.rglob("*.py"))
    assert scanned, f"no .py files found under {api_dir} -- the grep below would be vacuous"
    assert any(path.name == "auth.py" for path in scanned), (
        f"expected src/api/auth.py among the scanned files, got: {[p.name for p in scanned]}"
    )

    offenders = []
    for path in scanned:
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            if "log" in line and any(token in line for token in ("full_key", "hashed_secret", ".secret", "salt")):
                offenders.append(f"{path.name}:{number}")
    assert offenders == [], f"possible secret logging: {offenders}"
