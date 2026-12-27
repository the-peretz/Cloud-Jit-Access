"""Admin CRUD + reorder for ``/v1/workflows``.

**Patch targets are the ROUTER's module bindings, not the origin modules.**
``src/api/routers/workflows.py`` does ``from src.core.workflows import
list_workflows, put_workflow, ...``, so the name the route actually calls is
``src.api.routers.workflows.put_workflow`` -- the same binding trap
``test_policies_router.py`` documents and this file mirrors exactly.

**Audit is patched at ``src.core.audit.put_audit_event``, never at ``emit``.**
``emit`` validates the action against the CLOSED ``ACTIONS`` frozenset and
silently drops anything absent from it; patching ``emit`` would make a
typo'd action name pass green while writing nothing in production.

**The actor gate (Ruling 22).** ``_require_workflow_admin_actor`` admits an
``api_key`` principal and an ``oauth_user`` principal ONLY when
``first_party`` is also true; a non-first-party ``oauth_user`` (a DCR/MCP
client) is refused regardless of ``is_admin``/scope. ``TestAuthorization``
below proves both admits and the one refusal, mirroring
``tests/api/oauth/test_first_party_client.py``'s paired MCP-403 shape but
built on this file's plain ``make_client`` fixture (not the oauth-folder's
shadowed one), per the brief: ``make_client`` is a fixture requested as an
argument and called with kwargs.
"""

from unittest.mock import patch

import pytest


def _row(**overrides) -> dict:
    record = {
        "workflow_id": "wf_abc123",
        "name": "Fast-track team-dspm",
        "description": None,
        "enabled": True,
        "priority": 10,
        "trigger": "request_created",
        "conditions": {"requester_group_ids": ["11111111-1111-4111-8111-111111111111"]},
        "action": {"auto_approve": True, "duration_hours": 4},
        "created_by": "admin@acme.example",
        "created_at": "2026-08-16T00:00:00+00:00",
        "updated_by": "admin@acme.example",
        "updated_at": "2026-08-16T00:00:00+00:00",
    }
    record.update(overrides)
    return record


@pytest.fixture
def admin(make_client):
    """Post-JWT-deletion the realistic authoring admin is an ``oauth_user``
    with ``first_party=True`` (Ruling 22) -- ``actor_type="user"`` is
    production-unreachable (``src/api/scopes.py``'s own docstring), so a
    plain-``"user"`` fixture here would exercise a principal shape that
    cannot exist in production."""
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


@pytest.fixture
def non_admin(make_client):
    return make_client(email="alice@acme.example", is_admin=False)


@pytest.fixture
def mcp_oauth_principal(make_client):
    """A DCR/MCP client's admin oauth token: ``oauth_user`` + ``is_admin`` but
    NOT ``first_party``. Holds ``approvals:write`` for approve/deny -- must
    still be refused authorship of the rules an approval is judged against."""
    return make_client(email="agent@acme.example", is_admin=True, actor_type="oauth_user", first_party=False)


@pytest.fixture
def first_party_admin(make_client):
    """The web console's own admin (Tasks 11-12): ``oauth_user`` +
    ``first_party=True`` + ``is_admin``. Must be admitted -- if this fails,
    the Workflows page is a read-only decoration for its own admins."""
    return make_client(email="console-admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


@pytest.fixture
def api_key_admin(make_client):
    """An admin API key. Must be admitted -- Task 10's requirement differs
    from api_keys.py's own gate, which deliberately excludes api_key."""
    return make_client(email="svc@acme.example", is_admin=True, actor_type="api_key")


class TestListing:
    def test_it_returns_workflows_in_priority_order(self, admin):
        rows = [_row(workflow_id="wf_2", priority=20), _row(workflow_id="wf_1", priority=10)]
        with patch("src.api.routers.workflows.list_workflows", return_value=rows):
            response = admin.get("/v1/workflows")
        assert response.status_code == 200
        body = response.json()
        assert body["next_token"] is None
        assert [item["workflow_id"] for item in body["items"]] == ["wf_2", "wf_1"]

    def test_an_empty_table_returns_an_empty_list_not_a_404(self, admin):
        with patch("src.api.routers.workflows.list_workflows", return_value=[]):
            response = admin.get("/v1/workflows")
        assert response.status_code == 200
        assert response.json() == {"items": [], "next_token": None}

    def test_a_non_admin_is_refused(self, non_admin):
        with patch("src.api.routers.workflows.list_workflows", return_value=[]):
            response = non_admin.get("/v1/workflows")
        assert response.status_code == 403


# ---------------------------------------------------------------------------
# BLOCKER 1 (WRITE SIDE): THE FOUR WRITE ROUTES NO LONGER AUTHOR ANYTHING.
# ---------------------------------------------------------------------------
#
# The workflow rows are an input the GitHub authority evaluates -- they decide
# whether a grant needs a human -- and they now live in PROTECTED storage that
# only the trusted boundary may write. The boundary intercepts POST
# /v1/workflows, PUT /v1/workflows/order, PUT|DELETE /v1/workflows/{id} above
# this Lambda, so these route bodies are unreachable in normal operation and
# refuse with a named 409 when reached directly.
#
# TestCreate / TestUpdate / TestDelete / TestReorder / TestAudit STOOD HERE AND
# MOVED; they were not simply deleted. Where each went, by what it asserted:
#
#   201 + server-generated id, replace-preserves-created_at, 204 on delete,
#   priorities rewritten in the given order
#     -> tests/github_jit/test_admin_workflow_write_boundary.py, where the
#        SAME properties are asserted against the protected document AND the
#        public projection. The reorder case is strictly stronger there: it
#        asserts WHICH RULE WINS changes, which a mocked reorder_workflows
#        could never show.
#   duplicate-name 409, unknown-id 404 on PUT, unknown-id 404 on DELETE,
#   blank caller-supplied id, partial-list refusal
#     -> the same file's handler tests, driving the real guards rather than a
#        mock standing in for core.
#   the five TestAudit rows (created / updated / deleted / one-per-reordered-
#   rule / rule content)
#     -> the same file's audit section. That move was load-bearing rather than
#        tidy: admin_workflows._audit SWALLOWS emit failures by design (the
#        write has already committed), so an unpinned audit path could stop
#        recording who changed the rules with nothing going red.
#
# WHAT STAYS HERE is what only this module can answer: that the route refuses,
# that authorization still runs BEFORE the refusal, and that the module no
# longer holds a reference to a public writer.


class TestTheWriteRoutesRefuse:
    """The route answers a named 409, not an opaque 500 and not a silent write.

    WHY THE ROUTES ARE KEPT AT ALL rather than deleted: the general API's
    default endpoint is still directly invocable, and after the stage-2 IAM
    revocation the write underneath would surface as an AccessDenied 500 --
    sending an operator to hunt a database fault instead of a routing change.
    """

    def test_create_refuses(self, admin):
        response = admin.post(
            "/v1/workflows",
            json={
                "name": "Fast-track team-dspm",
                "priority": 10,
                "conditions": {"requester_group_ids": ["11111111-1111-4111-8111-111111111111"]},
                "action": {"auto_approve": True, "duration_hours": 4},
            },
        )
        assert response.status_code == 409
        assert response.json()["code"] == "authoring_moved"

    def test_replace_refuses(self, admin):
        response = admin.put(
            "/v1/workflows/wf_abc123",
            json={
                "name": "Fast-track team-dspm",
                "priority": 20,
                "conditions": {"requester_group_ids": ["11111111-1111-4111-8111-111111111111"]},
                "action": {"auto_approve": True},
            },
        )
        assert response.status_code == 409
        assert response.json()["code"] == "authoring_moved"

    def test_delete_refuses(self, admin):
        response = admin.delete("/v1/workflows/wf_abc123")
        assert response.status_code == 409
        assert response.json()["code"] == "authoring_moved"

    def test_reorder_refuses(self, admin):
        response = admin.put("/v1/workflows/order", json={"workflow_ids": ["wf_2", "wf_1"]})
        assert response.status_code == 409
        assert response.json()["code"] == "authoring_moved"

    def test_the_order_route_is_STILL_not_shadowed_by_the_id_route(self, admin):
        """Kept through the migration, because the hazard did not go away.

        PUT /v1/workflows/order must still be declared BEFORE PUT
        /v1/workflows/{workflow_id}. Both refuse with the same 409 now, so the
        status alone cannot tell them apart -- the assertion is that the
        literal segment does not arrive as a workflow_id, which the boundary's
        own predicate mirrors (a reorder dispatched as an edit to a workflow
        named "order" is the failure).
        """
        from src.security.admin_authoring import _workflow_id_from

        assert _workflow_id_from("/v1/workflows/order") is None
        assert admin.put("/v1/workflows/order", json={"workflow_ids": []}).status_code == 409

    def test_this_router_no_longer_IMPORTS_the_public_workflow_writers(self):
        """The structural half, and it is stronger than a call-count.

        These names are not merely unused -- they are no longer imported, so
        no future edit to this module can reach a public writer without adding
        the import back and failing this test. A ``call_count == 0`` assertion
        would pass on a module that still held the reference, and this Lambda
        loses the IAM grant for that table at stage 2 of the cutover.
        """
        from src.api.routers import workflows as workflows_module

        for name in ("put_workflow", "delete_workflow", "reorder_workflows", "put_workflow_record"):
            assert not hasattr(workflows_module, name), f"{name} is still reachable from this router"


class TestAuthorization:
    """AUTHORIZATION STILL RUNS, AND IT RUNS FIRST.

    Every one of these was written before the refusal existed and is KEPT
    unchanged in intent: the route's ``dependencies=[require_scope,
    _require_workflow_admin_actor]`` execute before the body, so a principal
    who may not author gets 403 and never reaches the 409. Were that order to
    invert, an unauthorized caller would receive "authoring moved" -- which
    leaks that the surface exists and, more importantly, would mean the gate
    had stopped running.
    """

    def test_an_mcp_client_token_cannot_create_a_workflow(self, mcp_oauth_principal):
        """A DCR client holds approvals:write for approve/deny. Authoring the
        RULES an approval is judged against is a materially larger capability
        the MCP OAuth spec never grants a browser-login or DCR token."""
        response = mcp_oauth_principal.post(
            "/v1/workflows",
            json={
                "name": "Rule",
                "priority": 10,
                "conditions": {"providers_in": ["aws"]},
                "action": {"auto_approve": True},
            },
        )
        assert response.status_code == 403

    def test_an_mcp_client_token_cannot_delete_a_workflow(self, mcp_oauth_principal):
        assert mcp_oauth_principal.delete("/v1/workflows/wf_abc123").status_code == 403

    def test_an_mcp_client_token_cannot_reorder(self, mcp_oauth_principal):
        assert mcp_oauth_principal.put("/v1/workflows/order", json={"workflow_ids": []}).status_code == 403

    def test_a_first_party_non_admin_cannot_create(self, make_client):
        """The actor gate admits the actor TYPE (oauth_user + first_party);
        AdminPrincipal supplies the is_admin half. Pinned so the two halves
        cannot silently drift apart."""
        client = make_client(email="user@acme.example", is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.post(
            "/v1/workflows",
            json={
                "name": "Rule",
                "priority": 10,
                "conditions": {"providers_in": ["aws"]},
                "action": {"auto_approve": True},
            },
        )
        assert response.status_code == 403

    def test_an_ADMIN_API_KEY_ON_THE_BYPASS_ENDPOINT_is_told_where_authoring_lives(self, api_key_admin):
        """THIS PINS THE DEFAULT-ENDPOINT BYPASS, NOT A CAPABILITY LOSS.

        THE DOCSTRING THIS REPLACES SAID THE OPPOSITE, and the correction is
        the reason the test is kept rather than deleted. It read "an api_key
        admin can no longer author workflows... authoring is a console-session
        act now" -- the behaviour the owner rejected outright ("Returning 409
        authoring_moved is not an acceptable final behavior").

        WHAT IS TRUE NOW. An admin API key holding ``config:write`` DOES author
        workflows: the boundary authenticates it
        (``src/security/web_ingress.py::authenticate_api_key``) and serves the
        write where the protected document can be written, and
        ``tests/security/test_admin_apikey_authoring.py`` proves the edit flips
        what GitHub enforces.

        SO WHY IS THIS 409 STILL CORRECT? Because reaching this handler means
        the caller went AROUND the boundary -- the general API's default
        endpoint is directly invocable. This Lambda cannot write the protected
        document, and after stage 2 of the IAM cutover it cannot write the
        public table either, so the honest answer is "not through this
        endpoint" rather than an opaque AccessDenied 500. The status is about
        the ENDPOINT; an unauthorized CALLER gets 403 at the boundary instead.
        """
        response = api_key_admin.post(
            "/v1/workflows",
            json={
                "name": "Fast-track team-dspm",
                "priority": 10,
                "conditions": {"requester_group_ids": ["11111111-1111-4111-8111-111111111111"]},
                "action": {"auto_approve": True},
            },
        )
        assert response.status_code == 409, "the bypass endpoint must not write the public table"
        assert response.json()["code"] == "authoring_moved"

    def test_the_refusal_happens_for_an_otherwise_VALID_console_admin_request(self, first_party_admin):
        """The control. A refusal that only fired on malformed input, or only
        for a machine credential, would leave the real authoring path open and
        this class would still be green.

        The web console admin is exactly this principal -- the one whose
        request the BOUNDARY serves. Reaching this handler at all means the
        interception did not happen.
        """
        response = first_party_admin.post(
            "/v1/workflows",
            json={
                "name": "Fast-track team-dspm",
                "priority": 10,
                "conditions": {"requester_group_ids": ["11111111-1111-4111-8111-111111111111"]},
                "action": {"auto_approve": True},
            },
        )
        assert response.status_code == 409


class TestScopeMatrix:
    def test_every_mutating_route_is_declared(self):
        """Default-deny: an undeclared mutating /v1 route is unreachable, and
        test_scope_matrix.py fails the build for one."""
        from src.api.scopes import ROUTE_SCOPES

        for route in (
            "POST /v1/workflows",
            "PUT /v1/workflows/{workflow_id}",
            "DELETE /v1/workflows/{workflow_id}",
            "PUT /v1/workflows/order",
        ):
            assert ROUTE_SCOPES[route] == "approvals:write"


# TestCallerSuppliedWorkflowId MOVED, IT WAS NOT DELETED.
#
# It pinned forward obligation #6: put_workflow does not validate a
# caller-supplied workflow_id's shape, so a blank/whitespace path segment had
# to be rejected by the route. The obligation did not go away -- it moved to
# the surface that now authors, where
# handle_admin_workflow_replace/_delete raise AdminWriteRefused
# (code="invalid_request") on a blank id before touching the store.
#
# Pinned by tests/github_jit/test_admin_workflow_write_boundary.py's
# trailing-slash case, which also covers the shape this route never saw: the
# boundary's predicate must normalise "/v1/workflows/" to the COLLECTION
# rather than dispatching it as a per-workflow route with workflow_id="".
