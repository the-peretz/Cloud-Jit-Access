"""session_id reaches the audit row of a real OAuth request, and does not
leak into the next request that has no session.

**Route substitution note (Task 3, controller-authorized):** the brief's
literal scenario PUTs ``/v1/config/auto-approve``. Investigation showed that
route is unreachable for the ``mat_`` token this test mints: ``update_auto_approve``
is gated by ``_require_admin_actor``, whose ``_CONFIG_ADMIN_ACTOR_TYPES = ("oauth_user",
"api_key")`` allowlist admits ``oauth_user`` (src/api/routers/config.py) but
only in combination with ``principal.first_party`` -- and every OTHER
admin-mutation route that admits ``oauth_user`` (api_keys.py, scim_admin.py)
requires the same, which a DCR-registered client's token (this test's
``dcr_client`` fixture) can never carry. So no admin-actor-gated
config/policy/key/SCIM-token route can be driven end-to-end by this credential
shape at all.

``POST /v1/requests/{request_id}/approve`` (src/api/routers/admin_actions.py)
is used instead: it is gated by ``AdminPrincipal`` (``require_admin``, which
checks only ``is_admin`` -- no actor-type allowlist) plus
``require_scope("approvals:write")``, both of which an ADMIN oauth_user token
satisfies regardless of ``first_party`` (``principal_from_oauth_token_record``
grants ``ADMIN_SCOPE`` to any admin, first-party or not -- only the EXTRA
``audit:read`` scope is first-party-gated). A nonexistent ``request_id``
makes ``approve_for_actor`` raise ``NotFound`` (a ``CoreError``) BEFORE any
Slack call, and the router's ``except CoreError`` block emits
``request.approve_failed`` unconditionally -- a real mutating admin action,
authenticated by the real ``mat_`` token through the real
``PrincipalMiddleware``, that reaches ``audit.emit`` with zero Slack/account
scaffolding. It still needs the access-requests table to exist (so the lookup
returns a clean "not found" rather than a raw ``ResourceNotFoundException``
that would bypass ``except CoreError`` entirely) -- the ``access_requests_table``
fixture below creates it, matching ``tests/conftest.py``'s
``ACCESS_REQUESTS_TABLE=test-access-requests`` env var.

The two assertions the brief specifies stay verbatim: the mutation emits at
least one audit row, and its session_id (or its absence, for the following
unauthenticated request) matches.

**Correction (post-review):** the second test above,
``test_a_following_unauthenticated_request_does_not_inherit_the_session``, does
NOT pin the middleware's reset discipline, despite its docstring's claim. It
runs `GET /v1/health`, which never calls ``audit.emit`` at all -- so ``rows``
is empty after it and ``assert all("session_id" not in row for row in rows)``
is vacuously true. It would pass unchanged even with
``current_session_id.reset(session_token)`` deleted from
``PrincipalMiddleware.dispatch``. It is kept verbatim (per instruction not to
alter the brief's assertions) but proves nothing about the reset on its own.

**A first attempt at a real pin used a two-request TestClient scenario**
against an ungated, unconditionally-auditing probe route (real
``PrincipalMiddleware``, no scope gate). Deleting
``current_session_id.reset(session_token)`` from ``dispatch`` did NOT turn that
test red: ``starlette.testclient.TestClient`` runs each request in its own
anyio task, and a ``ContextVar.set()`` with no matching ``reset()`` does not
propagate across a task boundary at all (verified directly: a script that
``set()``s a var in one anyio task with no reset, then reads it from a sibling
task, sees the ContextVar's *default*, not the leaked value). So no two-request
HTTP-level test can observe this leak -- the hazard the reset guards against
(a Lambda container, or any single execution context, serving two requests
back-to-back without a fresh task boundary between them) simply is not
reproduced by two separate ``TestClient`` calls.
``test_dispatch_resets_current_session_id_within_its_own_context`` below pins
it correctly instead: it calls ``PrincipalMiddleware.dispatch`` directly, once,
in a single task, and asserts the var's value from INSIDE ``call_next`` (proving
the ``.set()`` happened) and again after ``dispatch`` returns in that same task
(proving the ``.reset()`` happened) -- both assertions in the one context that
actually shares the ``.set()``/``.reset()`` pair, which is the only place this
invariant is observable at all.
"""

from __future__ import annotations

import anyio
import boto3
import pytest
from starlette.requests import Request
from starlette.responses import Response

from src.api.oauth import store

ADMIN = "admin@acme.example"


@pytest.fixture()
def dcr_client(oauth_tables):
    return store.save_client(redirect_uris=["https://mcp.test/cb"], client_name="MCP client")


@pytest.fixture()
def access_requests_table(oauth_tables):
    """The table ``POST /v1/requests/{id}/approve`` needs to exist so a
    nonexistent request_id resolves to a clean ``NotFound`` (CoreError)
    instead of a raw boto ``ResourceNotFoundException`` that would escape
    ``admin_actions.py``'s ``except CoreError`` and never reach ``emit``.

    Created inside ``oauth_tables``' already-open ``mock_aws()`` context (that
    fixture yields from inside its own ``with mock_aws():`` block, so moto is
    still active here) -- never touching the shared fixture itself, per the
    controller's ruling that only the test/fixture layer may be adjusted.
    """
    resource = boto3.resource("dynamodb", region_name="us-east-1")
    resource.create_table(
        TableName="test-access-requests",
        KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    yield


def test_an_oauth_request_audits_its_session_id(dcr_client, access_requests_table, monkeypatch):
    """The session family that drove a mutation reaches the audit row.

    The session id now travels in the SIGNED assertion rather than being
    re-read from a token record inside the general API -- which is the point:
    an audit row naming a session is only worth anything if the general API
    could not have chosen that session itself.
    """
    rows = []
    from src.security.web_ingress import authenticate_human

    from src.core import audit
    from tests.support.web_assertions import install_assertion_hook, minting, protected_admins

    monkeypatch.setattr(audit, "put_audit_event", rows.append)
    monkeypatch.setattr("src.core.config.get_admin_emails", lambda: [ADMIN])
    # The boundary's admin source moved to protected storage (Task 8); the
    # public patch above still serves the general API's own reads.
    protected_admins(monkeypatch, [ADMIN])
    monkeypatch.setattr("src.api.auth.get_admin_emails", lambda: [ADMIN])
    pair = store.issue_token_pair(
        email=ADMIN,
        client_id=dcr_client["client_id"],
        session_id="sess-live",
        family_expires_at=store.family_ceiling(),
    )

    with minting() as minter:
        monkeypatch.setattr("src.api.auth._get_web_assertion_verifier", lambda: minter.verifier, raising=False)
        identity = authenticate_human(pair["access_token"])
        assert identity is not None and identity.session_id == "sess-live"

        from fastapi.testclient import TestClient

        from src.api.app import create_app

        app_client = TestClient(create_app(), raise_server_exceptions=False)
        install_assertion_hook(app_client, minter, identity)
        app_client.post("/v1/requests/nonexistent-request-id/approve")

    assert rows, "the mutation emitted no audit row at all"
    assert rows[-1]["session_id"] == "sess-live"


def test_a_following_unauthenticated_request_does_not_inherit_the_session(
    dcr_client, access_requests_table, monkeypatch, make_client
):
    """Kept as the plan-verbatim scenario; it is NOT the real pin -- see the
    module docstring's Correction section for why this two-request TestClient
    shape cannot observe the reset at all. The real pin is
    ``test_dispatch_resets_current_session_id_within_its_own_context`` below."""
    rows = []
    from src.core import audit

    monkeypatch.setattr(audit, "put_audit_event", rows.append)
    pair = store.issue_token_pair(
        email=ADMIN,
        client_id=dcr_client["client_id"],
        session_id="sess-first",
        family_expires_at=store.family_ceiling(),
    )
    app_client = make_client(admin_emails=[ADMIN])
    app_client.post(
        "/v1/requests/nonexistent-request-id/approve",
        headers={"Authorization": f"Bearer {pair['access_token']}"},
    )
    rows.clear()

    app_client.get("/v1/health")

    assert all("session_id" not in row for row in rows)


def _request_with_assertion(assertion: str | None) -> Request:
    """A minimal real ``starlette.requests.Request`` -- ``enforce_path_binding``
    reads ``.url.path`` and ``authenticate_request`` reads ``.headers``/
    ``.state``, so a hand-rolled stub without a real ASGI scope would be
    testing a fiction. The path is deliberately not ``/scim/...`` so
    ``enforce_path_binding`` passes trivially and the test isolates the
    session_id set/reset, not the SCIM binding guard.

    Carries a boundary ASSERTION rather than a bearer (2026-09-05 web-boundary
    split): the general API has no branch that reads a human bearer, so a
    bearer here would authenticate nobody and the test would go vacuous.
    """
    from src.security.web_ingress import WEB_ASSERTION_HEADER

    headers = [(WEB_ASSERTION_HEADER.encode(), assertion.encode())] if assertion else []
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/probe",
        "headers": headers,
        "query_string": b"",
        "client": ("test", 0),
        "server": ("test", 80),
        "scheme": "http",
    }
    return Request(scope)


def test_dispatch_resets_current_session_id_within_its_own_context(dcr_client, monkeypatch):
    """Pins ``finally: current_session_id.reset(session_token)`` in
    ``PrincipalMiddleware.dispatch`` (src/api/auth.py) directly, in the ONE
    task context where a ``ContextVar.set()``/``.reset()`` pair is actually
    observable -- see the module docstring's correction for why a two-request
    ``TestClient`` scenario cannot exercise this at all.

    **Both post-return assertions below MUST run INSIDE the ``run()``
    coroutine, not after ``anyio.run(run)`` returns to this (sync) test
    function.** ``anyio.run``, like ``asyncio.run``, executes its coroutine in
    a freshly copied ``contextvars.Context`` -- ANY ``ContextVar.set()`` made
    inside it is invisible from the calling frame once the coroutine returns,
    reset or not (verified directly: a script that ``set()``s with no
    ``reset()`` inside an ``anyio.run``-driven coroutine still reads the
    ContextVar's *default* back in the calling frame). So asserting
    ``current_session_id.get() == ""`` from this function's own frame, after
    ``anyio.run(run)`` returns, would be vacuously true regardless of whether
    ``dispatch`` resets anything -- the exact vacuous-test shape this pin
    exists to avoid, one level further in. The real assertions live inside
    ``run()`` (via ``seen[...]``), which shares the ``.set()``/``.reset()``
    pair's actual task context.

    Two assertions inside ``run()``, both required: ``seen["inside"]`` proves
    the var was SET (a ``dispatch`` that never sets it would also read "" for
    ``seen["after"]``, so that assertion alone would be vacuous); ``seen["after"]
    == ""`` -- read immediately after ``dispatch`` returns, still inside
    ``run()`` -- proves it was RESET. Deleting the reset line from
    ``dispatch`` makes ``seen["after"]`` read ``"sess-leak"`` instead of
    ``""`` -- verified by mutation (see the task report for the RED command
    and output).
    """
    from src.api.auth import PrincipalMiddleware
    from src.core.audit import current_session_id

    pair = store.issue_token_pair(
        email=ADMIN,
        client_id=dcr_client["client_id"],
        session_id="sess-leak",
        family_expires_at=store.family_ceiling(),
    )
    from src.security.web_ingress import authenticate_human

    from tests.support.web_assertions import minting, protected_admins

    monkeypatch.setattr("src.api.auth.get_admin_emails", lambda: [ADMIN])
    monkeypatch.setattr("src.core.config.get_admin_emails", lambda: [ADMIN])
    # The boundary's admin source moved to protected storage (Task 8); the
    # public patch above still serves the general API's own reads.
    protected_admins(monkeypatch, [ADMIN])

    middleware = PrincipalMiddleware(app=None)
    seen = {}

    async def call_next(request):
        seen["inside"] = current_session_id.get()
        return Response("ok")

    # The REAL ingress resolves the REAL token into the identity, and the
    # assertion is signed with real ECDSA -- so "sess-leak" reaches the
    # ContextVar the same way it does in production.
    with minting() as minter:
        monkeypatch.setattr("src.api.auth._get_web_assertion_verifier", lambda: minter.verifier, raising=False)
        identity = authenticate_human(pair["access_token"])
        assert identity is not None, "the fixture token must authenticate at ingress"
        assertion = minter.sign_for(identity, method="GET", path="/probe", query="", body=b"")

    async def run():
        request = _request_with_assertion(assertion)
        await middleware.dispatch(request, call_next)
        # MUST be read here, still inside the same task dispatch ran in --
        # see the docstring above for why reading it after anyio.run(run)
        # returns would be vacuous.
        seen["after"] = current_session_id.get()

    anyio.run(run)

    assert seen["inside"] == "sess-leak", "the var was never set for an authenticated OAuth request"
    assert seen["after"] == "", "the var leaked past dispatch -- the reset did not run"
