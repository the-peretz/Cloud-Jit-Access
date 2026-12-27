"""The /mcp mount. See the plan's 'Verified MCP-SDK Research' section for why the
parent app must own the session manager's lifespan.

**Correction to that research section, established by this file (Task 9).** The
plan's line 37 claims "a fresh MCPServer + fresh streamable_http_app() is built
per invocation inside the app factory, so the _has_started guard is never
tripped twice on one instance". That is NOT true of the shipped code as written:
``src/api/app.py`` ends with a MODULE-LEVEL ``app = create_app()`` and
``src/api/handler.py`` wraps that one object, so ``create_app()`` runs exactly
once per container -- at import -- while Mangum builds a NEW ``LifespanCycle``
per invocation against that SAME app (``mangum/adapter.py:73-82``, an
``ExitStack`` that also runs shutdown at the end of every ``__call__``). A
warm container therefore enters and exits the same ``session_manager.run()``
repeatedly, and the second entry hits the single-use guard.

``test_handler_serves_mcp_on_two_consecutive_invocations`` below is the
regression proof, and is why ``create_app`` rebuilds the server per lifespan
entry rather than binding one instance for the app's lifetime.
"""

import asyncio
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.api.mcp_server import build_mcp_server, mcp_asgi_app

TOOLS_LIST_BODY = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
INITIALIZE_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "0"},
    },
}
MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}

# A key_id that authenticates successfully once ``auth.key_store.authenticate``
# is monkeypatched -- the same pattern test_tool_call_over_real_http_sees_the_
# middleware_principal and the rate-limit tests below already use to mint a
# "valid" credential without touching real DynamoDB-backed key storage.
VALID_KEY_ID = "a" * 16
VALID_KEY_CREDENTIAL = f"cab_{VALID_KEY_ID}_secret"
VALID_KEY_HEADERS = {**MCP_HEADERS, "Authorization": f"Bearer {VALID_KEY_CREDENTIAL}"}

# Generous ceiling for one lifespan enter+exit (see test_lifespan_entry_is_fast).
# Real cost is ~1ms; this only needs to catch network I/O or client construction.
LIFESPAN_BUDGET_SECONDS = 0.25

_OAUTH_TOKEN_ID = "e" * 16
_OAUTH_CREDENTIAL = f"mat_{_OAUTH_TOKEN_ID}_secret"


def _authenticate_valid_oauth_user(monkeypatch, client) -> None:
    """Authenticate ``client`` as a logged-in human through the REAL
    middleware path.

    Rewired for the 2026-09-05 web-boundary split: a human is recognised by
    the boundary assertion, not a ``mat_`` bearer, so the identity is minted
    from the same token record through the same principal factory and
    attached per request. The point of this helper -- walking
    ``PrincipalMiddleware.dispatch`` -> ``authenticate_request`` for real
    rather than shortcutting the ContextVar -- is unchanged.
    """
    from src.api import auth

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
    from tests.support.web_assertions import authenticate_as_oauth_human

    authenticate_as_oauth_human(
        monkeypatch,
        client,
        {
            "token_id": _OAUTH_TOKEN_ID,
            "kind": "access",
            "email": "alice@acme.example",
            "client_id": "mcpc_" + "e" * 32,
            "session_id": "sess-mcp-mount",
            "first_party": False,
        },
        admin_emails=[],
    )


def _authenticate_valid_key(monkeypatch, *, allowed: bool = True) -> None:
    """Wire ``auth.key_store``/``auth.rate_limit`` so ``VALID_KEY_HEADERS``
    resolves to a real principal, exactly like the existing mount tests below
    (``test_tool_call_over_real_http_sees_the_middleware_principal`` et al.)."""
    from src.api import auth, keys

    # Exercise the retained local legacy-key adapter; production assertions
    # and bearer refusal are covered in test_admin_key_trust.py.
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": VALID_KEY_ID,
            "owner_email": "agent@acme.example",
            "scopes": sorted(keys.SCOPES),
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: allowed)


def test_server_uses_the_v2_MCPServer_class():
    from mcp.server.mcpserver import MCPServer

    assert isinstance(build_mcp_server(), MCPServer)


def test_streamable_http_app_is_stateless_and_json():
    """Stateless + json_response are what make this correct on Lambda: no
    Mcp-Session-Id and nothing to carry between invocations."""
    server = build_mcp_server()
    app = server.streamable_http_app(
        streamable_http_path="/",
        json_response=True,
        stateless_http=True,
        transport_security=None,
    )
    assert app is not None
    assert server.session_manager.stateless is True


def test_mcp_endpoint_is_reachable_through_the_parent_app(monkeypatch):
    """Regression guard for StreamableHTTPSessionManager's
    RuntimeError('Task group is not initialized. Make sure to use run().') --
    Starlette does NOT run nested lifespans under Mount, so create_app()'s own
    lifespan must enter session_manager.run(). TestClient enters the lifespan.

    Authenticated (Task 3): an unauthenticated request now gets a structured
    401 before ever reaching the MCP app, which would ALSO satisfy this test's
    bare `!= 404` assertion without proving reachability -- so a valid key is
    required to keep this a real regression guard for the task-group bug.
    """
    _authenticate_valid_key(monkeypatch)
    with TestClient(create_app()) as client:
        response = client.post("/mcp", headers=VALID_KEY_HEADERS, json=TOOLS_LIST_BODY)
    assert response.status_code != 404, "MCP app is not mounted at /mcp"
    assert "Task group is not initialized" not in response.text


def test_mcp_endpoint_is_served_without_a_redirect(monkeypatch):
    """POST /mcp must be SERVED, not answered with 307 -> /mcp/.

    Regression guard for a bug the original mount shipped with: the SDK
    registers its route at ``streamable_http_path`` inside the sub-app, and
    ``Mount("/mcp")`` strips that prefix before matching -- so
    ``streamable_http_path="/"`` (what the brief suggested, to avoid a
    /mcp/mcp double prefix) leaves ``/mcp`` matching only via Starlette's
    redirect-slashes behavior and returns 307. An MCP client POSTing to /mcp
    does not transparently re-POST its body to the redirect target, so the
    call fails in the real world while a status < 500 assertion stays green.

    ``follow_redirects=False`` is the whole point: TestClient follows
    redirects by default, which is exactly what hid this.

    Authenticated (Task 3): the mount now gates on a principal, so this must
    send a valid key to keep exercising the routing/redirect behavior rather
    than short-circuiting on 401.
    """
    _authenticate_valid_key(monkeypatch)
    with TestClient(create_app()) as client:
        response = client.post("/mcp", headers=VALID_KEY_HEADERS, json=TOOLS_LIST_BODY, follow_redirects=False)
    assert response.status_code != 307, (
        f"POST /mcp was redirected to {response.headers.get('location')!r} instead of "
        "served -- streamable_http_path must be the full external path"
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload.get("jsonrpc") == "2.0", payload
    assert "result" in payload, payload
    # What matters here is that a real JSON-RPC result came back (not a 307
    # redirect body), served over the real HTTP mount -- not merely the
    # in-memory Client(server) other tests use. Task 9 asserted an empty list
    # because no tool was registered yet; Task 10 registers request_access, so
    # asserting its presence here also proves registration reaches this path.
    tool_names = {tool["name"] for tool in payload["result"].get("tools", [])}
    assert "request_access" in tool_names, payload


def test_get_mcp_is_405_and_does_not_hang():
    """An anonymous GET /mcp must be refused IMMEDIATELY, not hang.

    Security regression guard. The mount originally used ``methods=None`` (every
    verb) on the reasoning that "streamable HTTP needs POST plus GET/DELETE" --
    which is wrong for THIS configuration. With ``stateless_http=True`` and
    ``json_response=True`` there is no session and no event store, so the
    standalone GET SSE stream can never carry anything:
    ``_handle_stateless_request`` opens a transport whose GET stream never
    terminates. Measured locally: GET /mcp was still running after 8s (DELETE,
    which was never allowed, correctly answered 405 in 17ms).

    Why that is a real vulnerability and not just a latency wart:
    ``api_v1.tf`` pins the Lambda and the integration to a 29s timeout, so each
    such request pins and BILLS a full invocation. It hangs before any principal
    is resolved, so the per-key token bucket (the 429 gate in ``McpAppSlot``)
    never fires for it -- an unauthenticated caller can exhaust concurrency for
    free. Restricting the route to POST makes GET fail fast like DELETE.

    Runs the request on a worker thread with a timeout so a regression FAILS the
    test rather than hanging the whole suite for 29s per call.
    """
    outcome: dict = {}

    def issue_request():
        try:
            with TestClient(create_app()) as client:
                started = time.monotonic()
                response = client.get("/mcp", headers=MCP_HEADERS)
                outcome["status"] = response.status_code
                outcome["elapsed"] = time.monotonic() - started
        except Exception as error:  # noqa: BLE001 - reported via the dict below
            outcome["error"] = f"{type(error).__name__}: {error}"

    worker = threading.Thread(target=issue_request, daemon=True)
    worker.start()
    worker.join(timeout=10)

    assert not worker.is_alive(), (
        "GET /mcp did not return within 10s -- the stateless streamable-HTTP GET "
        "stream never terminates, so this pins a full 29s Lambda invocation "
        "(api_v1.tf) for an unauthenticated caller. The /mcp route must allow "
        "POST only."
    )
    assert "error" not in outcome, outcome
    assert outcome["status"] == 405, f"expected 405 Method Not Allowed for GET /mcp, got {outcome['status']}"


def test_delete_mcp_is_405():
    """The sibling of the GET guard: DELETE was already refused (the route only
    ever allowed POST after the fix), pinned so a later ``methods`` widening has
    to fail a test rather than silently reopening the hang."""
    with TestClient(create_app()) as client:
        assert client.delete("/mcp", headers=MCP_HEADERS).status_code == 405


def test_canonical_mcp_path_has_no_trailing_slash(monkeypatch):
    """Pins the /mcp vs /mcp/ asymmetry.

    ``POST /mcp`` is served; ``POST /mcp/`` answers 307 -> /mcp. That direction
    is the benign one ONLY because /mcp (no slash) is the MCP SDK's own default
    and therefore what clients use. If a later change flipped it -- making /mcp
    the redirecting side -- every real client would break, because an MCP
    client's httpx does not follow redirects by default and will not re-POST its
    body. This test fixes which side is canonical.

    Authenticated (Task 3): a valid key keeps the served side asserting a real
    200 tools/list result rather than a 401 that would also be `!= 307`.
    """
    _authenticate_valid_key(monkeypatch)
    with TestClient(create_app()) as client:
        served = client.post("/mcp", headers=VALID_KEY_HEADERS, json=TOOLS_LIST_BODY, follow_redirects=False)
        redirected = client.post("/mcp/", headers=VALID_KEY_HEADERS, json=TOOLS_LIST_BODY, follow_redirects=False)

    assert served.status_code == 200, served.text
    assert served.json().get("jsonrpc") == "2.0", served.text
    assert redirected.status_code == 307, (
        "/mcp/ should redirect to the canonical /mcp; if this changed, verify /mcp itself is still the SERVED side"
    )
    assert redirected.headers.get("location", "").endswith("/mcp")


def test_lifespan_entry_is_fast():
    """Behavioral companion to the source-grep guard above.

    ``test_lifespan_does_no_expensive_work`` greps for four literal call
    strings, so expensive work introduced under a DIFFERENT name slips past it.
    This times a real lifespan enter+exit instead. The bound is deliberately
    generous (it only has to catch network I/O or client construction, which
    cost tens to hundreds of ms each), and the measured cost of building an
    MCPServer plus entering the task group is ~1ms, so there is a wide margin.
    """
    started = time.monotonic()
    with TestClient(create_app()):
        pass
    elapsed = time.monotonic() - started
    assert elapsed < LIFESPAN_BUDGET_SECONDS, (
        f"a single lifespan enter+exit took {elapsed:.3f}s (budget "
        f"{LIFESPAN_BUDGET_SECONDS}s). Mangum re-enters the lifespan on EVERY "
        "invocation, so this is per-request latency -- check for newly added "
        "boto3/JWKS/cache work in create_app()'s lifespan."
    )


def test_dns_rebinding_protection_is_disabled_for_api_gateway_hosts(monkeypatch):
    """The plan's research section is WRONG that ``transport_security=None``
    disables DNS-rebinding protection, and this pins the correction.

    ``streamable_http_app(host=...)`` defaults to "127.0.0.1", and
    ``lowlevel/server.py:739`` auto-enables protection (allowed_hosts locked to
    localhost) whenever ``transport_security is None`` and the host is a
    loopback name. Behind API Gateway the Host header is the execute-api or
    custom domain, so that combination answers **421 Misdirected Request
    ("Invalid Host header")** on every real call. Explicit settings are the
    only way to actually get the intended behavior.

    Authenticated (Task 3): a valid key so this test still proves the Host
    header is accepted (200), not just that it isn't specifically 421'd -- an
    unauthenticated 401 would also be `!= 421` and would hide a real
    regression here.
    """
    server = build_mcp_server()
    mcp_asgi_app(server)
    settings = server.session_manager.security_settings
    assert settings is not None, "transport security must be set EXPLICITLY, not None"
    assert settings.enable_dns_rebinding_protection is False
    assert settings.allowed_hosts == []

    # And the behavioral half: a non-localhost Host header must be served.
    _authenticate_valid_key(monkeypatch)
    with TestClient(create_app()) as client:
        response = client.post(
            "/mcp",
            headers={**VALID_KEY_HEADERS, "Host": "abc123.execute-api.us-east-1.amazonaws.com"},
            json=TOOLS_LIST_BODY,
            follow_redirects=False,
        )
    assert response.status_code != 421, (
        f"an API Gateway Host header was rejected as a DNS-rebinding attempt: {response.text}"
    )
    assert response.status_code == 200, response.text


@pytest.fixture
def restore_event_loop_policy():
    """Undo ``anyio.run``'s permanent side effect on the thread's loop policy.

    ``anyio.run`` (and ``asyncio.run``) leave the policy with
    ``_set_called=True`` and ``_loop=None``, which makes every LATER
    ``asyncio.get_event_loop()`` in this process raise "There is no current
    event loop in thread 'MainThread'" instead of creating one. Mangum calls
    exactly that in ``LifespanCycle.__init__`` (protocols/lifespan.py:62), so
    without this fixture ``test_session_manager_run_is_single_use`` below
    poisons ``test_handler_serves_mcp_on_two_consecutive_invocations`` -- but
    only when both run in the same session, which is why it surfaced in the
    full suite and not in the single-file run.

    Purely a test-isolation concern, NOT a production one: in Lambda,
    ``Mangum.__init__``'s own ``_setup_event_loop`` installs a loop at import
    and nothing calls ``anyio.run`` in the request path.
    """
    policy = asyncio.get_event_loop_policy()
    try:
        yield
    finally:
        asyncio.set_event_loop(policy.new_event_loop())


def test_session_manager_run_is_single_use(restore_event_loop_policy):
    """Documents WHY we use the parent lifespan rather than a per-request wrapper."""
    import anyio

    server = build_mcp_server()
    server.streamable_http_app(
        streamable_http_path="/",
        json_response=True,
        stateless_http=True,
        transport_security=None,
    )

    async def enter_twice():
        async with server.session_manager.run():
            pass
        with pytest.raises(RuntimeError, match="once per instance"):
            async with server.session_manager.run():
                pass

    anyio.run(enter_twice)


def test_lifespan_does_no_expensive_work():
    """Mangum re-enters the lifespan on EVERY invocation (adapter.py:70-83 ExitStack),
    so the API lifespan must stay cheap and idempotent."""
    import inspect

    from src.api import app as app_module

    source = inspect.getsource(app_module)
    for forbidden in ("boto3.client(", "boto3.resource(", "get_jwks(", "warm_cache("):
        assert forbidden not in source, f"expensive call {forbidden} in app module lifespan"


def _api_gateway_event(path: str, body: dict, *, headers: dict = MCP_HEADERS) -> dict:
    """An API Gateway **HTTP API v2** proxy event -- the shape the v1 API
    actually receives.

    ``infrastructure/terraform/api_v1.tf`` provisions an
    ``aws_apigatewayv2_api`` (protocol_type "HTTP") with
    ``payload_format_version = "2.0"``, a single ``ANY /{proxy+}`` route and the
    ``$default`` stage -- NOT the REST v1 API that ``api_gateway.tf`` uses for
    Slack. The Host header is an execute-api domain, which is what makes this
    event the one that catches a localhost-locked DNS-rebinding config.

    ``headers`` defaults to the unauthenticated set for callers that don't
    care about auth (none currently); Task 3's authenticated test passes
    ``VALID_KEY_HEADERS``.
    """
    return {
        "version": "2.0",
        "routeKey": "ANY /{proxy+}",
        "rawPath": path,
        "rawQueryString": "",
        "headers": {
            **{k.lower(): v for k, v in headers.items()},
            "host": "abc123.execute-api.us-east-1.amazonaws.com",
        },
        "requestContext": {
            "http": {
                "method": "POST",
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "1.2.3.4",
                "userAgent": "pytest",
            },
            "stage": "$default",
            "requestId": "apigw-mcp-1",
        },
        "body": json.dumps(body),
        "isBase64Encoded": False,
    }


def test_handler_serves_mcp_on_two_consecutive_invocations(monkeypatch):
    """The real Lambda shape, and the correction to the plan's line-37 claim.

    ``src/api/handler.py`` wraps the MODULE-LEVEL ``app`` object, so a warm
    container reuses one FastAPI instance across invocations while Mangum
    enters AND EXITS a fresh ``LifespanCycle`` around each one
    (``mangum/adapter.py:73-82``). If ``create_app()`` bound a single
    ``MCPServer`` for the app's lifetime, invocation 2 would re-enter the same
    ``session_manager.run()`` and trip its single-use guard -- which
    ``LifespanCycle.run`` swallows via ``except BaseException`` (logging it),
    leaving the task group uninitialized and every subsequent /mcp POST
    failing with "Task group is not initialized".

    Invocation 1 passing while invocation 2 fails is exactly that bug, so both
    are asserted. This runs the real Mangum adapter locally; Task 15 still
    covers the on-the-wire deploy check.

    Authenticated (Task 3): ``_authenticate_valid_key`` sets
    ``AWS_LAMBDA_FUNCTION_NAME``, which also matches the real Lambda runtime
    this test simulates -- so a valid key is required for a 200 result the
    same way it now is for every real invocation.
    """
    from src.api.handler import lambda_handler

    _authenticate_valid_key(monkeypatch)

    # Self-defense, so this test does not depend on every OTHER test cleaning
    # up after itself. anyio.run/asyncio.run leave the loop policy with
    # _set_called=True and _loop=None, which makes Mangum's
    # asyncio.get_event_loop() (protocols/lifespan.py:62) raise "There is no
    # current event loop". Task 10's brief adds @pytest.mark.anyio tests in a
    # DIFFERENT file, outside this module's fixture's reach, so relying on
    # ordering here would make this task's central regression proof fail
    # order-dependently -- the exact kind of failure that gets "fixed" by
    # weakening an assertion.
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())

    event = _api_gateway_event("/mcp", TOOLS_LIST_BODY, headers=VALID_KEY_HEADERS)
    first = lambda_handler(event, {})
    second = lambda_handler(event, {})

    for label, response in (("first", first), ("second", second)):
        body = response.get("body") or ""
        assert "Task group is not initialized" not in body, (
            f"{label} invocation hit an uninitialized session-manager task group -- "
            "the MCP server must be rebuilt per lifespan entry, not bound once "
            "for the module-level app's lifetime"
        )
        # A real MCP result, not merely "not a 5xx": the original version of
        # this test asserted only status < 500, which silently passed a 307
        # redirect AND would have passed the 421 "Invalid Host header" that a
        # localhost-locked DNS-rebinding config produces on every real request.
        assert response["statusCode"] == 200, f"{label} invocation returned {response['statusCode']}: {body}"
        payload = json.loads(body)
        assert payload.get("jsonrpc") == "2.0", payload
        assert "result" in payload, payload
        # See test_mcp_endpoint_is_served_without_a_redirect for why this
        # stopped requiring an empty list once Task 10 registered
        # request_access -- asserting its presence proves BOTH invocations
        # rebuilt a fully-registered server, not just any server.
        tool_names = {tool["name"] for tool in payload["result"].get("tools", [])}
        assert "request_access" in tool_names, payload


def test_tool_call_over_real_http_sees_the_middleware_principal(monkeypatch):
    """End-to-end proof that PrincipalMiddleware's ContextVar write is visible
    inside a tool body reached through the REAL /mcp HTTP path, not just the
    in-memory Client(server) used by tests/api/test_mcp_request_access.py.

    Every other request_access test sets current_principal directly inside the
    same async test body that then calls the in-memory Client -- same context,
    so of course it propagates. Production is a different path: middleware
    sets the ContextVar, then McpAppSlot forwards into
    StreamableHTTPSessionManager (stateless), which could in principle dispatch
    tools/call onto a task from its OWN task group (spawned at lifespan entry,
    not per-request) -- in which case the middleware's ContextVar write would
    be invisible and every request_access call would 500/error with "Not
    authenticated" in production while every existing test stayed green,
    because Task 9's design deliberately keeps auth enforcement in the tool
    rather than at the mount. This test is the regression guard that closes
    that gap.
    """
    from src.api import auth, keys

    # Exercise the retained local legacy-key adapter; production assertions
    # and bearer refusal are covered in test_admin_key_trust.py.
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": "a" * 16,
            "owner_email": "agent@acme.example",
            "scopes": sorted(keys.SCOPES),
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: True)

    from unittest.mock import patch

    class FakeRequest:
        request_id = "req-abc"
        status = "pending"
        cloud_provider = "aws"
        account_id = "123456789012"
        permission = "ReadOnlyAccess"

    call_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "request_access",
            "arguments": {
                "provider": "aws",
                "account": "123456789012",
                "role": "ReadOnlyAccess",
                "justification": "end-to-end mount test",
            },
        },
    }
    headers = dict(MCP_HEADERS)
    headers["Authorization"] = "Bearer cab_" + "a" * 16 + "_secret"

    with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
        with TestClient(create_app(), raise_server_exceptions=False) as client:
            response = client.post("/mcp", headers=headers, json=call_body)

    assert response.status_code == 200, response.text
    payload = response.json()
    assert "result" in payload, payload
    result = payload["result"]
    # A tool-level auth failure surfaces as isError=true with "Not
    # authenticated" text (see mcp_tools._require_scope_for_tool) -- if the
    # ContextVar did not propagate from middleware into the tool, THIS is
    # what would fail, not a 401/500 at the transport layer.
    assert result.get("isError") is not True, f"request_access could not see the middleware-set principal: {result}"
    content_text = "".join(block.get("text", "") for block in result.get("content", []))
    assert "Not authenticated" not in content_text, content_text
    # Positive identity proof, not just "no error": the tool must have called
    # create_request with the ACTUAL owner_email the middleware resolved from
    # the stubbed key record above, not a default/empty/caller-supplied value.
    # A negative assertion alone (isError is not True) would also pass if the
    # ContextVar carried some OTHER principal by accident.
    mock_create.assert_called_once()
    assert mock_create.call_args.kwargs["requester_email"] == "agent@acme.example"


def test_rate_limited_api_key_gets_429_at_the_mcp_mount(monkeypatch):
    """Task 6's carried finding (src/api/rate_limit.py's docstring).

    ``PrincipalMiddleware`` consumes a bucket token for an api_key request and
    only RECORDS exhaustion on ``request.state.rate_limited``; the structured
    429 is raised in ``auth.require_principal``, a FastAPI dependency. A /mcp
    POST is served by a Mount'ed raw Starlette app and evaluates NO FastAPI
    dependencies, so without an explicit check at the mount an MCP caller
    drains its bucket and is never limited -- precisely the "one agent's retry
    loop" case per-key isolation exists for.
    """
    from src.api import auth, keys

    # Exercise the retained local legacy-key adapter; production assertions
    # and bearer refusal are covered in test_admin_key_trust.py.
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": "a" * 16,
            "owner_email": "agent@acme.example",
            "scopes": sorted(keys.SCOPES),
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: False)

    headers = dict(MCP_HEADERS)
    headers["Authorization"] = "Bearer cab_" + "a" * 16 + "_secret"
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", headers=headers, json=TOOLS_LIST_BODY)

    assert response.status_code == 429, (
        f"expected a 429 at the /mcp mount for an exhausted bucket, got {response.status_code}: {response.text}"
    )
    assert "rate_limited" in response.text


def test_unlimited_api_key_is_not_blocked_at_the_mcp_mount(monkeypatch):
    """The complement of the test above: the mount's rate-limit check must gate
    ONLY an exhausted bucket, never a healthy key."""
    from src.api import auth, keys

    # Exercise the retained local legacy-key adapter; production assertions
    # and bearer refusal are covered in test_admin_key_trust.py.
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": "a" * 16,
            "owner_email": "agent@acme.example",
            "scopes": sorted(keys.SCOPES),
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: True)

    headers = dict(MCP_HEADERS)
    headers["Authorization"] = "Bearer cab_" + "a" * 16 + "_secret"
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", headers=headers, json=TOOLS_LIST_BODY)

    assert response.status_code != 429
    assert response.status_code == 200, response.text
    assert response.json().get("jsonrpc") == "2.0", response.text


# ---------------------------------------------------------------------------
# Task 3: gate the ENTIRE /mcp mount behind API-key auth (schema disclosure
# fix). Phase 5 shipped `tools/list`/`initialize` reachable with no principal
# at all -- every tool body gates itself via `_require_scope_for_tool`, but
# the JSON-RPC methods that never call a tool (`initialize`, `tools/list`)
# disclosed the full tool registry (names/descriptions/schemas) to anyone.
# ---------------------------------------------------------------------------


def test_unauthenticated_tools_list_is_401_with_no_schema_disclosure():
    """No Authorization header at all -> 401, and the response must not leak
    any tool name (the whole point of the gate: no schema disclosure)."""
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", headers=MCP_HEADERS, json=TOOLS_LIST_BODY)

    assert response.status_code == 401, response.text
    body = response.json()
    # request_id is a fresh uuid4 per request (``_CorrelationIdApp``,
    # src/api/app.py) when no ``x-request-id`` header is sent -- not the
    # "unknown" fallback, which only applies if that middleware never ran at
    # all -- so only the two other keys are pinned exactly.
    assert body["code"] == "unauthorized"
    assert body["message"] == "Authentication failed"
    assert isinstance(body["request_id"], str) and body["request_id"]
    # Belt-and-suspenders on the disclosure concern itself: assert on the raw
    # text, not just the parsed body shape above, since the point is that no
    # tool name leaked anywhere in the response, JSON-RPC-shaped or not.
    assert "request_access" not in response.text
    assert "list_accounts" not in response.text


def test_garbage_bearer_token_is_401():
    """A malformed/unknown credential (not a real cab_ key, not a JWT) must
    resolve to no principal -- ``authenticate_request`` default-denies -- and
    get the same 401 as no header at all, never a 500."""
    headers = {**MCP_HEADERS, "Authorization": "Bearer not-a-real-token"}
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", headers=headers, json=TOOLS_LIST_BODY)

    assert response.status_code == 401, response.text
    assert response.json()["code"] == "unauthorized"


def test_revoked_key_is_401(monkeypatch):
    """A syntactically-valid ``cab_...`` credential whose record is revoked.

    ``key_store.authenticate`` already returns ``None`` for a revoked record
    (src/api/key_store.py), so ``authenticate_request`` resolves no principal
    -- this pins that the mount's new guard treats that exactly like "no
    header" rather than trusting the credential's shape.
    """
    from src.api import auth

    # Exercise the retained local legacy-key adapter; production assertions
    # and bearer refusal are covered in test_admin_key_trust.py.
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.setattr(auth.key_store, "authenticate", lambda credential: None)

    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", headers=VALID_KEY_HEADERS, json=TOOLS_LIST_BODY)

    assert response.status_code == 401, response.text
    assert response.json()["code"] == "unauthorized"
    assert "request_access" not in response.text


def test_valid_key_tools_list_is_200_with_tools(monkeypatch):
    """The positive case: a real principal still gets the full tool list."""
    _authenticate_valid_key(monkeypatch)
    with TestClient(create_app()) as client:
        response = client.post("/mcp", headers=VALID_KEY_HEADERS, json=TOOLS_LIST_BODY)

    assert response.status_code == 200, response.text
    payload = response.json()
    tool_names = {tool["name"] for tool in payload["result"].get("tools", [])}
    assert "request_access" in tool_names, payload


def test_valid_key_initialize_is_200(monkeypatch):
    """``initialize`` is the other JSON-RPC method reachable before any tool
    call -- the brief calls it out explicitly alongside tools/list as a
    schema-disclosure vector, so it needs its own authenticated-200 pin."""
    _authenticate_valid_key(monkeypatch)
    with TestClient(create_app()) as client:
        response = client.post("/mcp", headers=VALID_KEY_HEADERS, json=INITIALIZE_BODY)

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload.get("jsonrpc") == "2.0", payload
    assert "result" in payload, payload
    assert payload["result"].get("serverInfo", {}).get("name") == "cloud-access", payload


def test_unauthenticated_initialize_is_401():
    """The complement of the tools/list disclosure test for ``initialize`` --
    both are reachable with no tool call, so both need the same gate."""
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", headers=MCP_HEADERS, json=INITIALIZE_BODY)

    assert response.status_code == 401, response.text
    assert response.json()["code"] == "unauthorized"
    assert "cloud-access" not in response.text


def test_rate_limit_check_runs_before_the_auth_check(restore_event_loop_policy):
    """Pins the ordering decision for a request that is (as far as the mount
    can tell) both rate-limited AND unauthenticated.

    Takes ``restore_event_loop_policy`` for the same reason
    ``test_session_manager_run_is_single_use`` above does: this test's own
    ``anyio.run`` call below leaves the thread's event loop policy with
    ``_set_called=True``/``_loop=None``, which poisons a LATER
    ``asyncio.get_event_loop()`` call in the same process (Mangum's, inside
    ``test_handler_serves_mcp_on_two_consecutive_invocations``) with "There is
    no current event loop" -- exactly the hazard that fixture's own docstring
    documents and exists to prevent.

    Chosen ordering: rate-limit (429) BEFORE the principal check (401) --
    i.e. unchanged from the pre-Task-3 code, which already checked
    ``scope["state"]["rate_limited"]`` first, before any notion of a
    principal-based guard existed. Two reasons this is the right call, not
    just the path of least resistance:

    1. It mirrors the EXISTING REST convention: ``auth.require_principal``
       (src/api/auth.py:344-366) raises the rate-limited 429 FIRST, before
       even considering whether the caller is an API key or a JWT. The mount
       should not invent a different order from the dependency it is
       structurally standing in for.
    2. Through the real ``PrincipalMiddleware`` path this exact combination
       is actually UNREACHABLE: ``authenticate_request`` only ever sets
       ``request.state.rate_limited = True`` AFTER a key has already
       authenticated successfully (src/api/auth.py:529-540) -- a request
       that never resolves a principal never reaches the ``consume_token``
       call at all, so "rate-limited but no principal" cannot occur via the
       middleware. That is exactly why this test talks to ``McpAppSlot``
       directly and fabricates the combination in ``scope["state"]`` by
       hand, with no ``current_principal`` set -- it is the only way to
       observe which check the implementation consults first, rather than
       leaving the order to accident.
    """
    import anyio

    from src.api.mcp_server import McpAppSlot
    from src.api.principal import current_principal

    assert current_principal.get() is None, (
        "test isolation precondition: no other test may leak a principal onto this ContextVar"
    )

    slot = McpAppSlot()
    slot.set_app(object())  # never reached if the guard fires first, as expected

    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "state": {"rate_limited": True}}
    anyio.run(slot, scope, receive, send)

    start = next(m for m in sent if m["type"] == "http.response.start")
    assert start["status"] == 429, (
        f"a rate-limited request with no principal must still get 429, not 401 -- got status {start['status']}"
    )


def test_scim_token_cannot_reach_mcp_through_the_new_guard(monkeypatch):
    """A SCIM token is a valid, non-None principal (``get_principal()`` would
    NOT catch it) -- but it never reaches ``McpAppSlot`` at all.

    ``PrincipalMiddleware.dispatch`` calls
    ``src.api.scim.auth.enforce_path_binding`` for EVERY request, BEFORE
    ``call_next`` runs (src/api/auth.py:582-595): ``/mcp`` is not a SCIM path,
    so a SCIM principal there hits the "SCIM credential outside the SCIM path
    space" branch (src/api/scim/auth.py:88-90) and gets a 403 straight back
    from the middleware -- the router, and therefore this task's new
    ``get_principal() is None`` guard, never runs. This is the same defense
    the admin API already relies on for its own new routes (see
    ``test_a_scim_token_is_403_on_every_new_admin_route`` in
    ``test_scim_admin_router.py``); this test just confirms /mcp inherits it
    too rather than assuming so, since a SCIM token is a real object here, not
    scope-less-and-caught-by-None like the 401 tests above.
    """
    from unittest.mock import patch

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    # Task 6: in the Lambda runtime every Slack call goes through the
    # trusted gateway, whose function name is a hard requirement -- see
    # src/services/slack_client.py. This mirrors the API Lambda's real
    # deployed environment, where api_v1.tf sets the same variable.
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    token_id = "0000111122223333"
    public_record = {
        "token_id": token_id,
        "created_at": "2026-08-10T09:00:00+00:00",
        "created_by": "admin@acme.example",
        "revoked": False,
    }
    headers = {**MCP_HEADERS, "Authorization": f"Bearer scim_{token_id}_secret"}

    with patch("src.api.auth.authenticate_scim_token", return_value=public_record):
        with TestClient(create_app(), raise_server_exceptions=False) as client:
            response = client.post("/mcp", headers=headers, json=TOOLS_LIST_BODY)

    assert response.status_code == 403, response.text
    assert response.json()["code"] == "forbidden"
    assert "request_access" not in response.text


def test_oauth_user_principal_gets_200_with_tools(monkeypatch):
    """    Rationale, restated at the call site so this test's intent survives a
    future reader who has not seen the ruling: ``/mcp``'s mount-level gate
    (``McpAppSlot``) is deliberately "any authenticated principal", not a
    narrower allowlist -- schema disclosure via ``initialize``/``tools/list``
    is what it exists to stop, and per-tool execution authority is decided
    separately, by each tool's own scope check against the caller's actual
    scopes (an ``oauth_user`` token holds ``requests:create``/``requests:read``
    at minimum -- see ``src/api/principal.py::OAUTH_BASE_SCOPES`` -- so this
    is a stronger, not weaker, caller than the deleted JWT-bridged principal,
    which carried ``scopes=frozenset()``).

    This stubs the two real seams the middleware's ``mat_`` branch calls
    (``auth.authenticate_access_token``, ``auth.get_admin_emails``) so this
    actually walks ``PrincipalMiddleware.dispatch`` -> ``authenticate_request``,
    the real path an OAuth-issued token takes. A ContextVar shortcut (just
    calling ``current_principal.set(...)`` before the request) would not
    prove this: ``McpAppSlot`` is a raw ASGI endpoint with no FastAPI
    dependency-injection seam, so the repo's usual dependency_overrides
    shortcut (``tests/api/conftest.py::make_client``) cannot reach it either
    -- a real, middleware-authenticated credential is the only way to exercise
    this specific gate end to end.
    """
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        _authenticate_valid_oauth_user(monkeypatch, client)
        response = client.post("/mcp", headers=MCP_HEADERS, json=TOOLS_LIST_BODY)

    assert response.status_code == 200, response.text
    payload = response.json()
    tool_names = {tool["name"] for tool in payload["result"].get("tools", [])}
    assert "request_access" in tool_names, payload


def test_unauthenticated_mcp_401_carries_www_authenticate_pointing_at_metadata(
    monkeypatch,
):
    """MCP authorization spec discovery hook: the 401 must tell the client
    where the protected-resource metadata lives, or Claude Code has nothing to
    bootstrap from and simply reports 'unauthorized' with no login prompt."""
    monkeypatch.setattr(
        "src.api.oauth.config.get_config_value",
        lambda key, **kwargs: {"api_base_url": "https://api.example.test/Prod"}.get(key),
    )
    with TestClient(create_app()) as client:
        response = client.post("/mcp", json=TOOLS_LIST_BODY, headers=MCP_HEADERS)
    assert response.status_code == 401
    header = response.headers["www-authenticate"]
    assert header.startswith("Bearer ")
    assert 'resource_metadata="https://api.example.test/Prod/.well-known/oauth-protected-resource"' in header


def test_www_authenticate_survives_unconfigured_base_url(monkeypatch):
    """A missing api_base_url must NOT turn the 401 into a 500. The header is
    a discovery convenience; the rejection is the actual security behavior and
    must never depend on configuration being present."""
    monkeypatch.setattr("src.api.oauth.config.get_config_value", lambda key, **kwargs: None)
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/mcp", json=TOOLS_LIST_BODY, headers=MCP_HEADERS)
    assert response.status_code == 401
    assert response.json()["code"] == "unauthorized"
