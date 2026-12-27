"""Remote MCP server mounted at /mcp, authenticated by API key.

Verified against the INSTALLED mcp 2.0.0 (not from memory):
  * v2 renamed FastMCP -> MCPServer (``mcp.server.mcpserver``).
  * json_response / stateless_http moved OUT of the constructor into
    ``streamable_http_app()`` -- the installed signature is
    ``(streamable_http_path, json_response, stateless_http, event_store,
    retry_interval, max_request_body_size, transport_security, host)``.
  * ``transport_security`` -- **the plan's research section is WRONG about this
    one, and it would have broken every deployed /mcp request.** It claims
    "passing ``transport_security=None`` constructs it with protection
    disabled". That is true of ``TransportSecurityMiddleware.__init__`` in
    isolation, but NOT of the path we actually take: ``streamable_http_app``
    takes ``host: str = "127.0.0.1"``, and ``lowlevel/server.py:739`` does

        if transport_security is None and host in ("127.0.0.1", "localhost", "::1"):
            transport_security = TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"], ...)

    So ``None`` + the default host AUTO-ENABLES protection locked to
    localhost. Behind API Gateway the Host header is the execute-api or custom
    domain, so every real request would be rejected **421 Misdirected Request
    ("Invalid Host header")**. Verified by observing exactly that 421 locally.
    We therefore pass EXPLICIT settings with protection disabled, which is the
    only way to get the behavior the plan intended. Safe here because the
    mount is not browser-reachable as an ambient-credential endpoint: callers
    authenticate with a bearer API key, never a cookie, so DNS rebinding wins
    an attacker nothing. Pinned by
    ``test_dns_rebinding_protection_is_disabled_for_api_gateway_hosts``.
  * ``StreamableHTTPSessionManager.run()`` is single-use (``_has_started``;
    raises RuntimeError "can only be called once per instance") and Starlette
    does not run nested lifespans under Mount, so ``create_app()`` owns
    entering ``session_manager.run()``.

Tools are thin wrappers over src/core/. Identity comes from the ContextVar in
src/api/principal.py, never from headers -- that is what lets the in-memory
``Client(mcp)`` tests set identity with no HTTP layer.

**The mount itself is also gated (Task 3), not just each tool body.**
``McpAppSlot.__call__`` below rejects any request with no principal on that
same ContextVar before forwarding into the MCP app, with a REST-shaped 401.
This closes a gap the original design accepted: ``initialize`` and
``tools/list`` never call a tool, so per-tool gating alone left the full tool
registry (names/descriptions/schemas) readable with no credential at all. See
``McpAppSlot``'s own docstring for the full reasoning and its ordering
relative to the rate-limit check.

**Why the server is rebuilt per lifespan entry (Task 9 correction to the
plan).** The phase-5 plan's research section assumed "a fresh MCPServer is
built per invocation inside the app factory". It is not: ``src/api/app.py``
ends with a module-level ``app = create_app()`` and ``src/api/handler.py``
wraps that single object, so the factory runs once per CONTAINER while Mangum
enters and exits a fresh ``LifespanCycle`` around EVERY invocation
(``mangum/adapter.py:73-82`` -- an ``ExitStack``, so shutdown runs at the end
of each ``__call__``). Binding one ``MCPServer`` for the app's lifetime would
therefore re-enter the same ``session_manager.run()`` on invocation 2 and trip
its single-use guard; ``LifespanCycle.run`` swallows that RuntimeError via
``except BaseException``, leaving the task group uninitialized so every later
/mcp POST fails with "Task group is not initialized". So the lifespan builds a
fresh server + fresh ASGI app on each entry and publishes it through
``McpAppSlot`` below, which is what makes the plan's stated invariant actually
true. Regression test:
``tests/api/test_mcp_mount.py::test_handler_serves_mcp_on_two_consecutive_invocations``.

Construction is pure Python (no I/O, no boto3, no JWKS), which is what keeps
per-invocation rebuilding compatible with the "lifespan stays cheap" Global
Constraint.
"""

from __future__ import annotations

import json
import logging
import re
import time

import anyio
from starlette.applications import Starlette

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from src.api.auth import UNAUTHORIZED_MESSAGE
from src.api.errors import error_body
from src.api.principal import get_principal

logger = logging.getLogger(__name__)

# The external path the MCP server is served on. Used BOTH as the Mount prefix
# in src/api/app.py and as the SDK's streamable_http_path, which must agree --
# see mcp_asgi_app's docstring on why the sub-app registers the full external
# path rather than "/".
MCP_MOUNT_PATH = "/mcp"

MCP_SERVER_NAME = "cloud-access"
MCP_INSTRUCTIONS = (
    "Request and track cloud access (AWS, Tencent, Alicloud) for the identity that "
    "owns the API key in use. Call list_accounts and list_roles first to discover "
    "valid arguments, then request_access. Requests may require human approval."
)

# JSON-RPC 2.0 "Internal error". The mount's 429 carries a JSON-RPC error
# object (not just a bare HTTP body) so an MCP client parses a structured
# failure rather than choking on an unexpected payload; the HTTP status is
# still 429 so plain HTTP clients and API Gateway logs see the real outcome.
# -32000 is in the reserved implementation-defined server-error range.
JSONRPC_RATE_LIMITED_CODE = -32000
RATE_LIMITED_MESSAGE = "API key rate limit exceeded"


# The MCP authorization spec's discovery hook: a 401 from a protected resource
# points the client at its protected-resource metadata, which names the
# authorization server, which is how Claude Code knows to open a browser
# instead of just reporting "unauthorized". Built from the CONFIGURED base URL
# (never the inbound Host header -- that is attacker-controlled and would let
# someone aim a real user's login at a site of their choosing).
def www_authenticate_header() -> bytes | None:
    """``Bearer resource_metadata="<url>"``, or ``None`` when unconfigured.

    Imported lazily inside the function body so ``src/api/mcp_server.py`` --
    which ``src/api/app.py`` imports at module scope -- does not pull the
    config module (and through it ``src.services.dynamo``) into the import
    graph of every cold start before it is needed.
    """
    from src.api.oauth.config import resource_metadata_url

    url = resource_metadata_url()
    if not url:
        return None
    return f'Bearer resource_metadata="{url}"'.encode("latin-1")


def build_mcp_server() -> MCPServer:
    """Construct the server and register every tool.

    Cheap by contract: called on every lifespan entry (see the module
    docstring), so this must stay pure construction -- no I/O.
    """
    server = MCPServer(name=MCP_SERVER_NAME, instructions=MCP_INSTRUCTIONS)
    from src.api import mcp_agent_tools, mcp_tools

    mcp_tools.register(server)
    mcp_agent_tools.register_agent_tools(server)
    _disable_subscriptions_listen(server)
    return server


LISTEN_METHOD = "subscriptions/listen"
JSONRPC_METHOD_NOT_FOUND_CODE = -32601
JSONRPC_TIMEOUT_CODE = -32001


def _disable_subscriptions_listen(server) -> None:
    """Unregister the SDK's ``subscriptions/listen`` handler.

    mcp 2.0.0 answers a 2026-07-28 ``subscriptions/listen`` POST with an endless
    SSE stream that is exempt from ``json_response=True``. Mangum + HTTP API
    cannot stream, so the invocation ran to the 29 s timeout (API GW 504). The
    SDK derives ``listChanged``/``subscribe`` in ``server/discover`` from this
    registry, so removing the entry also stops the server inviting the call.

    MCPServer has no public switch, hence the private attributes. Fail loudly if
    they move: a silent skip after an SDK upgrade would reintroduce the hang.
    """
    handlers = getattr(getattr(server, "_lowlevel_server", None), "_request_handlers", None)
    if not isinstance(handlers, dict) or LISTEN_METHOD not in handlers:
        raise RuntimeError(
            f"cannot disable {LISTEN_METHOD}: the MCP SDK's _lowlevel_server._request_handlers "
            "registry changed shape. Re-verify how the installed mcp version serves it before shipping, "
            "or /mcp will hang to the Lambda timeout again."
        )
    del handlers[LISTEN_METHOD]


# DNS-rebinding protection must be disabled EXPLICITLY, not by passing None --
# see the module docstring: None + the default host="127.0.0.1" auto-enables it
# locked to localhost, which 421s every request arriving through API Gateway.
API_GATEWAY_TRANSPORT_SECURITY = TransportSecuritySettings(enable_dns_rebinding_protection=False)


def mcp_asgi_app(server: MCPServer) -> Starlette:
    """The streamable-HTTP ASGI app, stateless so any Lambda invocation can serve it.

    ``streamable_http_path=MCP_MOUNT_PATH`` -- the FULL external ``/mcp``, which
    is also the SDK's own default -- because the sub-app is reached through a
    ``Mount("")`` that strips nothing, so its internal
    ``Route(streamable_http_path)`` must spell the real path.

    The brief suggested ``"/"`` with ``Mount("/mcp")`` to avoid a ``/mcp/mcp``
    double prefix. That combination cannot work: ``Mount("/mcp")``'s regex is
    ``^/mcp/(?P<path>.*)$``, so it does not match a bare ``/mcp`` at all and the
    parent router 307-redirects to ``/mcp/`` before the sub-app ever runs -- and
    an MCP client will not transparently re-POST its body to a redirect.
    Pinned by ``test_mcp_endpoint_is_served_without_a_redirect``.
    """
    return server.streamable_http_app(
        streamable_http_path=MCP_MOUNT_PATH,
        json_response=True,
        stateless_http=True,
        transport_security=API_GATEWAY_TRANSPORT_SECURITY,
    )


def _rate_limited_response_body(request_id: object) -> bytes:
    """A JSON-RPC error envelope, echoing the request's ``id`` when it had one."""
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {
                "code": JSONRPC_RATE_LIMITED_CODE,
                "message": RATE_LIMITED_MESSAGE,
                "data": {"code": "rate_limited"},
            },
        }
    ).encode("utf-8")


# The Lambda timeout is 29 s (the HTTP API integration cap is 30 s). For async work
# the bound below returns a JSON-RPC error before the Lambda timeout instead of a
# bare gateway 504. It does NOT shorten sync tools: they run in an uncancellable
# worker thread, so the invocation still ends only when the tool does (up to the
# Lambda timeout), and a tool that finishes after the budget has its result
# discarded -- hence the "outcome unknown" wording of the timeout error.
MCP_REQUEST_BOUND_SECONDS = 25.0
_MCP_BOUND_MARGIN_SECONDS = 3.0
_MCP_BOUND_FLOOR_SECONDS = 1.0

_SAFE_LOG_VALUE = re.compile(r"[^A-Za-z0-9._:/@-]")


def request_budget_seconds(scope) -> float:
    """Seconds one /mcp request may run: Lambda remaining time minus a margin,
    capped at MCP_REQUEST_BOUND_SECONDS; the cap alone when there is no Lambda
    context (local runs, tests)."""
    getter = getattr(scope.get("aws.context"), "get_remaining_time_in_millis", None)
    if callable(getter):
        try:
            remaining = float(getter()) / 1000.0
        except Exception:  # noqa: BLE001 -- an untrusted getter must never fail the request
            return MCP_REQUEST_BOUND_SECONDS
        return max(_MCP_BOUND_FLOOR_SECONDS, min(remaining - _MCP_BOUND_MARGIN_SECONDS, MCP_REQUEST_BOUND_SECONDS))
    return MCP_REQUEST_BOUND_SECONDS


def _log_value(value: object) -> str:
    """Caller-controlled text made safe for a log line (no spaces/newlines, bounded)."""
    return _SAFE_LOG_VALUE.sub("_", str(value))[:64] or "-"


def _jsonrpc_error_body(request_id: object, code: int, message: str, data: dict | None = None) -> bytes:
    error: dict = {"code": code, "message": message}
    if data:
        error["data"] = data
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "error": error}).encode("utf-8")


async def _send_json(send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


async def _read_body(receive) -> tuple[bytes, dict | None]:
    """The request body, plus the non-request message (a disconnect) that ended
    the read early, if any, so it can be replayed to the inner app."""
    chunks = []
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return b"".join(chunks), message
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks), None


def _peek(body: bytes) -> tuple[str | None, object, str | None]:
    """(method, JSON-RPC id, tool name) from a request body; never raises and
    never returns params/arguments."""
    try:
        payload = json.loads(body or b"{}")
    except Exception:  # noqa: BLE001
        return None, None, None
    if not isinstance(payload, dict):
        return None, None, None
    method = payload.get("method")
    method = method if isinstance(method, str) else None
    identifier = payload.get("id")
    if not isinstance(identifier, (str, int)) or isinstance(identifier, bool):
        identifier = None
    tool = None
    params = payload.get("params")
    if method == "tools/call" and isinstance(params, dict) and isinstance(params.get("name"), str):
        tool = params["name"]
    return method, identifier, tool


class McpAppSlot:
    """The ASGI app served at /mcp: a stable object that forwards to whichever
    per-lifespan MCP app is currently live, and enforces the rate limit and
    authentication gates.

    Registered as ``Route(MCP_MOUNT_PATH, endpoint=<this instance>)`` -- a
    class instance, which Starlette treats as a raw ASGI app
    (``routing.py:218-224``), the same shape the MCP SDK itself uses. A
    ``Mount`` is wrong here in both spellings: ``Mount("/mcp")`` never matches a
    bare ``/mcp`` (307s to ``/mcp/``), and ``Mount("")`` is a catch-all that
    breaks unmatched-route 404/405 enveloping.

    Three jobs, all structural:

    1. **Indirection.** The route is built once by ``create_app()``, but the MCP
       app behind it must be rebuilt on every lifespan entry (see the module
       docstring). Pointing the route at this slot instead of an ``MCPServer``'s
       app directly is what lets the lifespan swap the real app underneath a
       route table that never changes.

    2. **The rate-limit gate (Task 6's carried finding, recorded in
       ``src/api/rate_limit.py``'s docstring).** ``PrincipalMiddleware``
       consumes a bucket token for an api_key request and only RECORDS
       exhaustion on ``request.state.rate_limited``; the structured 429 is
       raised by ``auth.require_principal``, a FastAPI DEPENDENCY. A /mcp POST
       is served by this raw Starlette sub-app and evaluates no FastAPI
       dependencies at all, so nothing would ever read that flag -- an MCP
       caller would drain its bucket and never be limited, which is exactly
       the "one agent's retry loop" case per-key isolation exists to stop. So
       the flag is checked HERE, the one place every /mcp request must pass
       through.

       Reading it off ``scope["state"]`` (rather than a ``Request`` object) is
       what makes this work: ``Request.state`` is backed by ``scope["state"]``,
       ``_CorrelationIdApp.__call__`` already does
       ``scope.setdefault("state", {})``, and ``PrincipalMiddleware`` is added
       via ``app.add_middleware`` so it wraps the router and therefore runs for
       a ``Mount`` in ``app.router.routes`` too.

    3. **The authentication gate (Task 3, closing a Phase 5 Self-Review
       finding).** The mount used to let an unauthenticated request all the
       way into the MCP app: every DATA-touching tool already gated itself
       via ``_require_scope_for_tool``, so the accepted design at the time
       was "the mount is transport-and-quota only, auth lives in the tool."
       That split missed that ``initialize`` and ``tools/list`` never call a
       tool at all -- they are answered by the SDK itself -- so an
       unauthenticated caller could freely enumerate the full tool registry
       (names, descriptions, and JSON schemas) with no credential whatsoever.
       No legitimate caller needs that: the real mcp==2.0.0 streamable-http
       client always sends its Authorization header on every request
       including ``initialize``, and every tool call already requires a key.
       So this class now reads the SAME ContextVar every tool body already
       reads (``get_principal()``/``current_principal``, set by
       ``PrincipalMiddleware`` before the slot ever runs) and rejects with a
       401 before forwarding anywhere, closing the disclosure gap at the one
       place every /mcp request must pass through -- the same reasoning that
       put the rate-limit check here. Checked AFTER the rate-limit check
       (see ``test_rate_limit_check_runs_before_the_auth_check`` for why:
       it mirrors ``auth.require_principal``, which also raises its 429
       before considering identity, and the two states cannot both be
       true for a real request through ``PrincipalMiddleware`` since a
       bucket is only ever consumed for a key that already authenticated).

       As of the 2026-08-13 OAuth spec this 401 also carries a
       ``WWW-Authenticate: Bearer resource_metadata="..."`` header -- the MCP
       authorization spec's discovery hook, and the reason a client opens a
       browser rather than simply reporting failure. It is best-effort: an
       unconfigured base URL drops the header, never the 401.
    """

    def __init__(self) -> None:
        self._app = None

    def set_app(self, app) -> None:
        self._app = app

    def clear(self) -> None:
        self._app = None

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http" and scope.get("state", {}).get("rate_limited"):
            await self._send_rate_limited(scope, receive, send)
            return

        if scope["type"] == "http" and get_principal() is None:
            await self._send_unauthorized(scope, receive, send)
            return

        if self._app is None:
            # Only reachable if the ASGI server never ran the lifespan (e.g.
            # Mangum with lifespan="off"). Fail loudly rather than serving a
            # confusing "Task group is not initialized" from deeper in the SDK.
            logger.error(
                "/mcp received a request with no live MCP app -- the parent "
                "lifespan did not run (Mangum lifespan must be 'on')"
            )
            raise RuntimeError(
                "The /mcp mount has no live MCP app: src.api.app.create_app()'s "
                "lifespan never ran. The Lambda handler must use "
                "Mangum(app, lifespan='on')."
            )

        await self._serve(scope, receive, send)

    async def _serve(self, scope, receive, send) -> None:
        """Forward into the MCP app with a refusal for listen, a time bound for
        async work (sync tools run to completion in a thread; see
        MCP_REQUEST_BOUND_SECONDS), and one start/end log line per request."""
        body, early_message = await _read_body(receive)
        method, rpc_id, tool = _peek(body)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        header_method = headers.get("mcp-method")

        principal = get_principal()
        kind = getattr(principal, "actor_type", "unknown")
        key_id = getattr(principal, "actor", "-") if kind == "api_key" else "-"
        logger.info(
            "mcp request start method=%s id=%s mcp_method_hdr=%s protocol_version=%s tool=%s principal_kind=%s key_id=%s",
            _log_value(method),
            _log_value(rpc_id),
            _log_value(header_method),
            _log_value(headers.get("mcp-protocol-version")),
            _log_value(tool),
            _log_value(kind),
            _log_value(key_id),
        )
        started_at = time.monotonic()
        state = {"status": None, "started": False, "finished": False}

        async def recording_send(message) -> None:
            if message["type"] == "http.response.start":
                state["started"] = True
                state["status"] = message["status"]
            elif message["type"] == "http.response.body" and not message.get("more_body", False):
                state["finished"] = True
            await send(message)

        try:
            if LISTEN_METHOD in (method, header_method):
                # Defence in depth behind _disable_subscriptions_listen: a listen
                # stream can never be delivered through Mangum.
                await _send_json(
                    recording_send,
                    404,
                    _jsonrpc_error_body(rpc_id, JSONRPC_METHOD_NOT_FOUND_CODE, "Method not found"),
                )
                return

            replayed = False

            async def replay_receive():
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return early_message or {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            with anyio.move_on_after(request_budget_seconds(scope)) as bound:
                await self._app(scope, replay_receive, recording_send)
            if bound.cancelled_caught:
                logger.warning(
                    "mcp request exceeded its time bound method=%s id=%s response_started=%s elapsed_ms=%d",
                    _log_value(method),
                    _log_value(rpc_id),
                    state["started"],
                    int((time.monotonic() - started_at) * 1000),
                )
                if not state["started"]:
                    await _send_json(
                        recording_send,
                        504,
                        _jsonrpc_error_body(
                            rpc_id,
                            JSONRPC_TIMEOUT_CODE,
                            "Request timed out; the outcome is unknown and the operation may have completed. "
                            "Check its state (for example get_request_status or the list tools) before retrying.",
                            {"code": "mcp_timeout", "outcome": "unknown"},
                        ),
                    )
                elif not state["finished"]:
                    await recording_send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            logger.info(
                "mcp request end method=%s id=%s status=%s duration_ms=%d",
                _log_value(method),
                _log_value(rpc_id),
                state["status"] if state["status"] is not None else "none",
                int((time.monotonic() - started_at) * 1000),
            )

    async def _send_unauthorized(self, scope, receive, send) -> None:
        """Reject with the same ``{code, message, request_id}`` envelope the
        REST API uses for ``ApiError("unauthorized", ...)`` (see
        ``src.api.errors.error_body`` / ``src.api.auth._unauthorized``) --
        deliberately NOT the JSON-RPC error envelope ``_send_rate_limited``
        uses. This is a REST-parity choice, not an inconsistency: the brief
        pins the REST shape verbatim, and unlike the 429 case there is no
        JSON-RPC ``id`` worth echoing here -- an unauthenticated caller's body
        is not trusted enough to bother parsing, and the whole point of this
        gate is to reveal nothing about the MCP surface, including its
        JSON-RPC framing, to a caller with no credential.

        ``scope["state"]["request_id"]`` mirrors
        ``getattr(request.state, "request_id", "unknown")`` used by
        ``src.api.errors.install_exception_handlers`` -- ``_CorrelationIdApp``
        (src/api/app.py) sets it before the router runs, for every request
        including this one.
        """
        request_id = scope.get("state", {}).get("request_id", "unknown")
        body = json.dumps(error_body("unauthorized", UNAUTHORIZED_MESSAGE, request_id)).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("latin-1")),
        ]
        # The challenge is a DISCOVERY convenience. A missing api_base_url (or
        # any failure building it) must never turn a correct 401 into a 500 --
        # the rejection is the security behavior; the header only makes the
        # login prompt possible.
        try:
            challenge = www_authenticate_header()
        except Exception:  # never let discovery config break the rejection
            challenge = None
        if challenge:
            headers.append((b"www-authenticate", challenge))
        await send({"type": "http.response.start", "status": 401, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _send_rate_limited(self, scope, receive, send) -> None:
        request_id = await self._request_id(receive)
        body = _rate_limited_response_body(request_id)
        await send(
            {
                "type": "http.response.start",
                "status": 429,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("latin-1")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    async def _request_id(receive) -> object:
        """The JSON-RPC ``id`` of the inbound request, or None.

        Drained defensively: the body may be chunked, absent, or not JSON at
        all (a rate-limited caller's payload is untrusted and never validated
        here), and echoing ``id: null`` is valid JSON-RPC -- so any failure to
        parse degrades to None rather than turning the 429 into a 500.
        """
        try:
            chunks = []
            while True:
                message = await receive()
                if message["type"] != "http.request":
                    break
                chunks.append(message.get("body", b""))
                if not message.get("more_body", False):
                    break
            payload = json.loads(b"".join(chunks) or b"{}")
        except Exception:
            return None
        if isinstance(payload, dict):
            identifier = payload.get("id")
            if isinstance(identifier, (str, int)) and not isinstance(identifier, bool):
                return identifier
        return None
