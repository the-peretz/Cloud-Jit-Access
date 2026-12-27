"""FastAPI application factory for the v1 API.

Route bodies contain ZERO business logic: authorize, call exactly one
src/core entry point (a reader, or -- as of Phase 4's write surface -- a
single mutation like ``create_request``), serialize, return (Global
Constraints).
"""

import contextlib
import logging
import os
import re
import uuid
from collections.abc import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException
from starlette.middleware.cors import CORSMiddleware
from starlette.routing import Route

from src.api.auth import PrincipalMiddleware
from src.api.errors import error_body, install_exception_handlers
from src.api.mcp_server import (
    MCP_MOUNT_PATH,
    McpAppSlot,
    build_mcp_server,
    mcp_asgi_app,
)
from src.api.origin_verify import OriginVerifyMiddleware

# Re-exported, not defined here any more: DEFAULT_SPA_ORIGIN/spa_origins moved
# to src/api/spa_origins.py (a lean leaf with no heavy imports) so the trusted
# Slack boundary can import just the origin list without dragging in this
# whole module's create_app() -- see that module's docstring. Kept importable
# from here unchanged so every existing caller (this file's own use below,
# plus tests patching src.api.app.spa_origins / importing DEFAULT_SPA_ORIGIN
# from here) needs no change.
from src.api.spa_origins import DEFAULT_SPA_ORIGIN, spa_origins  # noqa: F401 -- re-exported

logger = logging.getLogger(__name__)

REQUEST_ID_HEADER = "x-request-id"
REQUEST_ID_HEADER_BYTES = REQUEST_ID_HEADER.encode("latin-1")

# The inbound header is attacker-controlled. It is reflected into both the
# response header (response-splitting risk) and log lines (log-injection
# risk), so it is filtered to a safe charset and bounded in length before
# either use. Anything left empty after filtering is treated as absent.
_ALLOWED_REQUEST_ID_CHARS = re.compile(r"[^A-Za-z0-9._-]")
MAX_REQUEST_ID_LENGTH = 128


# Codes for Starlette's own built-in HTTPExceptions (unmatched route/method),
# reusing the existing vocabulary where one already exists: 401/403/404 mirror
# src/api/auth.py's ApiError("unauthorized", ...) and src/core/errors.py's
# NotAuthorized/NotFound codes, rather than inventing parallel names for the
# same concepts. Module-level (not nested in create_app) so it is importable
# and assertable by tests/other tasks as the declared vocabulary.
HTTP_EXCEPTION_CODES: dict[int, str] = {
    401: "unauthorized",
    403: "not_authorized",
    404: "not_found",
    405: "method_not_allowed",
    # Phase 5: per-key token bucket (src/api/rate_limit.py). The real 429 path
    # is src.api.auth.require_principal raising ApiError("rate_limited", ...)
    # directly, which src/api/errors.py's own handler serves -- this entry
    # exists only so the vocabulary is declared in one place, in case a bare
    # Starlette HTTPException(429) is ever raised instead.
    429: "rate_limited",
}


def _sanitize_request_id(raw: str | None) -> str:
    if raw:
        cleaned = _ALLOWED_REQUEST_ID_CHARS.sub("", raw)[:MAX_REQUEST_ID_LENGTH]
        if cleaned:
            return cleaned
    return str(uuid.uuid4())


class _CorrelationIdApp(FastAPI):
    """FastAPI subclass whose ASGI entrypoint sets ``request.state.request_id``
    on the way in and guarantees the ``x-request-id`` header on the way out.

    This CANNOT be done with ``app.add_middleware`` / ``app.middleware("http")``:
    Starlette pulls any handler registered for ``Exception`` (or status 500)
    out of the normal handler dict and installs it as the ``handler=`` for
    ``ServerErrorMiddleware`` -- the outermost layer, added *before*
    ``self.user_middleware`` in ``build_middleware_stack``. So a response built
    by the bare-``Exception`` handler that ``install_exception_handlers``
    registers (``src/api/errors.py``) is sent through the raw outer ``send``
    and never passes through any middleware added the normal way -- it would
    carry the ``request_id`` in its JSON body but not in the response header.
    Overriding ``__call__`` here wraps ``send`` one layer further out than
    ``ServerErrorMiddleware`` itself, so every response -- success, a mapped
    ``ApiError``/``CoreError``, validation failure, or an unhandled 500 --
    carries the header.
    """

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await super().__call__(scope, receive, send)
            return

        # Starlette's own header lookup (Headers.get / Request.headers) returns
        # the FIRST value when a name repeats; dict(...) over the raw list
        # would instead let the LAST one win. Both are within the sanitized
        # charset either way, so this is not a security fix -- just aligning
        # with Starlette's own semantics so a repeated header never surprises
        # anyone comparing the two.
        incoming = None
        for name, value in scope.get("headers") or []:
            if name == REQUEST_ID_HEADER_BYTES:
                incoming = value
                break
        request_id = _sanitize_request_id(incoming.decode("latin-1") if incoming is not None else None)
        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id
        request_id_header_value = request_id.encode("latin-1")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                # The ASGI-scope correlation id is authoritative: strip any
                # x-request-id a downstream handler set (e.g. via
                # ApiError/HTTPException `headers=`) and replace it with this
                # one, rather than appending and producing a duplicate. The id
                # in the JSON envelope (read from request.state.request_id,
                # the same scope value) and the id in the response header must
                # be the same value by construction -- a handler-supplied
                # x-request-id is discarded, never merged alongside it.
                message_headers = [
                    (name, value) for name, value in (message.get("headers") or []) if name != REQUEST_ID_HEADER_BYTES
                ]
                message_headers.append((REQUEST_ID_HEADER_BYTES, request_id_header_value))
                message["headers"] = message_headers
            await send(message)

        await super().__call__(scope, receive, send_wrapper)


def create_app() -> FastAPI:
    # The /mcp mount (Phase 5 Task 9). The slot is a stable ASGI object in the
    # route table; the LIVE MCP app behind it is built fresh on every lifespan
    # entry below. See src/api/mcp_server.py's module docstring for why it must
    # be per-entry rather than built once here.
    mcp_slot = McpAppSlot()

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        """Enter the MCP session manager's task group for this app's lifetime.

        Starlette does not run a Mount'ed sub-app's lifespan, so the task group
        must be entered HERE or every /mcp POST fails with "Task group is not
        initialized. Make sure to use run()."

        A FRESH server per entry is load-bearing, not a stylistic choice:
        ``session_manager.run()`` is single-use, and Mangum re-enters this
        lifespan on EVERY Lambda invocation against the same module-level
        ``app`` object (``mangum/adapter.py:73-82`` ExitStack -- startup AND
        shutdown per invocation). Reusing one server would trip the single-use
        guard on the second invocation.

        Keep this cheap and idempotent for the same reason: it runs per
        invocation, so anything expensive here (boto3 clients, JWKS prefetch,
        warm caches) is a latency bug on every single request. Building an
        MCPServer and its ASGI app is pure in-process construction -- no I/O.
        """
        mcp_server = build_mcp_server()
        mcp_slot.set_app(mcp_asgi_app(mcp_server))
        try:
            async with mcp_server.session_manager.run():
                yield
        finally:
            mcp_slot.clear()

    docs_enabled = not bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME")) or (
        os.environ.get("API_DOCS_ENABLED", "").strip().casefold() == "true"
    )

    app = _CorrelationIdApp(
        title="Cloud Access API",
        version="1.0.0",
        description="Access-tracking and access-request API for the cloud-access platform.",
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )

    install_exception_handlers(app)

    # Publishes the caller (API key or bridged JWT human) on the ApiPrincipal
    # ContextVar for src/api/scopes.py's require_scope and the Phase 5 MCP
    # tools to read -- see src/api/auth.py::PrincipalMiddleware. Registered
    # after install_exception_handlers so ApiError/CoreError raised by a
    # route's OWN dependencies (require_principal/require_admin/require_scope,
    # all evaluated inside the request handling this middleware wraps) are
    # still caught by those handlers; the middleware itself never raises.
    app.add_middleware(PrincipalMiddleware)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=spa_origins(),
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
        allow_headers=["authorization", "content-type", "idempotency-key", "x-request-id"],
        max_age=300,
    )

    app.add_middleware(OriginVerifyMiddleware)

    # install_exception_handlers (Task 5, src/api/errors.py) registers
    # CoreError / ApiError / RequestValidationError / bare Exception, but not
    # StarletteHTTPException -- so an unmatched route or method falls through
    # Starlette's own default (`{"detail": "Not Found"}` / "Method Not
    # Allowed"), breaking the "every response is enveloped" contract that
    # module's own docstring claims. Not a Task 5 bug to fix by editing
    # errors.py; closing it here keeps the guarantee true for every response
    # this app actually serves.
    #
    # Route bodies should still prefer raising ApiError/CoreError directly --
    # this handler exists to envelope Starlette's own built-in HTTPExceptions
    # (unmatched route/method), not as a first-class error path for route
    # bodies. See HTTP_EXCEPTION_CODES for the declared status->code mapping;
    # anything outside it falls back to the generic "http_error".
    @app.exception_handler(HTTPException)
    async def _http_exception(request: Request, exc: HTTPException):
        request_id = getattr(request.state, "request_id", "unknown")
        message = exc.detail if isinstance(exc.detail, str) else "Request failed"
        code = HTTP_EXCEPTION_CODES.get(exc.status_code, "http_error")
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(code, message, request_id),
            headers=getattr(exc, "headers", None),
        )

    # Routers are imported inside the factory (not at module import) so a
    # router module can import app-layer helpers without a circular import, and
    # so each create_app() call in tests gets a freshly-wired app. Every router
    # declares its own full "/v1/..." paths; there is no prefix= here to keep
    # the route table greppable.
    from src.api.routers import (
        account_sync,
        accounts,
        admin_actions,
        api_keys,
        audit,
        config,
        grants,
        meta,
        oauth_discovery,
        providers,
        requests,
        rules,
        sandbox,
        scim_admin,
        workflows,
        write_requests,
    )

    app.include_router(meta.router)
    app.include_router(requests.router)
    app.include_router(write_requests.router)
    app.include_router(admin_actions.router)
    app.include_router(grants.router)
    app.include_router(audit.router)
    app.include_router(accounts.router)
    app.include_router(providers.router)
    app.include_router(api_keys.router)
    app.include_router(config.router)

    app.include_router(oauth_discovery.router)


    # Phase 6 Task 15: the admin surface for access rules and SCIM tokens.
    # Both declare "/v1/..." paths like every router above; scim_admin's health
    # route is "/v1/scim/health" and NOT "/scim/health" deliberately -- the
    # latter is inside the SCIM path space, where the middleware requires a
    # provisioning token and would 401 the admin the panel exists for.
    #
    # rules.router replaces policies.router (Task 6): the list-level ordered
    # ruleset (GET/PUT /v1/rules) replaces per-row policy CRUD.
    app.include_router(rules.router)
    app.include_router(workflows.router)
    app.include_router(scim_admin.router)
    app.include_router(account_sync.router)
    app.include_router(sandbox.router)

    # SCIM 2.0 (Phase 6). Mounted AFTER the /v1 routers and with their own full
    # "/scim/v2/..." paths, so no /v1 route can be shadowed and the route table
    # stays greppable, exactly like the /v1 routers above.
    #
    # install_scim_exception_handlers must come after install_exception_handlers
    # (line 178): it deliberately REPLACES the ApiError handler that call
    # registered, with one that reshapes the body to an RFC 7644 Error document
    # on /scim/* paths and otherwise reproduces src/api/errors.py's own
    # {code, message, request_id} envelope byte for byte. Registering it before
    # would let the /v1 handler win and JumpCloud would receive an envelope it
    # cannot parse. Pinned from both sides by
    # tests/api/scim/test_scim_auth.py's test_a_401_on_a_scim_path_uses_the
    # _scim_error_schema and test_a_403_on_a_v1_path_uses_the_v1_envelope.
    # GITHUB JIT TASK 8: THE SCIM ROUTERS ARE NO LONGER MOUNTED HERE.
    #
    # They moved to the trusted boundary (src/security/directory_ingress.py),
    # exactly as Task 7 moved the OAuth router, and for the same reason. The
    # directory is an authorization input: eligibility resolves through
    # core.policies, which reads the SCIM user row and its group_ids, so
    # anything able to write those rows can make any person a member of any
    # group and every downstream policy decision then agrees with it.
    #
    # THE IAM HALF IS NOT DONE YET. This role still holds the SCIM table
    # grants, because scim_admin.router (token create/revoke) is still mounted
    # here and needs them. Removing them is deferred with the admin-mutation
    # delegation -- see task-8-report.md section 10. Until then the guarantee
    # is that the ROUTES are gone, not that the capability is.
    #
    # Not behind a flag and not behind a runtime gate: a gate is a fallback,
    # and a check the compromised process runs is a check it can skip.
    #
    # install_scim_exception_handlers is gone with them. Its whole purpose was
    # to reshape ApiError into an RFC 7644 Error document ON /scim/* PATHS, and
    # there are no such paths here any more; leaving it would replace this
    # app's own ApiError handler for nothing. The boundary's app installs it,
    # in the same order relative to install_exception_handlers.
    #
    # tests/security/test_directory_boundary.py asserts this absence
    # structurally -- walking .original_router, because FastAPI hides included
    # routes behind _IncludedRouter and the naive walk sees nothing at all.

    # Appended to the raw route table rather than declared as a router: the MCP
    # app is a whole ASGI application (its own Starlette instance), not a set of
    # FastAPI path operations, so it has no place in the OpenAPI schema and no
    # FastAPI dependencies run for it -- which is exactly why the rate-limit
    # check lives inside McpAppSlot. Last so no /v1/... route can be shadowed.
    # A Route at the exact path -- NOT a Mount, and not a catch-all.
    #
    # Mount("/mcp") cannot serve a bare "/mcp" at all: its regex is
    # ^/mcp/(?P<path>.*)$, so it requires a trailing slash and the router
    # 307-redirects "/mcp" before the sub-app ever runs (an MCP client will not
    # re-POST its body to a redirect). Mount("") does receive the full path but
    # is a catch-all: it swallows unmatched routes and shadows anything
    # registered later, breaking the enveloped-404/405 contracts.
    #
    # Route(path, endpoint=<class instance>) is what the MCP SDK itself uses
    # (lowlevel/server.py:800-813): Starlette treats a non-function endpoint as
    # a raw ASGI app (routing.py:218-224), so the slot is called with
    # (scope, receive, send) and the path is matched exactly.
    #
    # methods=["POST"] ONLY -- deliberately not GET/DELETE. In this
    # configuration (stateless_http=True, json_response=True) there is no
    # session and no event store, so the standalone GET SSE stream can never
    # carry anything: _handle_stateless_request opens a transport whose GET
    # stream never terminates, and the request hangs until API Gateway's 29s
    # integration timeout (api_v1.tf) -- pinning and billing a full invocation.
    # Because that happens before any principal is resolved, the per-key 429
    # gate never fires for it, making an anonymous GET /mcp a trivially cheap
    # unauthenticated resource-exhaustion vector. Restricting the verb makes
    # GET answer 405 immediately, exactly as DELETE already did.
    # Guarded by test_get_mcp_is_405_and_does_not_hang.
    app.router.routes.append(Route(MCP_MOUNT_PATH, endpoint=mcp_slot, methods=["POST"], include_in_schema=False))
    return app


app = create_app()
