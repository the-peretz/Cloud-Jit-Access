from unittest.mock import patch

import pytest


class TestAppWiring:
    def test_openapi_docs_are_served(self, make_client):
        client = make_client()
        assert client.get("/docs").status_code == 200
        schema = client.get("/openapi.json").json()
        assert schema["info"]["title"] == "Cloud Access API"
        assert schema["info"]["version"] == "1.0.0"

    def test_health_is_unauthenticated(self, make_client):
        client = make_client(unauthenticated=True)
        response = client.get("/v1/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    def test_correlation_id_header_is_returned(self, make_client):
        client = make_client()
        response = client.get("/v1/me")
        assert response.headers["x-request-id"]

    def test_client_supplied_correlation_id_is_echoed(self, make_client):
        client = make_client()
        response = client.get("/v1/me", headers={"x-request-id": "trace-abc"})
        assert response.headers["x-request-id"] == "trace-abc"

    def test_correlation_id_with_control_chars_is_sanitized(self, make_client):
        """Attacker-controlled header: CR/LF must never reach logs or the
        response header (log injection / header/response splitting)."""
        client = make_client()
        response = client.get("/v1/me", headers={"x-request-id": "bad\r\nInjected: 1"})
        request_id = response.headers["x-request-id"]
        assert "\r" not in request_id
        assert "\n" not in request_id
        assert request_id

    def test_correlation_id_is_length_bounded(self, make_client):
        client = make_client()
        huge = "a" * 5000
        response = client.get("/v1/me", headers={"x-request-id": huge})
        assert len(response.headers["x-request-id"]) < 5000

    def test_correlation_id_empty_after_sanitizing_falls_back_to_generated(self, make_client):
        """A header that is entirely disallowed characters must not produce
        an empty request id -- fall back to a generated one."""
        client = make_client()
        response = client.get("/v1/me", headers={"x-request-id": "\r\n\r\n"})
        assert response.headers["x-request-id"]

    def test_unhandled_exception_still_carries_correlation_id_header(self, make_client):
        """The bare-Exception path is served by Starlette's ServerErrorMiddleware,
        which sits OUTSIDE app.middleware("http") -- verify the header still
        makes it onto the response, not just into the JSON envelope."""
        from fastapi import APIRouter

        from src.api.app import create_app

        app = create_app()
        router = APIRouter()

        @router.get("/v1/boom-unhandled")
        def boom_unhandled():
            raise RuntimeError("boom")

        app.include_router(router)
        from fastapi.testclient import TestClient

        response = TestClient(app, raise_server_exceptions=False).get("/v1/boom-unhandled")
        assert response.status_code == 500
        assert response.headers["x-request-id"]
        body = response.json()
        assert body["request_id"] == response.headers["x-request-id"]

    def test_docs_are_disabled_in_lambda(self, monkeypatch):
        """Anonymous /docs + /openapi.json hand an attacker the full /v1 route
        inventory (2026-08-17 audit G1). In Lambda they must 404 unless
        API_DOCS_ENABLED=true is set explicitly (test fixtures set it; the
        terraform env block must not -- pinned in tests/test_terraform_security.py)."""
        from fastapi.testclient import TestClient

        from src.api.app import create_app

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        monkeypatch.delenv("API_DOCS_ENABLED", raising=False)
        client = TestClient(create_app(), raise_server_exceptions=False)
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/docs/oauth2-redirect").status_code == 404
        # The liveness probe must be untouched by the docs gate.
        assert client.get("/v1/health").status_code == 200

    def test_docs_are_served_outside_lambda(self, monkeypatch):
        from fastapi.testclient import TestClient

        from src.api.app import create_app

        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.delenv("API_DOCS_ENABLED", raising=False)
        client = TestClient(create_app(), raise_server_exceptions=False)
        assert client.get("/docs").status_code == 200


class TestMeEndpoint:
    def test_returns_identity_echo(self, make_client):
        """``permissions`` lists eight areas since 2026-12-23 (view-only areas)."""
        client = make_client(email="alice@acme.example", is_admin=False)
        capability = {"visible": False, "accepting": False}
        # The sandbox capability has its own tests (tests/api/test_me_sandbox.py); stubbed here so the
        # identity echo does not read the lease table.
        with patch("src.api.routers.meta.leases.sandbox_capability", return_value=capability):
            body = client.get("/v1/me").json()
        assert body == {
            "email": "alice@acme.example",
            "actor_type": "user",
            "is_admin": False,
            "sandbox": capability,
            "permissions": dict.fromkeys(
                ("api_keys", "rules", "scim_tokens", "account_sync", "audit", "workflows", "requests", "sandboxes"),
                "none",
            ),
        }

    def test_admin_flag_is_reflected(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        assert client.get("/v1/me").json()["is_admin"] is True

    def test_unauthenticated_request_is_structured_401(self, make_client):
        client = make_client(unauthenticated=True)
        response = client.get("/v1/me")
        assert response.status_code == 401
        body = response.json()
        assert set(body) == {"code", "message", "request_id"}
        assert body["code"] == "unauthorized"
        assert body["request_id"] == response.headers["x-request-id"]


class TestErrorEnvelope:
    def test_unknown_route_is_404(self, make_client):
        client = make_client()
        assert client.get("/v1/nope").status_code == 404

    def test_unknown_route_uses_the_spec_envelope(self, make_client):
        """StarletteHTTPException isn't one of the four handlers Task 5
        registers; app.py adds its own handler so a 404 doesn't leak
        Starlette's default {"detail": ...} shape instead of the envelope."""
        client = make_client()
        response = client.get("/v1/nope")
        body = response.json()
        assert set(body) == {"code", "message", "request_id"}
        assert body["code"] == "not_found"
        assert body["request_id"] == response.headers["x-request-id"]

    def test_core_error_is_mapped_and_enveloped(self, make_client):
        """A NotFound raised inside a route becomes a 404 with the spec envelope."""
        from fastapi import APIRouter

        from src.api.app import create_app
        from src.core.errors import NotFound

        app = create_app()
        router = APIRouter()

        @router.get("/v1/boom")
        def boom():
            raise NotFound("Request req-x not found")

        app.include_router(router)
        from fastapi.testclient import TestClient

        response = TestClient(app, raise_server_exceptions=False).get("/v1/boom")
        assert response.status_code == 404
        body = response.json()
        assert body["code"] == "not_found"
        assert body["message"] == "Request req-x not found"
        assert body["request_id"]

    def test_method_not_allowed_gets_a_declared_code_not_http_error(self, make_client):
        """A live case, not hypothetical: POST /v1/health (GET-only) is a
        StarletteHTTPException(405) that must not collapse to the generic
        "http_error" fallback -- it has a declared code in _HTTP_EXCEPTION_CODES."""
        client = make_client()
        response = client.post("/v1/health")
        assert response.status_code == 405
        body = response.json()
        assert set(body) == {"code", "message", "request_id"}
        assert body["code"] == "method_not_allowed"
        assert body["request_id"] == response.headers["x-request-id"]
        # Starlette attaches exc.headers = {"Allow": "GET"} to a 405; the
        # correlation-id handler passes headers= through on the JSONResponse
        # and only strips/replaces x-request-id -- Allow must survive.
        assert response.headers["allow"]

    def test_validation_error_correlation_id_matches_header(self, make_client):
        """The 422 leg (RequestValidationError) is a distinct handler from
        both the bare-Exception and HTTPException paths -- verify its envelope
        request_id also matches the response header, not just that a header
        exists."""
        from fastapi import APIRouter

        from src.api.app import create_app

        app = create_app()
        router = APIRouter()

        @router.get("/v1/needs-int")
        def needs_int(count: int):
            return {"count": count}

        app.include_router(router)
        from fastapi.testclient import TestClient

        response = TestClient(app, raise_server_exceptions=False).get(
            "/v1/needs-int",
            params={"count": "not-an-int"},
            headers={"x-request-id": "trace-422"},
        )
        assert response.status_code == 422
        body = response.json()
        assert body["code"] == "invalid_request"
        assert response.headers["x-request-id"] == "trace-422"
        assert body["request_id"] == "trace-422"


class TestCorsPreflight:
    'Testcorspreflight.'

    def test_preflight_on_v1_me_is_2xx_with_cors_headers_and_no_auth_needed(self, make_client, monkeypatch):
        monkeypatch.setenv("SPA_ORIGIN", "https://dexample000001.cloudfront.net")
        client = make_client(unauthenticated=True)
        response = client.options(
            "/v1/me",
            headers={
                "Origin": "https://dexample000001.cloudfront.net",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert 200 <= response.status_code < 300
        assert response.headers["access-control-allow-origin"] == "https://dexample000001.cloudfront.net"
        allowed_methods = {method.strip() for method in response.headers["access-control-allow-methods"].split(",")}
        assert {"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"} <= allowed_methods

    def test_preflight_on_scim_path_is_2xx_and_leaks_nothing(self, make_client, monkeypatch):
        """SCIM is server-to-server, but a browser preflight against it must
        still short-circuit cleanly rather than tripping
        ``enforce_path_binding``'s 401-for-non-SCIM-credential check -- that
        check must never even run for an OPTIONS request. This asserts only
        the shape of a bare CORS response (status + headers); it deliberately
        does not assert anything about SCIM user data, since a preflight
        response body carries none to leak in the first place."""
        monkeypatch.setenv("SPA_ORIGIN", "https://dexample000001.cloudfront.net")
        client = make_client(unauthenticated=True)
        response = client.options(
            "/scim/v2/Users",
            headers={
                "Origin": "https://dexample000001.cloudfront.net",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert 200 <= response.status_code < 300
        assert response.headers["access-control-allow-origin"] == "https://dexample000001.cloudfront.net"
        assert response.text != ""  # CORSMiddleware's plain "OK" body
        assert "Resources" not in response.text
        assert "urn:ietf:params:scim" not in response.text

    def test_real_scim_get_still_requires_a_scim_token_after_cors_is_added(self, make_client):
        """CORSMiddleware answers OPTIONS only -- a real GET must still reach
        PrincipalMiddleware/enforce_path_binding exactly as before. Existing
        coverage lives in tests/api/scim/test_scim_auth.py; this is a narrow
        regression pin scoped to create_app() itself, post-CORS-change."""
        client = make_client(unauthenticated=True)
        response = client.get(
            "/scim/v2/Users",
            headers={"Origin": "https://dexample000001.cloudfront.net"},
        )
        assert response.status_code == 401

    def test_unauthenticated_get_me_still_401s_cors_does_not_swallow_auth(self, make_client):
        """CORSMiddleware's simple_response path (a normal, non-preflight
        request carrying an Origin header) must merely ADD CORS headers, never
        replace the app's own auth decision."""
        client = make_client(unauthenticated=True)
        response = client.get(
            "/v1/me",
            headers={"Origin": "https://dexample000001.cloudfront.net"},
        )
        assert response.status_code == 401
        body = response.json()
        assert body["code"] == "unauthorized"

    def test_preflight_with_the_spas_real_request_headers_is_2xx(self, make_client, monkeypatch):
        """Pins the ACTUAL preflight shape the browser sends, not just a bare
        Access-Control-Request-Method probe: CORSMiddleware.preflight_response
        rejects (400) any Access-Control-Request-Headers entry not covered by
        allow_headers (plus Starlette's own CORS-safelisted set), so a header
        the SPA sends but this test never exercised could pass every other
        test here while still failing in the browser. web/src/api/client.ts
        sets exactly authorization, content-type (both also
        CORS-safelisted), and Idempotency-Key on its write requests."""
        monkeypatch.setenv("SPA_ORIGIN", "https://dexample000001.cloudfront.net")
        client = make_client(unauthenticated=True)
        response = client.options(
            "/v1/rules",
            headers={
                "Origin": "https://dexample000001.cloudfront.net",
                "Access-Control-Request-Method": "PUT",
                "Access-Control-Request-Headers": "authorization,content-type,idempotency-key",
            },
        )
        assert 200 <= response.status_code < 300
        assert response.headers["access-control-allow-origin"] == "https://dexample000001.cloudfront.net"

    def test_preflight_response_still_carries_the_correlation_id_header(self, make_client, monkeypatch):
        """_CorrelationIdApp overrides FastAPI.__call__, which wraps
        Starlette's ENTIRE middleware stack (every layer, including
        CORSMiddleware) -- so even though CORSMiddleware answers the
        preflight without ever calling down into PrincipalMiddleware, the
        x-request-id header still gets stamped onto the response, exactly
        like every other response this app serves. Verified directly against
        a throwaway ASGI app in this worktree's own venv before relying on it
        here; pinned as a real assertion, not left undocumented."""
        monkeypatch.setenv("SPA_ORIGIN", "https://dexample000001.cloudfront.net")
        client = make_client(unauthenticated=True)
        response = client.options(
            "/v1/me",
            headers={
                "Origin": "https://dexample000001.cloudfront.net",
                "Access-Control-Request-Method": "GET",
                "x-request-id": "trace-preflight",
            },
        )
        assert 200 <= response.status_code < 300
        assert response.headers["x-request-id"] == "trace-preflight"


class TestMangumHandler:
    @pytest.fixture(autouse=True)
    def _current_event_loop(self):
        """Mangum's ``LifespanCycle.__init__`` calls the deprecated
        ``asyncio.get_event_loop()`` on the main thread (protocols/lifespan.py:62).
        Elsewhere in the full suite, ``anyio.run``/``asyncio.run`` leave the
        loop policy with ``_set_called=True`` and no current loop, which makes
        that call raise "There is no current event loop in thread 'MainThread'"
        instead of auto-creating one -- this class is the suite's only
        main-thread Mangum-lifespan invocation (every other API test goes
        through Starlette's ``TestClient``, which runs on an anyio portal
        thread and is immune). Same guard as ``tests/api/test_mcp_mount.py``.
        """
        import asyncio

        try:
            asyncio.get_event_loop()
        except RuntimeError:
            asyncio.set_event_loop(asyncio.new_event_loop())

    def test_handler_is_a_mangum_adapter_with_lifespan_on(self):
        """Phase 5 Task 9 flipped this from "off" to "on", deliberately.

        The /mcp mount (src/api/mcp_server.py) needs create_app()'s lifespan to
        enter StreamableHTTPSessionManager.run(), because Starlette does not run
        a Mount'ed sub-app's lifespan -- with lifespan="off" the task group is
        never created and every /mcp request fails. The assertion is kept (not
        deleted) and merely re-pinned to the new intended value, so the setting
        stays pinned against an accidental revert in either direction.

        The original "off" carried a comment calling lifespan-under-Mangum "a
        known hang source"; that was speculative boilerplate from this app's
        first commit rather than an observed incident -- see src/api/handler.py
        for the full evidence and reasoning.

        RE-POINTED (incident fix): ``lambda_handler`` is now a
        dispatcher function that routes self-invoked worker actions before
        falling back to Mangum, so the adapter itself moved to
        ``http_handler``. The assertion is re-pointed, not deleted -- the
        setting stays pinned against an accidental revert in either
        direction, exactly as when it was re-pinned from "off" to "on".
        """
        from src.api.handler import http_handler, lambda_handler

        assert callable(lambda_handler)
        assert http_handler.lifespan == "on"

    def test_handler_serves_health_through_an_http_api_v2_event(self):
        from src.api.handler import lambda_handler

        event = {
            "version": "2.0",
            "routeKey": "GET /v1/health",
            "rawPath": "/v1/health",
            "rawQueryString": "",
            "headers": {"host": "api.example.com"},
            "requestContext": {
                "http": {
                    "method": "GET",
                    "path": "/v1/health",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "1.2.3.4",
                    "userAgent": "pytest",
                },
                "stage": "$default",
                "requestId": "apigw-req-1",
            },
            "isBase64Encoded": False,
        }
        response = lambda_handler(event, None)
        assert response["statusCode"] == 200

    def test_unhandled_exception_survives_mangum_as_a_500_not_a_crash(self):
        """ServerErrorMiddleware re-raises after sending its response
        (Starlette's documented behavior, confirmed in this app's own
        traceback during development). Under TestClient(raise_server_exceptions
        =False) that re-raise is swallowed, masking whether it also escapes
        Mangum's HTTP cycle -- which would surface in API Gateway as a bare
        502 with the enveloped body never delivered. Build a throwaway Mangum
        adapter around a boom route so this is verified independently of the
        module-level handler."""
        import json

        from fastapi import APIRouter
        from mangum import Mangum

        from src.api.app import create_app

        app = create_app()
        router = APIRouter()

        @router.get("/v1/boom-lambda")
        def boom_lambda():
            raise RuntimeError("boom")

        app.include_router(router)
        handler = Mangum(app, lifespan="off")

        event = {
            "version": "2.0",
            "routeKey": "GET /v1/boom-lambda",
            "rawPath": "/v1/boom-lambda",
            "rawQueryString": "",
            "headers": {"host": "api.example.com"},
            "requestContext": {
                "http": {
                    "method": "GET",
                    "path": "/v1/boom-lambda",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "1.2.3.4",
                    "userAgent": "pytest",
                },
                "stage": "$default",
                "requestId": "apigw-req-2",
            },
            "isBase64Encoded": False,
        }
        response = handler(event, None)
        assert response["statusCode"] == 500
        body = json.loads(response["body"])
        assert body["code"] == "internal_error"
        assert response["headers"]["x-request-id"]

    def test_inbound_correlation_id_is_echoed_through_a_real_mangum_event(self):
        """End-to-end header-case handling through Mangum: HTTP API v2.0
        events lower-case header names, and Mangum reconstructs the ASGI
        `scope["headers"]` list from that dict -- verify the whole chain
        (event -> Mangum -> ASGI scope -> _CorrelationIdApp -> response)
        actually echoes a client-supplied id, not just that some id appears."""
        from src.api.handler import lambda_handler

        event = {
            "version": "2.0",
            "routeKey": "GET /v1/health",
            "rawPath": "/v1/health",
            "rawQueryString": "",
            "headers": {
                "host": "api.example.com",
                "x-request-id": "trace-from-client",
            },
            "requestContext": {
                "http": {
                    "method": "GET",
                    "path": "/v1/health",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "1.2.3.4",
                    "userAgent": "pytest",
                },
                "stage": "$default",
                "requestId": "apigw-req-3",
            },
            "isBase64Encoded": False,
        }
        response = lambda_handler(event, None)
        assert response["statusCode"] == 200
        assert response["headers"]["x-request-id"] == "trace-from-client"


class TestWorkerActionDispatch:
    """The incident: this module was a bare ``Mangum(app)``.

    Mangum only understands HTTP-shaped events, so every async worker payload
    this Lambda self-invokes died with ``RuntimeError: The adapter was unable
    to infer a handler to use for the event`` (mangum/adapter.py:71). The web
    approve path enqueues ``reconcile_grant`` against
    ``AWS_LAMBDA_FUNCTION_NAME`` (src/core/approvals.py:725 and :1053 via
    services.grant_reconciliation.enqueue_grant_reconciliation), so on the API
    Lambda the reconciliation worker could never run and an AWS grant left in
    ``grant_pending`` was resolved only by the main Lambda's redrive sweep.

    These pin the dispatch that src/app.py:143-160 has always had.
    """

    class _Context:
        aws_request_id = "api-lambda-request-id"

    def test_reconcile_grant_invokes_the_worker_and_never_touches_mangum(self, monkeypatch):
        from src.api import handler

        calls = {}

        # presenter_factory is accepted-and-ignored here; this test is about
        # ROUTING. Its behaviour is pinned in
        # TestApiLambdaReconcilePresenterWiring below.
        def fake_worker(event, client, *, owner_id, presenter_factory=None):
            calls["event"] = event
            calls["client"] = client
            calls["owner_id"] = owner_id
            return {"statusCode": 200, "result": "granted"}

        def boom(*args, **kwargs):
            raise AssertionError("worker action must never reach Mangum")

        monkeypatch.setattr(
            "src.services.grant_reconciliation.handle_grant_reconciliation_event",
            fake_worker,
        )
        monkeypatch.setattr("src.api.deps.get_slack_client", lambda: "slack-client")
        monkeypatch.setattr(handler, "http_handler", boom)

        event = {
            "action": "reconcile_grant",
            "request_id": "09f8d02b-ea52-5385-8929-e48194e1f2b6",
            "generation": 0,
        }
        result = handler.lambda_handler(event, self._Context())

        assert result == {"statusCode": 200, "result": "granted"}
        assert calls["event"] == event
        assert calls["client"] == "slack-client"
        # Fences the DynamoDB claim per invocation, exactly as src/app.py does.
        assert calls["owner_id"] == "api-lambda-request-id"

    def test_deliver_submission_invokes_the_worker_and_never_touches_mangum(self, monkeypatch):
        from src.api import handler

        calls = {}

        def fake_worker(event, client, *, owner_id):
            calls["event"] = event
            calls["owner_id"] = owner_id
            return {"statusCode": 200, "result": "delivered"}

        def boom(*args, **kwargs):
            raise AssertionError("worker action must never reach Mangum")

        monkeypatch.setattr(
            "src.services.submission_delivery.handle_submission_delivery_event",
            fake_worker,
        )
        monkeypatch.setattr("src.api.deps.get_slack_client", lambda: "slack-client")
        monkeypatch.setattr(handler, "http_handler", boom)

        event = {"action": "deliver_submission", "request_id": "req-1"}
        result = handler.lambda_handler(event, self._Context())

        assert result == {"statusCode": 200, "result": "delivered"}
        assert calls["event"] == event
        assert calls["owner_id"] == "api-lambda-request-id"

    def test_http_shaped_event_still_routes_to_mangum(self):
        """The fallback must be untouched: no "action" key -> Mangum."""
        from src.api.handler import lambda_handler

        event = {
            "version": "2.0",
            "routeKey": "GET /v1/health",
            "rawPath": "/v1/health",
            "rawQueryString": "",
            "headers": {"host": "api.example.com"},
            "requestContext": {
                "http": {
                    "method": "GET",
                    "path": "/v1/health",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "1.2.3.4",
                    "userAgent": "pytest",
                },
                "stage": "$default",
                "requestId": "apigw-req-worker-fallback",
            },
            "isBase64Encoded": False,
        }
        response = lambda_handler(event, None)
        assert response["statusCode"] == 200

    def test_unknown_action_is_an_explicit_error_not_a_mangum_crash(self, monkeypatch, caplog):
        """An unrecognized action is a bug in an enqueue site, so it must be
        reported as such -- NOT passed to Mangum (which would re-raise the
        very "unable to infer a handler" RuntimeError this fix removes) and
        NOT raised (which would make Lambda retry the async invoke twice more
        to no effect)."""
        import logging

        from src.api import handler

        def boom(*args, **kwargs):
            raise AssertionError("unknown action must never reach Mangum")

        monkeypatch.setattr(handler, "http_handler", boom)

        with caplog.at_level(logging.ERROR):
            result = handler.lambda_handler({"action": "redrive_grants"}, None)

        assert result == {"statusCode": 400, "result": "unsupported_action"}
        assert "Unsupported worker action" in caplog.text

    def test_worker_action_without_a_lambda_context_fails_loudly(self, monkeypatch):
        """Both workers reject a blank owner id, so a missing context must
        raise here rather than surfacing as an AttributeError inside the
        worker's claim logic."""
        import pytest

        from src.api import handler

        monkeypatch.setattr("src.api.deps.get_slack_client", lambda: "slack-client")

        with pytest.raises(RuntimeError, match="Lambda request id is unavailable"):
            handler.lambda_handler(
                {"action": "reconcile_grant", "request_id": "r", "generation": 0},
                None,
            )


class TestApiLambdaReconcilePresenterWiring:
    """The API Lambda is the SECOND production caller of the reconcile worker.

    ``enqueue_grant_reconciliation`` at generation 0 self-invokes via
    ``AWS_LAMBDA_FUNCTION_NAME``, so an API-originated grant (MCP
    ``approve_request``, ``POST /v1/requests/{id}/approve``, auto-approve
    workflows) that resolves on the FIRST poll runs the worker here, not on the
    main Lambda. Without a presenter factory it ran headless under
    NULL_PRESENTER and the approval message stayed stale -- the exact incident
    the src/app.py wiring fixed, reachable by a second route.

    The factory is sourced from ``src.services.slack_client``, NOT from
    ``src.handlers.slack_presenter``: ``tests/api/test_api_layering.py``
    forbids ``src/api/`` from importing ``src.handlers`` at all (both
    ``test_api_never_imports_slack_handlers_or_app`` and
    ``test_api_imports_only_from_the_allowed_src_modules``), and
    ``src.services.slack_client`` is the already-allowlisted seam through
    which this layer obtains every other Slack capability.
    """

    class _Context:
        aws_request_id = "api-lambda-request-id"

    def test_the_reconcile_route_passes_a_working_presenter_factory(self, monkeypatch):
        from unittest.mock import MagicMock

        from src.api import handler

        calls = {}

        def fake_worker(event, client, *, owner_id, presenter_factory=None):
            calls["presenter_factory"] = presenter_factory
            return {"statusCode": 200, "result": "granted"}

        slack_client = MagicMock()
        monkeypatch.setattr(
            "src.services.grant_reconciliation.handle_grant_reconciliation_event",
            fake_worker,
        )
        monkeypatch.setattr("src.api.deps.get_slack_client", lambda: slack_client)
        monkeypatch.setattr(
            handler,
            "http_handler",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not reach Mangum")),
        )

        handler.lambda_handler(
            {
                "action": "reconcile_grant",
                "request_id": "09f8d02b-ea52-5385-8929-e48194e1f2b6",
                "generation": 0,
            },
            self._Context(),
        )

        factory = calls["presenter_factory"]
        assert factory is not None, "the API Lambda must not reconcile headless"

        # Not merely present -- it must build a presenter bound to this
        # Lambda's Slack client and edit the message it is handed.
        presenter = factory("C_APPROVALS", "1723456789.000100")
        presenter.show_resolved("approved", "U_ADMIN")

        slack_client.chat_update.assert_called_once()
        update = slack_client.chat_update.call_args.kwargs
        assert update["channel"] == "C_APPROVALS"
        assert update["ts"] == "1723456789.000100"
        assert update["text"] == "Request approved"
        assert "approve_request" not in str(update["blocks"])
