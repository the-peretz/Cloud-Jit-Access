"""POST /mcp must never pin a Lambda invocation to the 29 s timeout.

Regression for the 2026-10-25..11-10 504 bursts: a 2026-07-28 client sends
``subscriptions/listen``, which mcp==2.0.0 answers with an endless SSE stream
(exempt from ``json_response=True``) that Mangum can only deliver once it ends.
Every test drives the real ``lambda_handler`` (Mangum) on a worker thread with
a join timeout, so a regression FAILS instead of hanging the suite.
"""

import asyncio
import json
import logging
import threading
import time

import anyio
import pytest

from src.api import mcp_server
from src.api.mcp_server import build_mcp_server
from tests.api.test_mcp_mount import (
    VALID_KEY_CREDENTIAL,
    VALID_KEY_HEADERS,
    VALID_KEY_ID,
    _api_gateway_event,
    _authenticate_valid_key,
)

MODERN = "2026-07-28"
LEGACY = "2025-11-25"


def _modern_params(extra: dict | None = None) -> dict:
    return {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {},
        },
        **(extra or {}),
    }


def _modern(method: str, rpc_id: int = 1, extra: dict | None = None) -> tuple[dict, dict]:
    body = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": _modern_params(extra)}
    return body, {"mcp-protocol-version": MODERN, "mcp-method": method}


def _invoke(monkeypatch, body, extra_headers=None, *, join_seconds: float = 4.0, context=None) -> tuple[dict, float]:
    from src.api.handler import lambda_handler

    _authenticate_valid_key(monkeypatch)
    event = _api_gateway_event("/mcp", body, headers={**VALID_KEY_HEADERS, **(extra_headers or {})})
    out: dict = {}

    def run() -> None:
        try:
            asyncio.set_event_loop(asyncio.new_event_loop())
            started = time.monotonic()
            out["response"] = lambda_handler(event, context)
            out["seconds"] = time.monotonic() - started
        except Exception as exc:  # noqa: BLE001
            out["error"] = repr(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout=join_seconds)
    assert not thread.is_alive(), f"/mcp {body.get('method')} did not return within {join_seconds}s (hang)"
    assert "error" not in out, out["error"]
    return out["response"], out["seconds"]


def _patch_server(monkeypatch, register) -> None:
    import src.api.app as app_module

    def build():
        server = build_mcp_server()
        register(server)
        return server

    monkeypatch.setattr(app_module, "build_mcp_server", build)


# --- Fix A -----------------------------------------------------------------


def test_listen_handler_is_not_registered():
    """SDK-upgrade tripwire: the hang returns the moment this handler is back."""
    assert "subscriptions/listen" not in build_mcp_server()._lowlevel_server._request_handlers


def test_build_fails_loudly_when_the_sdk_internals_move(monkeypatch):
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name="x")
    monkeypatch.setattr(server._lowlevel_server, "_request_handlers", {})
    with pytest.raises(RuntimeError, match="subscriptions/listen"):
        mcp_server._disable_subscriptions_listen(server)


def test_build_fails_loudly_when_the_private_attribute_is_gone():
    class Fake:
        pass

    with pytest.raises(RuntimeError, match="subscriptions/listen"):
        mcp_server._disable_subscriptions_listen(Fake())


def test_modern_subscriptions_listen_is_refused_fast(monkeypatch):
    body, headers = _modern("subscriptions/listen", 11, {"notifications": {"toolsListChanged": True}})
    response, seconds = _invoke(monkeypatch, body, headers)
    assert seconds < 3
    assert response["statusCode"] == 404
    assert json.loads(response["body"])["error"]["code"] == -32601


def test_modern_discover_does_not_advertise_list_changed(monkeypatch):
    body, headers = _modern("server/discover", 20)
    response, _ = _invoke(monkeypatch, body, headers)
    assert response["statusCode"] == 200
    caps = json.loads(response["body"])["result"]["capabilities"]
    assert caps.get("tools", {}).get("listChanged") in (False, None)
    assert caps.get("prompts", {}).get("listChanged") in (False, None)
    assert caps.get("resources", {}).get("listChanged") in (False, None)
    assert caps.get("resources", {}).get("subscribe") in (False, None)


def test_modern_tools_list_still_works(monkeypatch):
    body, headers = _modern("tools/list", 7)
    response, _ = _invoke(monkeypatch, body, headers)
    assert response["statusCode"] == 200
    assert json.loads(response["body"])["result"]["tools"]


# --- Fix B -----------------------------------------------------------------


def test_slot_refuses_listen_even_if_the_sdk_handler_comes_back(monkeypatch):
    """Defence in depth: re-register the SDK's listen handler; the slot still answers fast."""
    monkeypatch.setattr(mcp_server, "_disable_subscriptions_listen", lambda server: None)
    body, headers = _modern("subscriptions/listen", 12, {"notifications": {"toolsListChanged": True}})
    response, seconds = _invoke(monkeypatch, body, headers)
    assert seconds < 3
    payload = json.loads(response["body"])
    assert payload["error"]["code"] == -32601
    assert payload["id"] == 12


def test_slot_refuses_listen_identified_by_body_when_the_header_is_absent(monkeypatch):
    monkeypatch.setattr(mcp_server, "_disable_subscriptions_listen", lambda server: None)
    body, headers = _modern("subscriptions/listen", 13)
    headers.pop("mcp-method")
    response, _ = _invoke(monkeypatch, body, headers)
    assert json.loads(response["body"])["error"]["code"] == -32601


# --- Fix C -----------------------------------------------------------------


def _register_slow_and_echo(server) -> None:
    @server.tool()
    async def slow_tool() -> str:
        await anyio.sleep(10)
        return "never"

    @server.tool()
    async def echo_tool(text: str) -> str:
        return "ok"


def test_request_bound_returns_a_jsonrpc_timeout(monkeypatch):
    monkeypatch.setattr(mcp_server, "request_budget_seconds", lambda scope: 0.5)
    _patch_server(monkeypatch, _register_slow_and_echo)
    body = {"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "slow_tool", "arguments": {}}}
    response, seconds = _invoke(monkeypatch, body, {"mcp-protocol-version": LEGACY})
    assert seconds < 3
    assert response["statusCode"] == 504
    payload = json.loads(response["body"])
    assert payload["id"] == 77
    assert payload["error"]["code"] == -32001
    assert payload["error"]["data"] == {"code": "mcp_timeout", "outcome": "unknown"}
    assert "unknown" in payload["error"]["message"] and "before retrying" in payload["error"]["message"]


def test_bound_derives_from_the_real_lambda_context(monkeypatch):
    class Ctx:
        def get_remaining_time_in_millis(self):
            return 4_000  # budget = max(1, 4 - 3) = 1 s

    _patch_server(monkeypatch, _register_slow_and_echo)
    body = {"jsonrpc": "2.0", "id": 78, "method": "tools/call", "params": {"name": "slow_tool", "arguments": {}}}
    response, seconds = _invoke(monkeypatch, body, {"mcp-protocol-version": LEGACY}, context=Ctx())
    assert 0.8 < seconds < 3
    assert response["statusCode"] == 504


def test_sync_tool_is_not_shortened_by_the_bound(monkeypatch):
    """Pins real behaviour: a sync tool runs in an uncancellable worker thread, so
    the invocation lasts as long as the tool (not the budget) and the client gets
    the -32001 outcome-unknown error even though the tool completed."""
    monkeypatch.setattr(mcp_server, "request_budget_seconds", lambda scope: 0.2)
    finished = threading.Event()

    def register(server) -> None:
        @server.tool()
        def slow_sync_tool() -> str:
            time.sleep(1.0)
            finished.set()
            return "done"

    _patch_server(monkeypatch, register)
    body = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "slow_sync_tool", "arguments": {}}}
    response, seconds = _invoke(monkeypatch, body, {"mcp-protocol-version": LEGACY}, join_seconds=6.0)
    assert finished.is_set()
    assert seconds >= 0.9  # the tool's duration, not the 0.2 s budget
    assert response["statusCode"] == 504
    payload = json.loads(response["body"])
    assert payload["id"] == 9
    assert payload["error"]["code"] == -32001
    assert payload["error"]["data"]["outcome"] == "unknown"


def test_read_body_surfaces_an_early_disconnect():
    async def go():
        messages = iter([{"type": "http.disconnect"}])

        async def receive():
            return next(messages)

        return await mcp_server._read_body(receive)

    body, early = asyncio.run(go())
    assert body == b"" and early == {"type": "http.disconnect"}


def test_bound_after_the_response_started_just_ends_the_body(monkeypatch):
    import src.api.app as app_module

    async def streams_forever(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
        await send({"type": "http.response.body", "body": b": ack\n\n", "more_body": True})
        await anyio.sleep(10)

    monkeypatch.setattr(mcp_server, "request_budget_seconds", lambda scope: 0.5)

    def stub_app(server):
        mcp_server.mcp_asgi_app(server)  # materialises the session manager the lifespan enters
        return streams_forever

    monkeypatch.setattr(app_module, "mcp_asgi_app", stub_app)
    body, headers = _modern("tools/list", 5)
    response, seconds = _invoke(monkeypatch, body, headers)
    assert seconds < 3
    assert response["statusCode"] == 200


def test_budget_derives_from_lambda_context_below_the_cap():
    class Ctx:
        def get_remaining_time_in_millis(self):
            return 10_000

    assert mcp_server.request_budget_seconds({"aws.context": Ctx()}) == pytest.approx(7.0)
    assert mcp_server.request_budget_seconds({}) == mcp_server.MCP_REQUEST_BOUND_SECONDS
    Ctx.get_remaining_time_in_millis = lambda self: 29_000
    assert mcp_server.request_budget_seconds({"aws.context": Ctx()}) == mcp_server.MCP_REQUEST_BOUND_SECONDS


# --- Fix D -----------------------------------------------------------------


def test_request_logs_start_and_end_without_arguments_or_credentials(monkeypatch, caplog):
    _patch_server(monkeypatch, _register_slow_and_echo)
    secret = "TOPSECRET-ARG-VALUE-123"
    body = {
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {"name": "echo_tool", "arguments": {"text": secret}},
    }
    with caplog.at_level(logging.INFO, logger="src.api.mcp_server"):
        response, _ = _invoke(monkeypatch, body, {"mcp-protocol-version": LEGACY})
    assert response["statusCode"] == 200
    text = "\n".join(r.getMessage() for r in caplog.records if r.name == "src.api.mcp_server")
    assert "mcp request start" in text and "mcp request end" in text
    assert "method=tools/call" in text
    assert "id=41" in text
    assert f"protocol_version={LEGACY}" in text
    assert "tool=echo_tool" in text
    assert f"key_id={VALID_KEY_ID}" in text
    assert "status=200" in text
    assert "duration_ms=" in text
    assert secret not in caplog.text
    assert VALID_KEY_CREDENTIAL not in caplog.text
    assert "Bearer" not in caplog.text
