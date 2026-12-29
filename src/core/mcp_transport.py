"""Transport pieces shared by the API's MCP server and the trusted boundary's GitHub-only one.

Leaf module: stdlib only at module level, so importing it never loads the mcp SDK (the Slack ack path
imports the boundary and must not pay for it) and never reaches ``src.api``. The boundary imports this,
never ``src.api.mcp_server``.
"""

from __future__ import annotations

#: The external path the MCP server is served on.
MCP_MOUNT_PATH = "/mcp"

MCP_SERVER_NAME = "cloud-access"

LISTEN_METHOD = "subscriptions/listen"


def api_gateway_transport_security():
    """DNS-rebinding protection disabled EXPLICITLY, not by passing None.

    ``None`` plus the SDK's default ``host="127.0.0.1"`` auto-enables protection locked to localhost,
    which answers 421 to every request arriving through API Gateway (Host is the execute-api or custom
    domain). Safe to disable: the mount is not an ambient-credential browser endpoint (callers present a
    bearer token, never a cookie), so DNS rebinding wins an attacker nothing.
    """
    from mcp.server.transport_security import TransportSecuritySettings

    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


def disable_subscriptions_listen(server) -> None:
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
