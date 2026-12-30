# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""The boundary serves GitHub MCP ``tools/call`` itself, through its own GitHub-only MCP server.

Properties pinned here:

* Interception is decided by the request SHAPE and the authenticated credential, never by the MCP
  flag (an unflipped person call must not fall through to the API stub, which logs ERROR). The flag
  gate runs INSIDE the tool.
* The person rule is AWS's MCP rule: an ``oauth_user`` that is not agent-marked and whose client is
  not listed in ``AGENT_OAUTH_CLIENT_IDS``. There is no allow-list of people clients.
* The wire response is the MCP SDK's own (the boundary never hand-builds the envelope).
* Nothing under ``src/security/github_mcp_app.py`` imports the API's MCP server; the Slack ack path
  never imports the mcp SDK.
"""

from __future__ import annotations

import ast
import base64
import dataclasses
import hashlib
import json
import logging
import pathlib
import subprocess
import sys
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src import app_identity_boundary as boundary
from src.api.oauth import store
from src.core import github_mcp_contract as contract
from src.core.flags import env_var_name
from src.handlers import github_jit
from src.security import github_mcp_app, oauth_boundary, web_ingress
from tests.security.test_web_github_boundary import (  # noqa: F401 -- fixtures
    ASSERTED_EMAIL,
    asserted_human,
    no_forwarding,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PYTHON = sys.executable

MCP_HEADERS = {
    "content-type": "application/json",
    "accept": "application/json, text/event-stream",
    "host": "abc123.execute-api.us-east-1.amazonaws.com",
}


VALID_ARGUMENTS = {
    contract.REQUEST_ACCESS: {"repository": "acme-security/repo", "role": "read", "justification": "work"},
    contract.GET_REQUEST_STATUS: {"request_id": "r-1"},
    contract.REQUEST_TEAM_ACCESS: {"team": "7", "justification": "work"},
}


def _rpc(method="tools/call", name=contract.REQUEST_ACCESS, arguments=None, rpc_id=7) -> dict:
    params: dict = {}
    if name is not None:
        params["name"] = name
        params["arguments"] = arguments if arguments is not None else dict(VALID_ARGUMENTS.get(name, {}))
    return {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}


def _event(body, *, method="POST", path="/mcp", bearer="Bearer mat_abc_def", extra_headers=None) -> dict:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = dict(MCP_HEADERS)
    if bearer:
        headers["authorization"] = bearer
    headers.update(extra_headers or {})
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "headers": headers,
        "requestContext": {
            "http": {"method": method, "path": path, "protocol": "HTTP/1.1", "sourceIp": "1.2.3.4"},
            "requestId": "rq-1",
        },
        "body": base64.b64encode(raw).decode(),
        "isBase64Encoded": True,
    }


def _identity(*, client_id="mcpc_people", agent_context=False, first_party=False, actor_type="oauth_user"):
    return web_ingress.WebIdentity(
        email=ASSERTED_EMAIL,
        session_id="sess-1",
        client_id=client_id,
        actor_type=actor_type,
        is_admin=False,
        first_party=first_party,
        agent_context=agent_context,
        scopes=("requests:create",),
    )


def _flags(monkeypatch, *, intake=True, mcp=True):
    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true" if intake else "false")
    monkeypatch.setenv(env_var_name("github_jit.mcp_requests"), "true" if mcp else "false")


def _services(built: list | None = None) -> github_mcp_app.McpServices:
    """Services whose builders record themselves: a gated-out call must build nothing."""
    from src.security.web_github import mcp_requests_enabled

    def record(name):
        def build(*_a, **_k):
            if built is not None:
                built.append(name)
            return {"built": name}

        return build

    return github_mcp_app.McpServices(
        submit_services=record("submit_services"),
        surface_stores=record("surface_stores"),
        mcp_requests_enabled=mcp_requests_enabled,
    )


def _serve(identity, body, monkeypatch=None, services=None, **event_kwargs) -> tuple[int, dict]:
    response = github_mcp_app.serve_github_mcp_call(_event(body, **event_kwargs), identity, services or _services())
    return response["statusCode"], json.loads(response["body"])


def _tool_text(payload: dict) -> str:
    return payload["result"]["content"][0]["text"]


@pytest.fixture(autouse=True)
def _no_agent_clients(monkeypatch):
    monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)


# ---------------------------------------------------------------------------
# is_github_tool_call
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method, path, body, expected",
    [
        ("POST", "/mcp", json.dumps(_rpc()).encode(), True),
        ("POST", "/mcp/", json.dumps(_rpc()).encode(), False),
        ("POST", "/mcp", json.dumps(_rpc(name=contract.LIST_REPOSITORIES)).encode(), True),
        ("POST", "/mcp", json.dumps(_rpc(name=contract.LIST_MY_REQUESTS)).encode(), True),
        ("POST", "/mcp", json.dumps(_rpc(name=contract.GET_REQUEST_STATUS)).encode(), True),
        ("POST", "/mcp", json.dumps(_rpc(name=contract.LIST_TEAMS)).encode(), True),
        ("POST", "/mcp", json.dumps(_rpc(name=contract.REQUEST_TEAM_ACCESS)).encode(), True),
        ("POST", "/mcp", json.dumps(_rpc(method="tools/list", name=None)).encode(), False),
        ("POST", "/mcp", json.dumps(_rpc(method="initialize", name=None)).encode(), False),
        ("POST", "/mcp", json.dumps([_rpc()]).encode(), False),
        ("POST", "/mcp", json.dumps(_rpc(name="request_access")).encode(), False),
        ("GET", "/mcp", json.dumps(_rpc()).encode(), False),
        ("POST", "/v1/mcp", json.dumps(_rpc()).encode(), False),
        ("POST", "/mcp", b"not json", False),
        ("POST", "/mcp", b"", False),
        ("POST", "/mcp", json.dumps({"method": "tools/call", "params": {"name": ["x"]}}).encode(), False),
        ("POST", "/mcp", json.dumps(_rpc(arguments={"pad": "x" * 70_000})).encode(), False),
    ],
    ids=[
        "request-access",
        "trailing-slash",
        "list-repositories",
        "list-my-requests",
        "get-status",
        "list-teams",
        "request-team-access",
        "tools-list",
        "initialize",
        "batch",
        "non-github-tool",
        "get",
        "other-path",
        "invalid-json",
        "empty",
        "unhashable-name",
        "oversize",
    ],
)
def test_is_github_tool_call_matches_only_a_single_github_tools_call(method, path, body, expected):
    assert github_mcp_app.is_github_tool_call(method, path, body) is expected


# ---------------------------------------------------------------------------
# Routing through handle_web_request
# ---------------------------------------------------------------------------


@pytest.fixture
def served(monkeypatch):
    calls: list = []

    def fake_serve(event, identity, services):
        calls.append((event, identity))
        return {"statusCode": 200, "headers": {}, "body": "served"}

    monkeypatch.setattr(github_mcp_app, "serve_github_mcp_call", fake_serve)
    return calls


@pytest.mark.parametrize(
    "event, intercepted",
    [
        (_event(_rpc()), True),
        (_event(_rpc(method="tools/list", name=None)), False),
        (_event(_rpc(method="initialize", name=None)), False),
        (_event([_rpc()]), False),
        (_event(_rpc(name="request_access")), False),
        (_event(_rpc(), method="GET"), False),
        (_event(_rpc(arguments={"pad": "x" * 70_000})), False),
    ],
    ids=["request-github-access", "tools-list", "initialize", "batch", "non-github-tool", "get", "oversize"],
)
def test_only_a_single_github_tools_call_is_intercepted(asserted_human, no_forwarding, served, event, intercepted):
    boundary.handle_web_request(event)
    if intercepted:
        assert len(served) == 1
        assert no_forwarding == []
    else:
        assert served == []
        assert len(no_forwarding) == 1


def test_an_intercepted_call_is_served_with_the_authenticated_identity(asserted_human, no_forwarding, served):
    boundary.handle_web_request(_event(_rpc()))

    ((_, identity),) = served
    assert identity.email == ASSERTED_EMAIL


def test_the_event_reaching_the_sdk_carries_no_credentials(monkeypatch):
    import mangum

    seen: list = []

    class Spy:
        def __init__(self, app, **kwargs):
            pass

        def __call__(self, event, context):
            seen.append(event)
            return {"statusCode": 200, "headers": {}, "body": "{}"}

    monkeypatch.setattr(mangum, "Mangum", Spy)
    event = _event(_rpc(), extra_headers={"cookie": "session=secret", "Proxy-Authorization": "x"})
    event["cookies"] = ["session=secret"]
    github_mcp_app.serve_github_mcp_call(event, _identity(), _services())

    ((served_event,),) = [(e,) for e in seen]
    headers = {key.lower() for key in served_event["headers"]}
    assert headers.isdisjoint({"authorization", "cookie", "proxy-authorization"})
    assert "cookies" not in served_event
    assert served_event["body"] == event["body"]
    assert "authorization" in {key.lower() for key in event["headers"]}, "the caller's event must not be mutated"


def test_interception_does_not_depend_on_the_mcp_flag(asserted_human, no_forwarding, monkeypatch):
    """Flag off: the boundary still serves the call and the TOOL answers disabled; the api stub is never reached."""
    _flags(monkeypatch, mcp=False)
    response = boundary.handle_web_request(_event(_rpc()))
    payload = json.loads(response["body"])

    assert no_forwarding == [], "the call fell through to the API, whose stub logs ERROR"
    assert response["statusCode"] == 200
    assert payload["result"]["isError"] is True
    assert "github_mcp_requests_disabled" in _tool_text(payload)


def test_an_api_key_mcp_call_is_never_intercepted(asserted_human, monkeypatch, served):
    forwarded: list = []
    monkeypatch.setattr(boundary, "_forward_web", lambda event: forwarded.append(event) or {"statusCode": 200})
    key_identity = dataclasses.replace(
        asserted_human.identity(email=ASSERTED_EMAIL), actor_type="api_key", first_party=False
    )
    with (
        patch("src.security.web_ingress.authenticate_api_key", return_value=key_identity),
        patch("src.security.api_key_authority.consume_rate_limit", return_value=True),
    ):
        boundary.handle_web_request(_event(_rpc(), bearer="Bearer cab_keyid_secret"))

    assert served == []
    assert len(forwarded) == 1


def test_an_unauthenticated_mcp_call_is_forwarded_not_served(monkeypatch, no_forwarding, served):
    boundary.handle_web_request(_event(_rpc(), bearer=None))
    assert served == []
    assert len(no_forwarding) == 1


# ---------------------------------------------------------------------------
# The person rule (AWS's MCP rule) inside the tool
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "identity, intake, mcp",
    [
        (_identity(agent_context=True), True, True),
        (_identity(actor_type="api_key"), True, True),
        (_identity(), True, False),
        (_identity(), False, True),
    ],
    ids=["agent_context", "non_oauth", "mcp_flag_off", "intake_closed"],
)
def test_a_gated_out_call_builds_no_deps_through_the_real_boundary(monkeypatch, identity, intake, mcp):
    """The boundary's real service builders are lazy: a refused call never builds deps or reads a store."""
    _flags(monkeypatch, intake=intake, mcp=mcp)
    built: list = []

    def boom(*_a, **_k):
        built.append("built")
        raise AssertionError("deps/stores were built for a gated-out call")

    monkeypatch.setattr(github_jit, "web_boundary_deps", boom)
    monkeypatch.setattr(boundary, "_get_email_surface_stores", boom)
    monkeypatch.setattr(boundary, "_email_submit_services", boom)
    monkeypatch.setattr(boundary, "_read_email_surface_teams", boom)
    monkeypatch.setattr(boundary, "_held_temporary_ends", boom)
    for name in (contract.REQUEST_ACCESS, contract.LIST_TEAMS, contract.REQUEST_TEAM_ACCESS):
        response = github_mcp_app.serve_github_mcp_call(
            _event(_rpc(name=name)), identity, boundary._github_mcp_services()
        )
        payload = json.loads(response["body"])

        assert payload["result"]["isError"] is True
    assert built == []


def test_the_boundary_services_reach_the_tool_through_the_real_builders(monkeypatch):
    _flags(monkeypatch)
    sentinel_stores = {"authority_store": object()}
    monkeypatch.setattr(boundary, "_get_email_surface_stores", lambda: sentinel_stores)
    seen: list = []
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS,
        contract.LIST_MY_REQUESTS,
        lambda identity, services, arguments: (
            seen.append(services.surface_stores()) or {"requests": [], "count": 0, "truncated": False}
        ),
    )
    _, payload = _serve(_identity(), _rpc(name=contract.LIST_MY_REQUESTS), services=boundary._github_mcp_services())
    assert payload["result"]["isError"] is False
    assert seen == [sentinel_stores]


def test_a_client_listed_as_agent_is_refused(monkeypatch):
    _flags(monkeypatch)
    monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", "mcpc_other, mcpc_people")
    _, payload = _serve(_identity(client_id="mcpc_people", agent_context=False), _rpc())
    assert payload["result"]["isError"] is True
    assert "github_requires_person" in _tool_text(payload)


@pytest.mark.parametrize("actor_type", ["api_key", "scim", "future_type", ""])
def test_a_non_oauth_user_is_refused(monkeypatch, actor_type):
    _flags(monkeypatch)
    _, payload = _serve(_identity(actor_type=actor_type), _rpc())
    assert "github_requires_person" in _tool_text(payload)


def test_the_person_gate_runs_before_the_flag_gate(monkeypatch):
    _flags(monkeypatch, mcp=False)
    _, payload = _serve(_identity(agent_context=True), _rpc())
    text = _tool_text(payload)
    assert "github_requires_person" in text
    assert "github_mcp_requests_disabled" not in text


def test_a_self_registered_unlisted_client_is_a_person(monkeypatch):
    """No allow-list: an ordinary DCR client (not first-party) with a human token passes the person rule."""
    _flags(monkeypatch)
    seen: list = []
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS,
        contract.LIST_MY_REQUESTS,
        lambda identity, services, arguments: (
            seen.append((identity.email, arguments)) or {"requests": [], "count": 0, "truncated": False}
        ),
    )
    _, payload = _serve(
        _identity(client_id="mcpc_random"), _rpc(name=contract.LIST_MY_REQUESTS, arguments={"limit": 5})
    )
    assert payload["result"]["isError"] is False
    assert seen == [(ASSERTED_EMAIL, {"limit": 5})]


@pytest.mark.parametrize("intake, mcp", [(False, True), (True, False), (False, False)])
def test_flag_off_answers_disabled(monkeypatch, intake, mcp):
    _flags(monkeypatch, intake=intake, mcp=mcp)
    _, payload = _serve(_identity(), _rpc())
    assert payload["result"]["isError"] is True
    assert "github_mcp_requests_disabled" in _tool_text(payload)


def test_an_enabled_tool_without_a_body_answers_unavailable_and_logs(monkeypatch, caplog):
    _flags(monkeypatch)
    monkeypatch.setattr(github_mcp_app, "TOOL_IMPLEMENTATIONS", {})
    with caplog.at_level(logging.ERROR):
        _, payload = _serve(_identity(), _rpc())
    assert payload["result"]["isError"] is True
    assert "github_mcp_unavailable" in _tool_text(payload)
    assert ASSERTED_EMAIL not in caplog.text


# ---------------------------------------------------------------------------
# End to end: a real DCR registration and a real token through the boundary
# ---------------------------------------------------------------------------

REDIRECT = "https://connector.example.test/callback"
BASE = "https://api.test/Prod"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()


def _register_and_issue_token(monkeypatch) -> tuple[str, str]:
    """Register a client at /oauth/register and exchange a code for a token. Returns (client_id, bearer)."""
    token_rows: list[dict] = []
    clients: dict[str, dict] = {}
    monkeypatch.setattr(store._oauth_core, "put_oauth_token_record", token_rows.append)
    monkeypatch.setattr(
        store._oauth_core, "put_oauth_client_record", lambda item: clients.__setitem__(item["client_id"], item)
    )
    monkeypatch.setattr(store._oauth_core, "get_oauth_client_record", clients.get)
    monkeypatch.setattr("src.api.oauth.config.get_config_value", lambda key, **kwargs: {"api_base_url": BASE}.get(key))
    monkeypatch.setattr("src.api.routers.oauth.sign_in_closed", lambda **kwargs: False)

    class _Authority:
        def admin_emails(self):
            return []

    monkeypatch.setattr(web_ingress, "_policy_authority", lambda: _Authority())
    with (
        patch("src.api.routers.oauth.consume_oauth_token", return_value=True),
        TestClient(oauth_boundary.create_oauth_app()) as client,
    ):
        registered = client.post("/oauth/register", json={"redirect_uris": [REDIRECT], "client_name": "Claude Code"})
        assert registered.status_code == 201, registered.text
        client_id = registered.json()["client_id"]
        flow = {
            "flow_id": "flow-1",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": CHALLENGE,
            "client_state": "s",
            "email": ASSERTED_EMAIL,
            "resource": f"{BASE}/mcp",
            "code_used": True,
        }
        with patch("src.api.routers.oauth.consume_flow_code", return_value=dict(flow)):
            issued = client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": "flow-1.our-auth-code",
                    "redirect_uri": REDIRECT,
                    "client_id": client_id,
                    "code_verifier": VERIFIER,
                },
            )
    assert issued.status_code == 200, issued.text
    access = next(row for row in token_rows if row["kind"] == "access")
    monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", lambda credential: access)
    monkeypatch.setattr("src.api.oauth.rate_limit.consume_oauth_token", lambda *a, **k: True)
    return client_id, issued.json()["access_token"]


@pytest.fixture
def real_signer(monkeypatch):
    from tests.support.web_assertions import minting

    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        yield minter


def test_a_self_registered_clients_token_reaches_the_tool_end_to_end(monkeypatch, real_signer, no_forwarding):
    _flags(monkeypatch)
    client_id, bearer = _register_and_issue_token(monkeypatch)
    seen: list = []
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS,
        contract.LIST_MY_REQUESTS,
        lambda identity, services, arguments: (
            seen.append((identity.email, identity.client_id, identity.agent_context))
            or {"requests": [], "count": 0, "truncated": False}
        ),
    )

    response = boundary.handle_web_request(_event(_rpc(name=contract.LIST_MY_REQUESTS), bearer=f"Bearer {bearer}"))
    payload = json.loads(response["body"])

    assert no_forwarding == []
    assert payload["result"]["isError"] is False
    assert seen == [(ASSERTED_EMAIL, client_id, False)]


def test_a_client_listed_as_agent_after_its_token_was_issued_is_refused_end_to_end(
    monkeypatch, real_signer, no_forwarding
):
    """The token carries no agent mark (issued before the listing); the client id check still refuses it."""
    _flags(monkeypatch)
    client_id, bearer = _register_and_issue_token(monkeypatch)
    monkeypatch.setenv("AGENT_OAUTH_CLIENT_IDS", client_id)
    seen: list = []
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS, contract.LIST_MY_REQUESTS, lambda i, sv, a: seen.append(1) or {}
    )

    response = boundary.handle_web_request(_event(_rpc(name=contract.LIST_MY_REQUESTS), bearer=f"Bearer {bearer}"))
    payload = json.loads(response["body"])

    assert payload["result"]["isError"] is True
    assert "github_requires_person" in _tool_text(payload)
    assert seen == []


# ---------------------------------------------------------------------------
# Import discipline
# ---------------------------------------------------------------------------


def _imports(path: pathlib.Path) -> list[tuple[str, bool]]:
    """(module, at_module_level) for every import in the file."""
    tree = ast.parse(path.read_text())
    top_level = {id(node) for node in tree.body}
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((alias.name, id(node) in top_level) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            found.append((base, id(node) in top_level))
            found.extend((f"{base}.{alias.name}", id(node) in top_level) for alias in node.names)
    return found


def test_the_boundary_does_not_import_the_api_mcp_server():
    for relative in ("src/security/github_mcp_app.py", "src/core/mcp_transport.py"):
        modules = [name for name, _ in _imports(REPO_ROOT / relative)]
        assert not [m for m in modules if m == "src.api.mcp_server" or m.startswith("src.api.mcp_server.")], relative
        assert "src.api" not in modules, relative
        assert not [
            m for m in modules if m == "src.app_identity_boundary" or m.startswith("src.app_identity_boundary.")
        ], relative

    transport = [name for name, top in _imports(REPO_ROOT / "src/core/mcp_transport.py") if top]
    assert [m for m in transport if m.split(".")[0] not in sys.stdlib_module_names] == []


def test_the_mcp_sdk_is_imported_lazily_by_the_boundary_modules():
    for relative in ("src/security/github_mcp_app.py", "src/core/mcp_transport.py"):
        eager = [name for name, top in _imports(REPO_ROOT / relative) if top and name.split(".")[0] == "mcp"]
        assert eager == [], f"{relative} imports the mcp SDK at module level: {eager}"


def test_importing_the_boundary_and_the_mcp_app_does_not_load_the_mcp_sdk():
    code = (
        "import sys\n"
        "import src.app_identity_boundary\n"
        "import src.security.github_mcp_app\n"
        "import src.core.mcp_transport\n"
        "loaded = sorted(m for m in sys.modules if m == 'mcp' or m.startswith('mcp.'))\n"
        "print(loaded)\n"
        "raise SystemExit(1 if loaded else 0)\n"
    )
    result = subprocess.run([PYTHON, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# Schema parity with the API's stubs, and the wire envelope
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_the_two_servers_publish_identical_github_schemas():
    from mcp import Client

    from src.api.mcp_server import build_mcp_server

    async def github_tools(server):
        async with Client(server) as client:
            return {
                tool.name: (tool.input_schema, tool.output_schema)
                for tool in (await client.list_tools()).tools
                if tool.name in contract.TOOL_NAMES
            }

    api_tools = await github_tools(build_mcp_server())
    boundary_tools = await github_tools(github_mcp_app.build_github_mcp_server())
    assert set(boundary_tools) == set(contract.TOOL_NAMES)
    assert boundary_tools == api_tools


@pytest.mark.anyio
async def test_the_boundary_server_lists_only_the_github_tools():
    from mcp import Client

    async with Client(github_mcp_app.build_github_mcp_server()) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
    assert names == set(contract.TOOL_NAMES)


def test_the_wire_response_is_the_sdks(monkeypatch):
    _flags(monkeypatch)
    result = {
        "request_id": "r-1",
        "status": "pending_approval",
        "organization": "acme-security",
        "repository": "acme-security/repo",
        "role": "read",
        "github_login": "octocat",
        "requested_duration_hours": 2,
        "replayed": False,
    }
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS, contract.REQUEST_ACCESS, lambda identity, services, arguments: result
    )
    response = github_mcp_app.serve_github_mcp_call(
        _event(_rpc(arguments={"repository": "acme-security/repo", "role": "read", "justification": "work"})),
        _identity(),
        _services(),
    )
    body = json.loads(response["body"])

    assert response["statusCode"] == 200
    assert response["headers"]["content-type"].startswith("application/json")
    assert body["id"] == 7
    assert body["result"]["isError"] is False
    assert body["result"]["structuredContent"] == result


def test_two_consecutive_calls_each_get_a_fresh_server(monkeypatch):
    _flags(monkeypatch)
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS,
        contract.LIST_MY_REQUESTS,
        lambda i, sv, a: {"requests": [], "count": 0, "truncated": False},
    )
    for _ in range(2):
        status, payload = _serve(_identity(), _rpc(name=contract.LIST_MY_REQUESTS))
        assert status == 200
        assert payload["result"]["isError"] is False


def test_the_wire_response_honours_the_protocol_version_header(monkeypatch):
    from tests.api.test_mcp_listen_hang import _invoke

    _flags(monkeypatch)
    header = {"mcp-protocol-version": "2026-07-28"}
    _, ours = _serve(_identity(), _rpc(), extra_headers=header)

    api_response, _ = _invoke(monkeypatch, _rpc(name="request_access", arguments={}), header, join_seconds=10.0)
    theirs = json.loads(api_response["body"])

    assert "error" in ours and "error" in theirs
    assert ours["error"]["code"] == theirs["error"]["code"]


def test_each_call_sees_only_its_own_identity_and_services_and_both_vars_are_reset(monkeypatch):
    _flags(monkeypatch)
    seen: list = []
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS,
        contract.LIST_MY_REQUESTS,
        lambda identity, services, arguments: (
            seen.append((identity.email, github_mcp_app.CURRENT_MCP_IDENTITY.get().email, services.label))
            or {"requests": [], "count": 0, "truncated": False}
        ),
    )

    def labelled(label):
        services = _services()
        object.__setattr__(services, "label", label)
        return services

    first = dataclasses.replace(_identity(), email="first@example.test")
    second = dataclasses.replace(_identity(), email="second@example.test")
    _serve(first, _rpc(name=contract.LIST_MY_REQUESTS), services=labelled("one"))
    _serve(second, _rpc(name=contract.LIST_MY_REQUESTS), services=labelled("two"))
    assert seen == [
        ("first@example.test", "first@example.test", "one"),
        ("second@example.test", "second@example.test", "two"),
    ]


def test_both_context_vars_are_reset_in_a_finally(monkeypatch):
    """Mangum runs the app in its own task, so the outer value is never visible; spy on set/reset instead."""
    _flags(monkeypatch)
    log: list = []

    class Spy:
        def __init__(self, name, real):
            self._name, self._real = name, real

        def set(self, value):
            log.append(("set", self._name))
            return self._real.set(value)

        def reset(self, token):
            log.append(("reset", self._name))
            return self._real.reset(token)

        def get(self, *default):
            return self._real.get(*default)

    monkeypatch.setattr(github_mcp_app, "CURRENT_MCP_IDENTITY", Spy("identity", github_mcp_app.CURRENT_MCP_IDENTITY))
    monkeypatch.setattr(github_mcp_app, "CURRENT_MCP_SERVICES", Spy("services", github_mcp_app.CURRENT_MCP_SERVICES))
    # A tool body that raises must still leave both vars reset.
    monkeypatch.setitem(
        github_mcp_app.TOOL_IMPLEMENTATIONS,
        contract.LIST_MY_REQUESTS,
        lambda identity, services, arguments: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    _serve(_identity(), _rpc(name=contract.LIST_MY_REQUESTS))
    assert sorted(log) == [("reset", "identity"), ("reset", "services"), ("set", "identity"), ("set", "services")]


def test_the_mcp_mount_path_alone_is_intercepted_and_the_slash_spelling_is_forwarded(
    asserted_human, no_forwarding, served
):
    boundary.handle_web_request(_event(_rpc(), path="/mcp/"))
    assert served == [] and len(no_forwarding) == 1
    boundary.handle_web_request(_event(_rpc(), path="/mcp"))
    assert len(served) == 1 and len(no_forwarding) == 1


def test_deeply_nested_bodies_are_not_github_tool_calls_and_never_raise():
    for body in (b"[" * 5000, b'{"a":' * 5000):
        assert github_mcp_app.is_github_tool_call("POST", "/mcp", body) is False


@pytest.mark.parametrize("body", [b"[" * 5000, b'{"a":' * 5000])
def test_a_deeply_nested_body_is_forwarded_not_a_boundary_error(asserted_human, no_forwarding, served, body):
    response = boundary.handle_web_request(_event(body))
    assert served == []
    assert len(no_forwarding) == 1
    assert response["statusCode"] < 500


def test_a_deep_but_parseable_arguments_body_never_becomes_a_5xx():
    nested: object = "y"
    for _ in range(400):
        nested = [nested]
    arguments = {"repository": "x", "role": "read", "justification": nested}
    response = github_mcp_app.serve_github_mcp_call(_event(_rpc(arguments=arguments)), _identity(), _services())
    assert response["statusCode"] < 500
