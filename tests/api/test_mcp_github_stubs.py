"""API-side GitHub MCP stubs: listed in tools/list, never run GitHub code."""

import ast
import logging
from pathlib import Path

import pytest

from mcp import Client
from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal

API_KEY = ApiPrincipal("key123", "api_key", "agent@example.test", frozenset({"requests:create"}), False)
PERSON = ApiPrincipal("alice@example.test", "oauth_user", "alice@example.test", frozenset({"requests:create"}), False)

AGENT = ApiPrincipal(
    "agent-token", "oauth_user", "alice@example.test", frozenset({"requests:create"}), False, agent_context=True
)
UNKNOWN_TYPE = ApiPrincipal("x", "future_type", "alice@example.test", frozenset({"requests:create"}), False)

EXPECTED_PROPERTIES = {
    "list_github_repositories": {"organization", "query"},
    "request_github_access": {"repository", "role", "justification", "duration_hours"},
    "list_my_github_requests": {"limit"},
    "get_github_request_status": {"request_id"},
    "list_github_teams": {"query"},
    "request_github_team_access": {"team", "justification", "duration_hours", "permanent"},
}
CALL_ARGS = {
    "list_github_repositories": {},
    "request_github_access": {"repository": "o/r", "role": "read", "justification": "because"},
    "list_my_github_requests": {},
    "get_github_request_status": {"request_id": "x"},
    "list_github_teams": {},
    "request_github_team_access": {"team": "t", "justification": "because"},
}


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


@pytest.mark.anyio
async def test_tools_list_shows_the_six_github_tools(server):
    async with Client(server) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
    for name, properties in EXPECTED_PROPERTIES.items():
        assert name in tools
        assert set(tools[name].input_schema["properties"]) == properties
        assert tools[name].description


@pytest.mark.anyio
@pytest.mark.parametrize("name", sorted(EXPECTED_PROPERTIES))
async def test_an_api_key_call_is_refused_with_the_person_message(server, as_principal, name):
    as_principal(API_KEY)
    async with Client(server) as client:
        result = await client.call_tool(name, CALL_ARGS[name])
    assert result.is_error is True
    assert "github_requires_person" in result.content[0].text


@pytest.mark.anyio
@pytest.mark.parametrize("name", ["list_my_github_requests", "get_github_request_status"])
async def test_an_api_key_gets_the_history_text(server, as_principal, name):
    as_principal(API_KEY)
    async with Client(server) as client:
        result = await client.call_tool(name, CALL_ARGS[name])
    assert result.is_error is True
    assert result.content[0].text.removeprefix(f"Error executing tool {name}: ") == (
        "github_requires_person: GitHub access requests can be viewed only by a person signed in with "
        "OAuth (for example claude mcp add with OAuth). API keys cannot view them."
    )


@pytest.mark.anyio
@pytest.mark.parametrize("principal", [None, AGENT, UNKNOWN_TYPE], ids=["none", "agent_context", "unknown_type"])
@pytest.mark.parametrize("name", sorted(EXPECTED_PROPERTIES))
async def test_every_non_person_principal_gets_the_person_message_without_an_error_log(
    server, as_principal, caplog, name, principal
):
    as_principal(principal)
    with caplog.at_level(logging.ERROR):
        async with Client(server) as client:
            result = await client.call_tool(name, CALL_ARGS[name])
    assert result.is_error is True
    assert "github_requires_person" in result.content[0].text
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.anyio
@pytest.mark.parametrize("name", sorted(EXPECTED_PROPERTIES))
async def test_an_oauth_principal_reaching_a_stub_logs_and_answers_unavailable(server, as_principal, caplog, name):
    as_principal(PERSON)
    with caplog.at_level(logging.ERROR):
        async with Client(server) as client:
            result = await client.call_tool(name, CALL_ARGS[name])
    assert result.is_error is True
    assert "github_mcp_unavailable" in result.content[0].text
    assert any(r.levelno == logging.ERROR and "github_mcp.stub_reached" in r.getMessage() for r in caplog.records)
    assert "alice@example.test" not in caplog.text


def test_the_api_imports_nothing_from_github_jit():
    import src.api.mcp_tools as module

    tree = ast.parse(Path(module.__file__).read_text())
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
            if node.module == "src":
                names += [f"src.{alias.name}" for alias in node.names]
        assert not [n for n in names if n.startswith("src.github_jit")], names
