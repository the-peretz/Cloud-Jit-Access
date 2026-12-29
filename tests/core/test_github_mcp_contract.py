"""The shared GitHub MCP contract is a leaf: no first-party imports."""

import ast
from pathlib import Path

from src.core import github_mcp_contract as contract

SOURCE = Path(contract.__file__)


def test_contract_has_no_first_party_imports_and_names_six_tools():
    tree = ast.parse(SOURCE.read_text())
    modules = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import"
            modules.append(node.module or "")
    assert not [m for m in modules if m.split(".")[0] in {"src", "app", "scripts"}], modules
    assert contract.TOOL_NAMES == {
        "list_github_repositories",
        "request_github_access",
        "list_my_github_requests",
        "get_github_request_status",
        "list_github_teams",
        "request_github_team_access",
    }
    assert set(contract.DESCRIPTIONS) == set(contract.TOOL_NAMES)
    assert all(contract.DESCRIPTIONS[name].strip() for name in contract.TOOL_NAMES)


def test_my_requests_result_has_exactly_the_agreed_keys():
    assert set(contract.MyGitHubRequestsResult.__annotations__) == {"requests", "count", "truncated"}
    assert set(contract.MyGitHubRequestEntry.__annotations__) == {
        "request_id",
        "organization_id",
        "organization_login",
        "repository_id",
        "repository_name",
        "role",
        "status",
        "status_reason",
        "source",
        "requested_at",
        "requested_duration_hours",
        "approved_duration_hours",
        "expires_at",
        # Set on team entries only.
        "target_kind",
        "team_id",
        "team_name",
        "grant_mode",
    }
    assert contract.MyGitHubRequestEntry.__required_keys__.isdisjoint(
        {"repository_id", "repository_name", "role", "target_kind", "team_id", "team_name", "grant_mode"}
    )


def test_messages_carry_their_codes():
    assert "github_requires_person" in contract.REQUIRES_PERSON_MESSAGE
    assert "github_requires_person" in contract.TEAM_REQUIRES_PERSON_MESSAGE
    assert "github_mcp_unavailable" in contract.UNAVAILABLE_MESSAGE


def test_the_text_for_each_tool():
    repository = (
        "github_requires_person: GitHub repository access can be requested only by a person signed in "
        "with OAuth (for example claude mcp add with OAuth). API keys cannot request it."
    )
    team = (
        "github_requires_person: GitHub team membership can be requested only by a person signed in "
        "with OAuth (for example claude mcp add with OAuth). API keys cannot request it."
    )
    history = (
        "github_requires_person: GitHub access requests can be viewed only by a person signed in with "
        "OAuth (for example claude mcp add with OAuth). API keys cannot view them."
    )
    expected = {
        "list_github_repositories": repository,
        "request_github_access": repository,
        "list_my_github_requests": history,
        "get_github_request_status": history,
        "list_github_teams": team,
        "request_github_team_access": team,
    }

    assert set(expected) == set(contract.TOOL_NAMES)
    assert {name: contract.requires_person_message(name) for name in expected} == expected
    assert contract.HISTORY_REQUIRES_PERSON_MESSAGE == history
