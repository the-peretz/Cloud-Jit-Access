"""Terraform pins for the OAuth client classification env on the boundary."""

import re
from pathlib import Path

TERRAFORM_DIR = Path(__file__).resolve().parents[2] / "infrastructure" / "terraform"


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(("#", "//")))


def _function_block(source: str, name: str) -> str:
    return source.split(f'resource "aws_lambda_function" "{name}"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]


def test_boundary_lambda_env_has_agent_oauth_client_ids_wired():
    source = (TERRAFORM_DIR / "trusted_authority.tf").read_text()
    block = _strip_comments(_function_block(source, "slack_boundary"))
    assert re.search(r"^\s*AGENT_OAUTH_CLIENT_IDS\s+= var\.agent_oauth_client_ids$", block, re.M)


def test_the_removed_github_people_allow_list_is_set_nowhere():
    """GitHub MCP follows the AWS rule (no people allow-list): the variable and its env must not return."""
    for path in sorted(TERRAFORM_DIR.glob("*.tf")):
        text = path.read_text()
        assert "GITHUB_MCP_PERSON_OAUTH_CLIENT_IDS" not in text, path.name
        assert "github_mcp_person_oauth_client_ids" not in text, path.name
