"""The team-requests flag belongs to what starts or adds to a team and nothing
else: the boundary, which takes the request, the authority, which signs an
addition, and the team grant worker, which makes it.

The brokers, the revoke worker, sync and reconcile never read it: turning it off
stops new team additions and leaves every removal working.
"""

import ast
import re
from pathlib import Path

from src.core.manifest import all_manifests
from tests.terraform._hcl import all_tf_text, env_block, no_comments, tf_text

FLAG = "github_jit.team_requests"
VARIABLE = "flag_github_jit_team_requests"
ENV = "FLAG_GITHUB_JIT_TEAM_REQUESTS"
ROOT = Path(__file__).resolve().parents[2]
READERS = {"github_authority", "github_team_grant_worker", "slack_boundary"}
#: The entrypoint with a manifest, so that its flag is declared there.
MANIFEST_READERS = {"src.app_identity_boundary"}
READING_MODULES = {
    "src/app_github_authority.py",
    "src/app_github_team_grant.py",
    "src/app_identity_boundary.py",
    "src/security/web_github.py",
}


def _functions() -> list[tuple[str, str]]:
    return [
        (name, filename)
        for filename, text in all_tf_text().items()
        for name in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', no_comments(text))
    ]


def test_the_flag_is_projected_onto_exactly_the_readers():
    projected = set()
    for name, filename in _functions():
        text = no_comments(tf_text(filename))
        if "environment {" not in text.split(f'"aws_lambda_function" "{name}"', 1)[1].split("\nresource ", 1)[0]:
            continue
        if ENV in env_block(tf_text(filename), name):
            projected.add(name)

    assert projected == READERS
    for function in sorted(READERS):
        filename = "trusted_authority.tf" if function == "slack_boundary" else "github_jit.tf"
        env = env_block(tf_text(filename), function)
        assert re.search(rf"^\s*{ENV}\s*=\s*tostring\(var\.{VARIABLE}\)\s*$", env, re.MULTILINE), function


def test_only_the_boundarys_manifest_reads_it():
    assert {module for module, manifest in all_manifests().items() if FLAG in manifest.flags_read} == MANIFEST_READERS


def test_only_the_readers_name_it():
    """AST scan, so a docstring or comment naming the flag is not a read."""
    naming = set()
    for path in (ROOT / "src").rglob("*.py"):
        rel = path.relative_to(ROOT).as_posix()
        if rel == "src/core/flags.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Constant) and node.value in (FLAG, ENV):
                naming.add(rel)

    assert naming == READING_MODULES


def test_no_terraform_count_is_gated_on_it():
    for filename, text in all_tf_text().items():
        for line in no_comments(text).splitlines():
            assert not (VARIABLE in line and line.strip().startswith(("count", "for_each"))), (filename, line)


def test_pinned_team_policy_reaches_each_team_handler_but_labels_stay_on_sync():
    expected = {
        "github_sync",
        "github_authority",
        "github_team_broker_grant",
        "github_team_broker_revoke",
        "github_team_grant_worker",
        "github_team_revoke_worker",
        "github_reconcile",
        "revoke",
        "slack_boundary",
    }
    for function, filename in _functions():
        text = no_comments(tf_text(filename))
        if "environment {" not in text.split(f'"aws_lambda_function" "{function}"', 1)[1].split("\nresource ", 1)[0]:
            assert function not in expected
            continue
        env = env_block(text, function)
        for name, expression in {
            "GITHUB_TEAM_ORGANIZATION_ID": "var.github_team_organization_id",
            "GITHUB_BLOCKED_TEAM_IDS": 'join(",", sort(tolist(var.github_blocked_team_ids)))',
            "GITHUB_BLOCKED_TEAM_NAMES": "jsonencode(var.github_blocked_team_names)",
            "GITHUB_BLOCKED_TEAM_NAME_RULES": "local.github_blocked_team_name_rules",
        }.items():
            present = function == "github_sync" if name == "GITHUB_BLOCKED_TEAM_NAMES" else function in expected
            assignments = re.findall(rf"^\s*{name}\s*=\s*(.+)$", env, re.M)
            assert assignments == ([expression] if present else []), (function, name)
