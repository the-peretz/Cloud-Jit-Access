"""A damaged or misconfigured GitHub team list pages ops.

Every surface that refuses because of the list logs one line ending in
``cause=``. All of them run in the slack-boundary, so one metric filter on its
log group feeds one alarm. Only ``damaged`` and ``configuration`` are counted:
the other causes are ordinary states that the sync or the App permission explain.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from src.github_jit.catalog import SnapshotIncomplete, SnapshotNotPublished, SnapshotOrganizationMismatch
from src.github_jit.team_catalog import list_failure_cause
from tests.terraform._hcl import block, no_comments, tf_text

SRC = Path(__file__).resolve().parents[2] / "src"
EVENT = ".team_list_unavailable "
# Module path -> how many distinct lines it can write.
EMITTERS = {
    "app_identity_boundary.py": 4,
    "github_jit/team_authority.py": 1,
    "security/github_email_submit.py": 1,
    "security/github_mcp_app.py": 1,
}
ALARMED = ("damaged", "configuration")
ORDINARY = ("not_published", "stale", "members_write_missing", "unreadable")


def _filter() -> str:
    return no_comments(
        block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "github_team_list_unusable_boundary")
    )


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "github_team_list_unusable"))


def _matches(line: str) -> bool:
    """CloudWatch regex filter: ``%...%``, with no parentheses; ``|`` splits the whole expression."""
    [expression] = re.findall(r'pattern\s*=\s*"%([^"]+)%"', _filter())
    assert not set(expression) & set("()\\!'\"")
    return re.search(expression, line) is not None


def _sources() -> dict[str, ast.Module]:
    return {str(path.relative_to(SRC)): ast.parse(path.read_text()) for path in SRC.rglob("*.py")}


def _formats() -> dict[str, list[str]]:
    found = {}
    for rel, tree in _sources().items():
        texts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and EVENT in str(n.value)]
        if texts:
            found[rel] = texts
    return found


def _lines(cause: str) -> list[str]:
    lines = []
    for texts in _formats().values():
        for text in texts:
            message = text % (*["x"] * (text.count("%s") - 1), cause)
            lines.append(f"[WARNING]\t2026-01-01T00:00:00.000Z\trequest-id\t{message}\n")
    return lines


def test_the_causes_under_test_are_the_ones_the_code_produces():
    produced = {
        list_failure_cause(error)
        for error in (
            KeyError("v"),
            SnapshotNotPublished("x"),
            SnapshotIncomplete("x"),
            SnapshotOrganizationMismatch("x"),
            LookupError("x"),
        )
    }
    assert produced == {"configuration", "not_published", "damaged", "unreadable"}
    # The two others come from a list that was read.
    source = (SRC / "github_jit" / "team_catalog.py").read_text()
    assert {"members_write_missing", "stale"} <= set(re.findall(r'return "(\w+)"', source))


def test_every_line_is_known():
    assert {rel: len(texts) for rel, texts in _formats().items()} == EMITTERS
    for texts in _formats().values():
        assert all(text.endswith("cause=%s") for text in texts)


@pytest.mark.parametrize("cause", ALARMED)
def test_every_damaged_or_misconfigured_line_is_counted(cause):
    lines = _lines(cause)
    assert len(lines) == sum(EMITTERS.values())
    assert [line for line in lines if not _matches(line)] == []


@pytest.mark.parametrize("cause", ORDINARY)
def test_ordinary_causes_are_not_counted(cause):
    assert [line for line in _lines(cause) if _matches(line)] == []


@pytest.mark.parametrize(
    "line",
    ["github_jit.team_broker.no_token operation=add cause=configuration", "cause=damaged"],
)
def test_another_line_naming_a_cause_is_not_counted(line):
    assert not _matches(line)


def test_every_line_is_written_in_the_slack_boundary():
    """A new importer may run in another function, whose log group no filter reads."""
    importers = {"security.github_email_submit": set(), "security.github_mcp_app": set()}
    approval = set()
    for rel, tree in _sources().items():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom | ast.Import):
                base = f"{node.module}." if isinstance(node, ast.ImportFrom) else ""
                names = {base + alias.name for alias in node.names} | {getattr(node, "module", None)}
                for module in importers:
                    if any(name and f"src.{module}" == ".".join(name.split(".")[:3]) for name in names):
                        importers[module].add(rel)
                if any(name and name.endswith(".authorize_team_request") for name in names):
                    approval.add(rel)
    boundary_only = {"app_identity_boundary.py", "security/github_mcp_app.py", "security/github_email_submit.py"}
    for module, found in importers.items():
        assert "app_identity_boundary.py" in found and found <= boundary_only, (module, found)
    assert approval == {"app_identity_boundary.py"}


def test_the_filter_reads_the_boundary_and_publishes_one_metric():
    f = _filter()
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.slack_boundary\.name", f)
    assert re.search(r'\bname\s*=\s*"GithubTeamListUnusable"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/GitHubJit"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)


def test_the_alarm_pages_ops_email_on_the_first_line():
    a = _alarm()
    reference = "aws_cloudwatch_log_metric_filter.github_team_list_unusable_boundary.metric_transformation[0]"
    for pattern in (
        rf"metric_name\s*=\s*{re.escape(reference)}\.name",
        rf"namespace\s*=\s*{re.escape(reference)}\.namespace",
        r'comparison_operator\s*=\s*"GreaterThanThreshold"',
        r"evaluation_periods\s*=\s*1\b",
        r"threshold\s*=\s*0\b",
        r"period\s*=\s*300\b",
        r'statistic\s*=\s*"Sum"',
        r'treat_missing_data\s*=\s*"notBreaching"',
        r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]",
    ):
        assert re.search(pattern, a), pattern
    assert "ok_actions" not in a
    for text in (a, _filter()):
        assert not re.search(r"^\s*(count|for_each)\s*=", text, re.MULTILINE)


def test_the_alarm_description_says_what_to_check_first():
    text = re.search(r'alarm_description\s*=\s*"((?:[^"\\]|\\.)*)"', _alarm()).group(1)
    assert len(text) <= 1024
    assert EVENT.strip(". ") in text
    for cause in ALARMED:
        assert f"cause={cause}" in text
