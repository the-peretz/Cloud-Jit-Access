"""Pins for the GitHub MCP tool-failure alarm.

`github_mcp.tool_failed` is logged inside an MCP tool RESULT, so the HTTP
status is 200 and neither api_v1_5xx nor apigw_5xx sees it; this metric
filter and alarm are the only page for a real bug in the GitHub MCP tools.
Shape copied from `github_config_blocked`.
"""

import re

from tests.terraform._hcl import TERRAFORM_DIR
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments as _no_comments

REPO = TERRAFORM_DIR.parents[1]
TOKEN = "github_mcp.tool_failed"


def _tf() -> str:
    return (TERRAFORM_DIR / "github_jit.tf").read_text()


def _filter() -> str:
    return _no_comments(_block(_tf(), "aws_cloudwatch_log_metric_filter", "github_mcp_tool_failed"))


def _alarm() -> str:
    return _no_comments(_block(_tf(), "aws_cloudwatch_metric_alarm", "github_mcp_tool_failed"))


def test_the_source_still_logs_the_token_the_filter_matches():
    source = (REPO / "src" / "security" / "github_mcp_app.py").read_text()
    assert f'"{TOKEN} ' in source, "a renamed log key would silently disarm the alarm"


def test_the_filter_pattern_is_the_quoted_token():
    block = _filter()
    literal = f'"\\"{TOKEN}\\""'
    assert re.search(rf"pattern\s*=\s*{re.escape(literal)}", block), block


def test_the_filter_is_on_the_boundary_log_group_and_not_gated():
    block = _filter()
    assert "log_group_name = aws_cloudwatch_log_group.slack_boundary.name" in block
    assert "slack_boundary[0]" not in block
    assert not [line for line in block.splitlines() if line.strip().startswith("count")]
    assert "default_value = 0" in block
    assert 'namespace = "CloudAccessBot/GitHubJit"' in block


def test_the_alarm_pages_ops_email_and_is_not_gated():
    block = _alarm()
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", block)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', block)
    assert "GreaterThanThreshold" in block
    assert re.search(r"threshold\s*=\s*0", block)
    assert re.search(r"period\s*=\s*300", block)
    assert re.search(r"evaluation_periods\s*=\s*1", block)
    assert "aws_cloudwatch_log_metric_filter.github_mcp_tool_failed" in block
    assert not [line for line in block.splitlines() if line.strip().startswith("count")]
