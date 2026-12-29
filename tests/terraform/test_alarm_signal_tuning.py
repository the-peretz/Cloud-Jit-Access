"""Check Slack ingress latency, boundary spillover and recovery notifications."""

from __future__ import annotations

import re

import pytest

from tests.terraform._hcl import block, no_comments, tf_text


def _alarm(file: str, name: str) -> str:
    return no_comments(block(tf_text(file), "aws_cloudwatch_metric_alarm", name))


def _attr(body: str, key: str) -> str:
    m = re.search(rf"^\s*{key}\s*=\s*(.+)$", body, re.MULTILINE)
    assert m, key
    return m.group(1).strip()


def test_the_latency_alarm_is_shaped_to_catch_a_missed_slack_ack_window():
    body = _alarm("alarms.tf", "slack_ingress_latency")

    assert _attr(body, "alarm_name") == '"${var.project_name}-slack-ingress-latency"'
    assert _attr(body, "namespace") == '"AWS/ApiGateway"'
    assert _attr(body, "metric_name") == '"Latency"'
    assert _attr(body, "statistic") == '"Maximum"'
    assert _attr(body, "period") == "300"
    assert _attr(body, "evaluation_periods") == "1"
    assert _attr(body, "threshold") == "3000"
    assert _attr(body, "comparison_operator") == '"GreaterThanOrEqualToThreshold"'
    assert _attr(body, "treat_missing_data") == '"notBreaching"'
    assert "3 s" in _attr(body, "alarm_description") or "3s" in _attr(body, "alarm_description")


def test_the_latency_alarm_dimensions_are_the_slack_rest_api_and_stage_attributes():
    body = _alarm("alarms.tf", "slack_ingress_latency")

    assert re.search(r"ApiName\s*=\s*aws_api_gateway_rest_api\.main\.name", body)
    assert re.search(r"Stage\s*=\s*aws_api_gateway_stage\.prod\.stage_name", body)
    assert '"Prod"' not in body


ALARMS = [
    ("alarms.tf", "slack_boundary_pc_spillover", "local.ops_alarm_actions"),
    ("alarms.tf", "slack_ingress_latency", "local.ops_alarm_actions"),
    ("github_jit.tf", "github_revoke_cleanup_alert", "[aws_sns_topic.ops_email.arn]"),
    ("github_jit.tf", "github_reconcile_sweep_alert", "[aws_sns_topic.ops_email.arn]"),
    ("github_jit.tf", "github_sync_partial_failure", "[aws_sns_topic.ops_email.arn]"),
]


@pytest.mark.parametrize(("file", "name", "target"), ALARMS)
def test_the_alarm_announces_recovery_to_the_same_target_it_pages(file, name, target):
    body = _alarm(file, name)

    assert _attr(body, "alarm_actions") == target
    assert _attr(body, "ok_actions") == _attr(body, "alarm_actions")


def test_the_boundary_spillover_threshold_is_30_per_hour():
    body = _alarm("alarms.tf", "slack_boundary_pc_spillover")

    assert _attr(body, "threshold") == "30"
    assert _attr(body, "period") == "3600"
    assert _attr(body, "statistic") == '"Sum"'


def test_the_out_of_scope_spillover_alarms_gained_no_ok_actions():
    for name in ("main_pc_spillover", "api_pc_spillover"):
        assert "ok_actions" not in _alarm("alarms.tf", name), name


def test_exactly_the_eight_approved_alarms_declare_ok_actions():
    """Pins the whole set across every terraform file, so a ninth alarm gaining
    ok_actions (or one of these losing it) fails here."""
    from tests.terraform._hcl import REPO_ROOT

    found = set()
    for path in sorted((REPO_ROOT / "infrastructure" / "terraform").glob("*.tf")):
        text = path.read_text()
        for name in re.findall(r'resource "aws_cloudwatch_metric_alarm" "(\w+)"', text):
            if re.search(r"^\s*ok_actions\s*=", no_comments(block(text, "aws_cloudwatch_metric_alarm", name)), re.M):
                found.add(name)
    assert found == {
        "slack_boundary_pc_spillover",
        "slack_ingress_latency",
        "github_revoke_cleanup_alert",
        "github_reconcile_sweep_alert",
        "github_sync_partial_failure",
        "github_team_broker_grant_errors",
        "github_team_broker_revoke_errors",
        "github_sync_teams_failed",
    }
