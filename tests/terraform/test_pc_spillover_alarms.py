"""Spillover alarms for main and api, modelled on the boundary alarm.

Without these nothing alerts when a PC pool is exhausted. Same shape as
slack_boundary_pc_spillover in alarms.tf: AWS/Lambda spillover, hourly Sum,
threshold 30 for boundary and main, 10 for api, dimensioned on function + live
alias, paged via local.ops_alarm_actions (main/api have no ok_actions).
"""

from __future__ import annotations

import pytest

from tests.terraform._hcl import block, no_comments, tf_text


def _alarms_text() -> str:
    return tf_text("alarms.tf")


def _alarm_block(name: str) -> str:
    return no_comments(block(_alarms_text(), "aws_cloudwatch_metric_alarm", name))


@pytest.mark.parametrize(("alarm", "threshold"), [("main_pc_spillover", 30), ("api_pc_spillover", 10)])
def test_the_spillover_alarm_is_shaped_like_the_boundary_alarm(alarm, threshold):
    body = _alarm_block(alarm)

    assert '"ProvisionedConcurrencySpilloverInvocations"' in body
    assert 'namespace           = "AWS/Lambda"' in body
    assert 'statistic           = "Sum"' in body
    assert "period              = 3600" in body
    assert "evaluation_periods  = 1" in body
    assert 'comparison_operator = "GreaterThanOrEqualToThreshold"' in body
    assert f"threshold           = {threshold}" in body
    assert 'treat_missing_data  = "notBreaching"' in body


@pytest.mark.parametrize(
    ("alarm", "function", "alias"),
    [
        ("main_pc_spillover", "main", "main_live"),
        ("api_pc_spillover", "api", "api_live"),
    ],
)
def test_the_alarm_is_dimensioned_on_the_function_and_its_live_alias(alarm, function, alias):
    body = _alarm_block(alarm)

    assert f"aws_lambda_function.{function}.function_name" in body
    assert f"aws_lambda_alias.{alias}.name" in body
    assert '"live"' not in body, "the alias name must be the resource attribute, not a hardcoded literal"


@pytest.mark.parametrize("alarm", ["main_pc_spillover", "api_pc_spillover"])
def test_the_alarm_pages_through_the_shared_ops_actions_with_no_ok_actions(alarm):
    body = _alarm_block(alarm)

    assert "alarm_actions       = local.ops_alarm_actions" in body
    assert "ok_actions" not in body


def test_the_boundary_spillover_alarm_is_still_present():
    """Scope check: adding main/api alarms must not drop or rename the boundary one."""
    assert "slack_boundary_pc_spillover" in _alarms_text()


def test_the_main_alarm_description_names_the_real_cause_and_what_to_check():
    body = _alarm_block("main_pc_spillover")

    assert "auto-approve background" not in body
    assert "Re-request" in body
    assert "p95" in body
    assert "ack latency" in body
