"""The lane drift alarm stays red while a confirmed mismatch is open or the drift check is not running."""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "lane_drift_open"))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "lane_drift_open"))


def test_filter_matches_both_module_tokens_on_the_revoke_group():
    from src.services.lane_drift import DRIFT_NOT_RUNNING_EVENT, DRIFT_OPEN_EVENT

    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", _filter())
    pattern = re.search(r"^\s*pattern\s*=\s*(.+)$", _filter(), re.MULTILINE)
    assert pattern, _filter()
    assert DRIFT_OPEN_EVENT in pattern.group(1) and DRIFT_NOT_RUNNING_EVENT in pattern.group(1)
    for attribute, regex in (
        ("name", r'"LaneDriftOpen"'),
        ("namespace", r'"CloudAccessBot/Revoke"'),
        ("value", r'"1"'),
        ("default_value", r"0\s*$"),
    ):
        assert re.search(rf"^\s*{attribute}\s*=\s*{regex}", _filter(), re.MULTILINE), (attribute, _filter())


def test_alarm_spans_three_runs_and_pages_ops_email_only():
    for attribute, regex in (
        ("alarm_actions", r"\[aws_sns_topic\.ops_email\.arn\]"),
        ("comparison_operator", r'"GreaterThanThreshold"'),
        ("threshold", r"0\b"),
        ("period", r"1800\b"),
        ("evaluation_periods", r"1\b"),
        ("statistic", r'"Sum"'),
        ("treat_missing_data", r'"notBreaching"'),
        ("metric_name", r"aws_cloudwatch_log_metric_filter\.lane_drift_open\.metric_transformation\[0\]\.name"),
        ("namespace", r"aws_cloudwatch_log_metric_filter\.lane_drift_open\.metric_transformation\[0\]\.namespace"),
    ):
        assert re.search(rf"^\s*{attribute}\s*=\s*{regex}", _alarm(), re.MULTILINE), (attribute, _alarm())
    assert not re.search(r"^\s*ok_actions\s*=", _alarm(), re.MULTILINE)
