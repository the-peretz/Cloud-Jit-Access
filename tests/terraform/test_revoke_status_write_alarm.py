"""Task 7: the expiry exits that return 500 without raising page ops_email (filter + alarm)."""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text

NAME = "revoke_expiry_status_write_failed"


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", NAME))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", NAME))


def test_the_filter_matches_the_token_app_revoke_emits():
    from src.app_revoke import EXPIRY_STATUS_WRITE_FAILED_EVENT

    f = _filter()
    term = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', f).group(1)
    assert term == EXPIRY_STATUS_WRITE_FAILED_EVENT
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)


def test_the_metric_is_published_with_a_zero_default():
    f = _filter()
    assert re.search(r'name\s*=\s*"RevokeExpiryStatusWriteFailed"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Revoke"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)


def test_the_alarm_pages_ops_email_on_a_single_sum_over_300s():
    a = _alarm()
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "ok_actions" not in a
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r"period\s*=\s*300\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert f"aws_cloudwatch_log_metric_filter.{NAME}.metric_transformation[0].name" in a
    assert f"aws_cloudwatch_log_metric_filter.{NAME}.metric_transformation[0].namespace" in a


def test_the_description_names_the_live_row_risk_and_who_owns_recovery():
    a = _alarm()
    assert "provider delete may already have run" in a
    assert "Nothing retries it automatically today" in a
    assert "pending_mark" in a and "only once it is enabled" in a
    assert "revoke that request from the console" in a


def test_neither_resource_is_count_gated():
    assert not re.search(r"^\s*(count|for_each)\s*=", _filter(), re.MULTILINE)
    assert not re.search(r"^\s*(count|for_each)\s*=", _alarm(), re.MULTILINE)
