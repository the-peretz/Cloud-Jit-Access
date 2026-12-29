"""F3 PR 0: alarm when a provider's account count reaches the picker page cliff.

src/services/sync.py logs a WARNING ``sync.account_count_high`` when a provider
reaches 300 accounts (3 pages of 100, where the Slack account picker starts
losing accounts). This file turns that token into a metric on the revoke log
group and alarms it to ops_email. Comments stripped and every assertion bounded
to one resource block (tests/terraform/_hcl.py RULES 1/2).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text

TOKEN = "sync.account_count_high"


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "sync_account_count_high"))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "sync_account_count_high"))


def _filter_term() -> str:
    return re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', _filter()).group(1)


def test_filter_matches_exactly_the_warning_token_on_the_revoke_log_group():
    f = _filter()

    assert re.search(r'name\s*=\s*"\$\{var\.project_name\}-sync-account-count-high"', f), f
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    assert _filter_term() == TOKEN
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Sync"', f)
    assert re.search(r'name\s*=\s*"SyncAccountCountHigh"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f), "without a default the alarm sits in INSUFFICIENT_DATA"


def test_alarm_shape_matches_the_spec():
    a = _alarm()

    assert re.search(r'alarm_name\s*=\s*"\$\{var\.project_name\}-sync-account-count-high"', a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)


def test_alarm_pages_ops_email_only_and_has_no_ok_actions():
    a = _alarm()

    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "aws_sns_topic.alerts" not in a
    assert "ok_actions" not in a


def test_namespace_and_metric_name_are_read_from_the_filter_attributes():
    a = _alarm()

    assert re.search(
        r"metric_name\s*=\s*aws_cloudwatch_log_metric_filter\.sync_account_count_high\.metric_transformation\[0\]\.name",
        a,
    )
    assert re.search(
        r"namespace\s*=\s*aws_cloudwatch_log_metric_filter\.sync_account_count_high\.metric_transformation\[0\]\.namespace",
        a,
    )


def test_alarm_description_says_it_fires_only_when_the_projection_is_off_or_killed():
    assert "projection is off or killed" in _alarm()
