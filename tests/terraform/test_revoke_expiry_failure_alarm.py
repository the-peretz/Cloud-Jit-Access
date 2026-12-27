"""Issue #46: unresolved scheduled-expiry deletes page a human.

src/app_revoke.py returns normally after alerting (even when bounded retries
are enabled), so AWS/Lambda Errors never counts it. The FIXED token the handler
logs is turned into a metric on the revoke log group and alarmed to
ops_email -- the topic AWS Chatbot posts to the ops Slack channel
(ops_chatbot.tf). Comments stripped and every assertion bounded to one
resource block (tests/terraform/_hcl.py RULES 1/2).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text

TOKEN = "cloud_access.revoke.expiry_delete_failed"


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "revoke_expiry_delete_failed"))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "revoke_expiry_delete_failed"))


def test_the_alarmed_token_is_the_one_app_revoke_emits():
    """Renaming the token on either side fails here instead of muting the alarm."""
    from src.app_revoke import EXPIRY_DELETE_FAILED_EVENT

    assert EXPIRY_DELETE_FAILED_EVENT == TOKEN
    # Quoted term: CloudWatch Logs needs double quotes around a term with
    # non-alphanumeric characters (same form as github_jit.tf's newer filters).
    assert re.search(r'pattern\s*=\s*"\\"' + re.escape(TOKEN) + r'\\""', _filter()), _filter()


def test_retry_and_resolved_tokens_do_not_match_the_alarm_filter():
    from src.app_revoke import EXPIRY_DELETE_RESOLVED_EVENT, EXPIRY_RETRY_SCHEDULED_EVENT

    token = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', _filter()).group(1)
    assert token == TOKEN
    assert token not in EXPIRY_RETRY_SCHEDULED_EVENT
    assert token not in EXPIRY_DELETE_RESOLVED_EVENT


def test_the_pattern_does_not_match_the_sibling_ops_slack_failed_line():
    """A quoted term matches by substring; the sibling line must not contain it."""
    from src.app_revoke import EXPIRY_DELETE_FAILED_EVENT

    sibling = "cloud_access.revoke.ops_slack_failed provider=aws account_id=1 exception_class=None"
    own = f"{EXPIRY_DELETE_FAILED_EVENT} provider=aws account_id=1 role=r error_code=None exception_class=None"
    term = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', _filter()).group(1)
    assert term in own
    assert term not in sibling


def test_the_filter_reads_the_declared_revoke_log_group_by_reference():
    f = _filter()
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    assert re.search(r"default_value\s*=\s*0\b", f), "without a default the alarm sits in INSUFFICIENT_DATA"
    assert re.search(r'value\s*=\s*"1"', f)


def test_the_alarm_pages_ops_email_within_minutes_on_the_first_failure():
    a = _alarm()
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "aws_sns_topic.alerts" not in a, "alerts has no human subscriber"
    assert "ok_actions" not in a
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r"period\s*=\s*60\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert "aws_cloudwatch_log_metric_filter.revoke_expiry_delete_failed.metric_transformation[0].name" in a
    assert "aws_cloudwatch_log_metric_filter.revoke_expiry_delete_failed.metric_transformation[0].namespace" in a


def test_alarm_description_states_live_access_risk_and_retry_state():
    a = no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "revoke_expiry_delete_failed"))

    assert "it may be live past its approved expiry" in a
    assert "Any automatic retries (revoke.expiry_retry) are already exhausted or could not be scheduled" in a
    assert "nothing retries it" not in a


def test_neither_resource_is_count_gated():
    """The revoke Lambda and its log group are unconditional; so is its alarm.

    Not vacuous pre-implementation: ``block()`` raises AssertionError
    ("... not found") for a missing resource (checked 2026-10-01)."""
    assert not re.search(r"^\s*(count|for_each)\s*=", _filter(), re.MULTILINE)
    assert not re.search(r"^\s*(count|for_each)\s*=", _alarm(), re.MULTILINE)
