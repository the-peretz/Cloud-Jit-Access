"""The overdue-open alarm stays red while a D1 row is unresolved or the sweep read was truncated."""

from __future__ import annotations

import re

import pytest

from tests.terraform._hcl import block, no_comments, tf_text


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "grant_invariant_overdue_open"))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "grant_invariant_overdue_open"))


def test_the_filter_reads_the_revoke_log_group_by_reference():
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", _filter())


def test_the_pattern_matches_both_events():
    from src.services.grant_invariants import OVERDUE_OPEN_EVENT, READ_TRUNCATED_EVENT

    pattern = re.search(r"^\s*pattern\s*=\s*(.+)$", _filter(), re.MULTILINE)
    assert pattern, _filter()
    assert OVERDUE_OPEN_EVENT in pattern.group(1)
    assert READ_TRUNCATED_EVENT in pattern.group(1)


@pytest.mark.parametrize(
    ("attribute", "regex"),
    [
        ("name", r'"GrantInvariantOverdueOpen"'),
        ("namespace", r'"CloudAccessBot/Revoke"'),
        ("value", r'"1"'),
        ("default_value", r"0\s*$"),
    ],
)
def test_the_filter_emits_the_overdue_open_metric(attribute: str, regex: str):
    assert re.search(rf"^\s*{attribute}\s*=\s*{regex}", _filter(), re.MULTILINE), _filter()


@pytest.mark.parametrize(
    ("attribute", "regex"),
    [
        ("alarm_actions", r"\[aws_sns_topic\.ops_email\.arn\]"),
        ("comparison_operator", r'"GreaterThanThreshold"'),
        ("threshold", r"0\b"),
        ("period", r"1800\b"),
        ("evaluation_periods", r"1\b"),
        ("statistic", r'"Sum"'),
        ("treat_missing_data", r'"notBreaching"'),
        (
            "metric_name",
            r"aws_cloudwatch_log_metric_filter\.grant_invariant_overdue_open\.metric_transformation\[0\]\.name",
        ),
        (
            "namespace",
            r"aws_cloudwatch_log_metric_filter\.grant_invariant_overdue_open\.metric_transformation\[0\]\.namespace",
        ),
    ],
)
def test_the_alarm_shape(attribute: str, regex: str):
    assert re.search(rf"^\s*{attribute}\s*=\s*{regex}", _alarm(), re.MULTILINE), _alarm()


def test_the_alarm_has_no_recovery_actions():
    assert not re.search(r"^\s*ok_actions\s*=", _alarm(), re.MULTILINE), _alarm()
