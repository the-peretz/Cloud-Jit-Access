"""The grant invariant violation event pages operators via the revoke log."""

from __future__ import annotations

import re

import pytest

from tests.terraform._hcl import block, no_comments, tf_text


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "grant_invariant_violation"))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "grant_invariant_violation"))


def _pattern_term() -> str:
    match = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', _filter())
    assert match, _filter()
    return match.group(1)


def test_the_alarmed_token_is_the_violation_event():
    from src.services.grant_invariants import VIOLATION_EVENT

    assert _pattern_term() == VIOLATION_EVENT


def test_the_pattern_does_not_match_the_unalarmed_finding_line():
    from src.services.grant_invariants import FINDING_EVENT

    assert _pattern_term() not in FINDING_EVENT


def test_the_filter_reads_the_revoke_log_group_by_reference():
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", _filter())


@pytest.mark.parametrize(
    ("attribute", "regex"),
    [
        ("name", r'"\$\{var\.project_name\}-grant-invariant-violation"'),
        ("name", r'"GrantInvariantViolation"'),
        ("namespace", r'"CloudAccessBot/Revoke"'),
        ("value", r'"1"'),
        ("default_value", r"0\s*$"),
    ],
)
def test_the_filter_emits_the_unique_invariant_metric(attribute: str, regex: str):
    assert re.search(rf"^\s*{attribute}\s*=\s*{regex}", _filter(), re.MULTILINE), _filter()


def test_the_filter_metric_is_distinct_from_the_expiry_delete_metric():
    expiry_filter = no_comments(
        block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "revoke_expiry_delete_failed")
    )

    def transformation_name(resource: str) -> str:
        transformation = re.search(r"metric_transformation\s*\{([^{}]*)\}", resource)
        assert transformation, resource
        name = re.search(r'^\s*name\s*=\s*"([^"]+)"', transformation.group(1), re.MULTILINE)
        assert name, transformation.group(1)
        return name.group(1)

    invariant_metric = transformation_name(_filter())
    expiry_metric = transformation_name(expiry_filter)
    assert invariant_metric == "GrantInvariantViolation"
    assert invariant_metric != expiry_metric


@pytest.mark.parametrize(
    ("attribute", "regex"),
    [
        ("alarm_actions", r"local\.ops_alarm_actions"),
        ("comparison_operator", r'"GreaterThanThreshold"'),
        ("threshold", r"0\b"),
        ("period", r"60\b"),
        ("evaluation_periods", r"1\b"),
        ("statistic", r'"Sum"'),
        ("treat_missing_data", r'"notBreaching"'),
        (
            "metric_name",
            r"aws_cloudwatch_log_metric_filter\.grant_invariant_violation\.metric_transformation\[0\]\.name",
        ),
        (
            "namespace",
            r"aws_cloudwatch_log_metric_filter\.grant_invariant_violation\.metric_transformation\[0\]\.namespace",
        ),
        (
            "alarm_description",
            r'"The grant-invariant sweep found a request row whose expiry state is inconsistent; access may be live past its expiry\. Alert-only: no access was changed\. The admin DM names the rows\. Log token: cloud_access\.grant_invariant\.violation\."',
        ),
        ("alarm_name", r'"\$\{var\.project_name\}-grant-invariant-violation"'),
    ],
)
def test_the_alarm_routes_to_ops_alarm_actions_on_the_first_violation(attribute: str, regex: str):
    """The shared action local publishes to both topics (test_alerts_reach_humans)."""
    assert re.search(rf"^\s*{attribute}\s*=\s*{regex}", _alarm(), re.MULTILINE), _alarm()


def test_the_alarm_has_no_recovery_actions_or_disabled_notifications():
    """Any actions_enabled line at all, quoted or bare, fails: a false-valued one would mute the page."""
    assert not re.search(r"^\s*ok_actions\s*=", _alarm(), re.MULTILINE), _alarm()
    assert not re.search(r"^\s*actions_enabled\s*=", _alarm(), re.MULTILINE), _alarm()


def test_neither_resource_is_count_gated():
    assert not re.search(r"^\s*(count|for_each)\s*=", _filter(), re.MULTILINE)
    assert not re.search(r"^\s*(count|for_each)\s*=", _alarm(), re.MULTILINE)
