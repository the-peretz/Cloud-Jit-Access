"""Alarm when the Tencent/Alicloud role catalog sync fails or its alert is lost.

src/services/sync.py logs at ERROR ``Role catalog sync failed`` when the catalog
stage fails, and ``Role catalog alert not delivered`` when the ops Slack post for a
removed role fails. This file turns both lines into one metric on the revoke log
group and alarms it to ops_email. Comments stripped and every assertion bounded
to one resource block (tests/terraform/_hcl.py RULES 1/2).
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

FAILED = "Role catalog sync failed"
NOT_DELIVERED = "Role catalog alert not delivered"
EXPECTED_PATTERN = '?\\"Role catalog sync failed\\" ?\\"Role catalog alert not delivered\\"'
SYNC_PY = Path(__file__).parents[2] / "src" / "services" / "sync.py"


def _filter() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "sync_role_catalog_problem"))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "sync_role_catalog_problem"))


def _filter_pattern() -> str:
    return re.search(r'pattern\s*=\s*"(.*)"\s*$', _filter(), re.M).group(1)


def test_filter_matches_both_log_lines_on_the_revoke_log_group():
    f = _filter()

    assert re.search(r'name\s*=\s*"\$\{var\.project_name\}-sync-role-catalog-problem"', f), f
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    pattern = _filter_pattern()
    assert pattern == EXPECTED_PATTERN, pattern
    terms = re.findall(r'(\??)\\"([^"\\]+)\\"', pattern)
    assert [t for _, t in terms] == [FAILED, NOT_DELIVERED], terms
    assert all(q == "?" for q, _ in terms), "every term must be OR-optional (?): a required term disables the OR"
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Sync"', f)
    assert re.search(r'name\s*=\s*"SyncRoleCatalogProblem"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f), "without a default the alarm sits in INSUFFICIENT_DATA"


def test_both_filter_strings_are_verbatim_in_sync_py():
    source = SYNC_PY.read_text()

    for message in (FAILED, NOT_DELIVERED):
        call = rf'logger\.error\(\s*"{re.escape(message)}\b'
        assert re.search(call, source), (
            f"no logger.error call starts with {message!r}: renaming it must break this test"
        )


def test_alarm_shape_matches_the_spec():
    a = _alarm()

    assert re.search(r'alarm_name\s*=\s*"\$\{var\.project_name\}-sync-role-catalog-problem"', a)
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
        r"metric_name\s*=\s*aws_cloudwatch_log_metric_filter\.sync_role_catalog_problem\.metric_transformation\[0\]\.name",
        a,
    )
    assert re.search(
        r"namespace\s*=\s*aws_cloudwatch_log_metric_filter\.sync_role_catalog_problem\.metric_transformation\[0\]\.namespace",
        a,
    )


def test_alarm_description_sends_ops_to_credentials_before_the_kill_switch():
    desc = re.search(r'alarm_description\s*=\s*"(.*)"', _alarm()).group(1)

    assert "sync-listing-failed" in desc and "credentials" in desc
    assert "python -m scripts.operations kill sync.provider_role_catalogs" in desc
