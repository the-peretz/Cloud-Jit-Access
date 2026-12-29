"""Alarms in access_drift_alarms.tf (Tencent user-sync quota, API-2)."""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

ROOT = Path(__file__).parents[2]
TOKEN = "cloud_access.tencent.user_sync_limit"
FILE = "access_drift_alarms.tf"


def _res(kind: str, name: str) -> str:
    return no_comments(block(tf_text(FILE), kind, name))


def test_user_sync_limit_filters_cover_every_function_that_assigns():
    for suffix, group in (("grant_worker", "grant_worker"), ("main", "main"), ("api", "api")):
        f = _res("aws_cloudwatch_log_metric_filter", f"tencent_user_sync_limit_{suffix}")
        assert re.search(rf"log_group_name\s*=\s*aws_cloudwatch_log_group\.{group}\.name", f)
        assert re.search(r'pattern\s*=\s*"\\"' + re.escape(TOKEN) + r'\\""', f)
        assert re.search(r'name\s*=\s*"TencentUserSyncLimit"', f)
        assert re.search(r'namespace\s*=\s*"CloudAccessBot/AccessDrift"', f)
        assert re.search(r'value\s*=\s*"1"', f)
        assert re.search(r"default_value\s*=\s*0\b", f)


def test_user_sync_limit_alarm_pages_ops_email_once_per_hit():
    a = _res("aws_cloudwatch_metric_alarm", "tencent_user_sync_limit")

    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r"period\s*=\s*300\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "ok_actions" not in a
    assert "docs/runbooks/access-drift.md section 1" in a


def test_token_is_the_logger_format_in_tencent_py():
    src = (ROOT / "src" / "services" / "providers" / "tencent.py").read_text()
    assert f'"{TOKEN}"' in src


def test_runbook_has_section_one():
    text = (ROOT / "docs" / "runbooks" / "access-drift.md").read_text()
    assert "## 1. Tencent user-sync quota" in text


TRUNCATED_TOKEN = "grant_coverage.walk_truncated"


def test_coverage_truncation_filters_cover_exactly_revoke_main_and_api():
    text = no_comments(tf_text(FILE))
    found = re.findall(r'resource "aws_cloudwatch_log_metric_filter" "(coverage_walk_truncated_\w+)"', text)
    assert sorted(found) == [
        "coverage_walk_truncated_api",
        "coverage_walk_truncated_main",
        "coverage_walk_truncated_revoke",
    ]
    groups = set()
    for name in found:
        f = _res("aws_cloudwatch_log_metric_filter", name)
        groups.add(re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.(\w+)\.name", f).group(1))
        assert re.search(r'pattern\s*=\s*"\\"' + re.escape(TRUNCATED_TOKEN) + r'\\""', f)
        assert re.search(r'name\s*=\s*"CoverageWalkTruncated"', f)
        assert re.search(r'namespace\s*=\s*"CloudAccessBot/AccessDrift"', f)
        assert re.search(r"default_value\s*=\s*0\b", f)
    assert groups == {"revoke", "main", "api"}


def test_coverage_truncation_alarm_is_hourly_sum_and_pages_ops_email_only():
    a = _res("aws_cloudwatch_metric_alarm", "coverage_walk_truncated")
    assert len(re.findall(r'resource "aws_cloudwatch_metric_alarm" "coverage_walk_truncated"', tf_text(FILE))) == 1
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"metric_name\s*=.*\.metric_transformation\[0\]\.name", a)
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "ok_actions" not in a


def test_truncation_token_is_the_logger_format_in_grant_coverage():
    assert TRUNCATED_TOKEN in (ROOT / "src" / "core" / "grant_coverage.py").read_text()
