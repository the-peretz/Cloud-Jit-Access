"""The console/API certificate's expiry alarm (aws_acm_certificate.platform).

ACM publishes DaysToExpiry twice a day and stops at expiry, so missing data
means "expired or gone" and must breach: the inverse of this repo's usual
notBreaching.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text

NAME = "acm_platform_days_to_expiry"


def _alarm() -> str:
    return block(no_comments(tf_text("domains.tf")), "aws_cloudwatch_metric_alarm", NAME)


def _attr(body: str, key: str) -> str:
    m = re.search(rf"^\s*{key}\s*=\s*(.+?)\s*$", body, re.M)
    assert m, f"{key} missing from the alarm"
    return m.group(1)


def test_alarm_watches_days_to_expiry_of_the_platform_certificate():
    body = _alarm()

    assert _attr(body, "alarm_name") == '"${var.project_name}-acm-platform-days-to-expiry"'
    assert _attr(body, "namespace") == '"AWS/CertificateManager"'
    assert _attr(body, "metric_name") == '"DaysToExpiry"'
    assert re.search(r"dimensions\s*=\s*\{\s*CertificateArn\s*=\s*aws_acm_certificate\.platform\.arn\s*\}", body)


def test_alarm_pages_under_30_days_on_the_daily_minimum():
    body = _alarm()

    assert _attr(body, "statistic") == '"Minimum"'
    assert _attr(body, "period") == "86400"
    assert _attr(body, "evaluation_periods") == "1"
    assert _attr(body, "comparison_operator") == '"LessThanThreshold"'
    assert _attr(body, "threshold") == "30"


def test_missing_data_is_breaching_because_the_metric_stops_at_expiry():
    assert _attr(_alarm(), "treat_missing_data") == '"breaching"'


def test_alarm_pages_ops_email_without_ok_actions_or_a_provider_alias():
    body = _alarm()

    assert _attr(body, "alarm_actions") == "[aws_sns_topic.ops_email.arn]"
    assert not re.search(r"^\s*ok_actions\s*=", body, re.M)
    assert not re.search(r"^\s*provider\s*=", body, re.M)


def test_description_names_the_domains_and_the_runbook():
    desc = _attr(_alarm(), "alarm_description")

    assert "${var.api_domain}" in desc and "${var.site_domain}" in desc
    assert "docs/runbooks/alert-delivery.md" in desc
