"""Alarms for failed account/user listings and for the sync run budget.

The filter tokens must stay byte-identical to the log lines in src/services/sync.py;
these tests bind each filter term to a real logger call.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

ROOT = Path(__file__).parents[2]
SYNC_PY = ROOT / "src" / "services" / "sync.py"
RUNBOOK = ROOT / "docs" / "runbooks" / "provider-sync.md"
LISTING_TERMS = ["sync.run_listing_failed"]
BUDGET_TERMS = ["sync.deadline_skipped", "sync.run_slow"]


def _filter(name: str) -> str:
    return no_comments(block(tf_text("sync_alarms.tf"), "aws_cloudwatch_log_metric_filter", name))


def _alarm(name: str) -> str:
    return no_comments(block(tf_text("sync_alarms.tf"), "aws_cloudwatch_metric_alarm", name))


def _pattern(name: str) -> str:
    return re.search(r'pattern\s*=\s*"(.*)"\s*$', _filter(name), re.M).group(1)


def _terms(pattern: str) -> list[tuple[str, str]]:
    return re.findall(r'(\??)\\"([^"\\]+)\\"', pattern)


def _desc(name: str) -> str:
    return re.search(r'alarm_description\s*=\s*"(.*)"', _alarm(name)).group(1)


def test_listing_filter_is_or_of_the_four_stage_tokens_on_the_revoke_log_group():
    f = _filter("sync_listing_failed")

    assert re.search(r'name\s*=\s*"\$\{var\.project_name\}-sync-listing-failed"', f)
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    terms = _terms(_pattern("sync_listing_failed"))
    assert [t for _, t in terms] == LISTING_TERMS, "one line per run: only the run summary token may feed the metric"
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Sync"', f)
    assert re.search(r'name\s*=\s*"SyncListingFailed"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)


def test_budget_filter_is_or_of_the_two_budget_tokens():
    f = _filter("sync_run_budget")

    assert re.search(r'name\s*=\s*"\$\{var\.project_name\}-sync-run-budget"', f)
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    terms = _terms(_pattern("sync_run_budget"))
    assert [t for _, t in terms] == BUDGET_TERMS
    assert all(q == "?" for q, _ in terms)
    assert re.search(r'name\s*=\s*"SyncRunBudget"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Sync"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)


def test_listing_token_is_the_single_per_run_summary_line_in_sync_py():
    source = SYNC_PY.read_text()

    for term in LISTING_TERMS:
        assert len(re.findall(rf'logger\.error\(\s*"{re.escape(term)} providers=%d"', source)) == 1, term
    # The summary is emitted outside the provider loop (once per run), never per provider.
    loop = source.index("for entry in sorted(all_providers()")
    emit = source.index('"sync.run_listing_failed')
    assert emit > loop and re.search(r"^    if listing_failed_providers:", source[loop:], re.M)


def test_filter_pattern_matches_the_line_the_code_emits():
    ((_, term),) = _terms(_pattern("sync_listing_failed"))

    assert term in "sync.run_listing_failed providers=2"
    for per_provider in (
        "Account fetch failed provider=tencent error_class=X",
        "User sync failed provider=aws error_class=X",
    ):
        assert term not in per_provider


def test_budget_tokens_are_logged_by_sync_py():
    source = SYNC_PY.read_text()

    assert re.search(r'logger\.error\(\s*"sync\.deadline_skipped\b', source)
    assert re.search(r'logger\.warning\(\s*"sync\.run_slow\b', source)


def test_listing_alarm_needs_two_consecutive_runs():
    a = _alarm("sync_listing_failed")

    assert re.search(r"period\s*=\s*18000\b", a)
    assert re.search(r"evaluation_periods\s*=\s*2\b", a)
    assert re.search(r"datapoints_to_alarm\s*=\s*2\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r'alarm_name\s*=\s*"\$\{var\.project_name\}-sync-listing-failed"', a)


def test_budget_alarm_is_hourly_single_period():
    a = _alarm("sync_run_budget")

    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert "datapoints_to_alarm" not in a
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r'alarm_name\s*=\s*"\$\{var\.project_name\}-sync-run-budget"', a)


def test_both_alarms_page_ops_email_only_without_ok_actions():
    for name in ("sync_listing_failed", "sync_run_budget"):
        a = _alarm(name)
        assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a), name
        assert "ok_actions" not in a, name


def test_both_alarms_read_metric_and_namespace_from_their_filter():
    for name in ("sync_listing_failed", "sync_run_budget"):
        a = _alarm(name)
        base = rf"aws_cloudwatch_log_metric_filter\.{name}\.metric_transformation\[0\]"
        assert re.search(rf"metric_name\s*=\s*{base}\.name", a), name
        assert re.search(rf"namespace\s*=\s*{base}\.namespace", a), name


def test_listing_alarm_description_points_at_credentials_and_runbook():
    desc = _desc("sync_listing_failed")

    assert "credentials" in desc and "docs/runbooks/provider-sync.md" in desc
    assert "Two consecutive provider syncs failed" in desc
    assert "user not found" in desc


def test_budget_alarm_description_names_the_skip_and_runbook():
    desc = _desc("sync_run_budget")

    assert "sync.deadline_skipped" in desc and "docs/runbooks/provider-sync.md" in desc


def test_runbook_exists_and_names_both_alarms():
    text = RUNBOOK.read_text()

    assert "sync-listing-failed" in text and "sync-run-budget" in text
