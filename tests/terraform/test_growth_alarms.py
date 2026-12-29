"""Alarms added by the growth-limits batch (Tasks 7-9 extend this file)."""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

ROOT = Path(__file__).parents[2]
SYNC_PY = ROOT / "src" / "services" / "sync.py"


def _filter(name: str) -> str:
    return no_comments(block(tf_text("growth_alarms.tf"), "aws_cloudwatch_log_metric_filter", name))


def _alarm(name: str) -> str:
    return no_comments(block(tf_text("growth_alarms.tf"), "aws_cloudwatch_metric_alarm", name))


def test_slack_user_sync_failed_alarm_shape():
    f = _filter("slack_user_sync_failed")
    a = _alarm("slack_user_sync_failed")

    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    assert re.search(r'pattern\s*=\s*"\\"Slack user sync failed\\""', f)
    assert re.search(r'name\s*=\s*"SlackUserSyncFailed"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Sync"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r'alarm_name\s*=\s*"\$\{var\.project_name\}-slack-user-sync-failed"', a)
    assert re.search(r"period\s*=\s*21600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*2\b", a)
    assert re.search(r"datapoints_to_alarm\s*=\s*2\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a


def test_the_filter_term_is_the_line_sync_py_logs_and_not_the_provider_sync_line():
    assert 'f"Slack user sync failed: {e}"' in SYNC_PY.read_text()
    assert "Slack user sync failed" not in "User sync failed provider=aws error_class=X"


GATEWAY_PY = ROOT / "src" / "security" / "slack_gateway.py"


def test_gateway_ratelimited_filter_matches_the_logged_token_on_the_boundary_log_group():
    f = _filter("slack_gateway_ratelimited")
    token = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', f).group(1)

    assert token == "slack_gateway.ratelimited"
    assert re.search(
        r'logger\.warning\(\s*"slack_gateway\.ratelimited method=%s retry_after=%s"', GATEWAY_PY.read_text()
    )
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.slack_boundary\.name", f)
    assert re.search(r'name\s*=\s*"SlackGatewayRatelimited"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)


def test_only_the_boundary_imports_the_gateway_so_one_filter_covers_every_logger():
    importers = {
        p.name
        for p in (ROOT / "src").rglob("*.py")
        if p != GATEWAY_PY and re.search(r"slack_gateway import[^\n]*(gateway_response|build_invoker)", p.read_text())
    }

    assert importers == {"app_identity_boundary.py"}


def test_gateway_ratelimited_alarm_wiring():
    a = _alarm("slack_gateway_ratelimited")

    assert re.search(r"period\s*=\s*900\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r"threshold\s*=\s*20\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a
    assert "aws_cloudwatch_log_metric_filter.slack_gateway_ratelimited.metric_transformation[0].name" in a


GCP_DRIFT_PY = ROOT / "src" / "services" / "gcp_drift.py"


def test_gcp_drift_budget_alarm_shape():
    f = _filter("gcp_drift_budget_exhausted")
    a = _alarm("gcp_drift_budget_exhausted")

    assert '"gcp_drift.coverage scope=%d read=%d attempted=%d budget_exhausted=%s stalest_age_s=%d"' in (
        GCP_DRIFT_PY.read_text()
    )
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.revoke\.name", f)
    assert re.search(r'pattern\s*=\s*"\\"gcp_drift\.coverage\\" \\"budget_exhausted=true\\""', f)
    assert re.search(r'name\s*=\s*"GcpDriftBudgetExhausted"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Revoke"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanOrEqualToThreshold"', a)
    assert re.search(r"threshold\s*=\s*4\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a


GCP_CLIENT_PY = ROOT / "src" / "lanes" / "gcp" / "client.py"


def test_gcp_lane_unclassified_refusal_alarm_shape():
    f = _filter("gcp_lane_unclassified_refusal")
    a = _alarm("gcp_lane_unclassified_refusal")

    assert '"lane.gcp.unclassified_refusal status=%d reason=%s method=%s"' in GCP_CLIENT_PY.read_text()
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.gcp_lane\[0\]\.name", f)
    assert re.search(r'pattern\s*=\s*"\\"lane\.gcp\.unclassified_refusal\\""', f)
    assert re.search(r'name\s*=\s*"GcpLaneUnclassifiedRefusal"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Lanes"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a


GITHUB_CATALOG_PY = ROOT / "src" / "github_jit" / "catalog.py"


def _gh_filter(name: str) -> str:
    return no_comments(block(tf_text("github_jit.tf"), "aws_cloudwatch_log_metric_filter", name))


def _gh_alarm(name: str) -> str:
    return no_comments(block(tf_text("github_jit.tf"), "aws_cloudwatch_metric_alarm", name))


def test_github_catalog_walk_headroom_alarm_shape():
    f = _gh_filter("github_catalog_walk_headroom")
    a = _gh_alarm("github_catalog_walk_headroom")

    assert '"github_jit.catalog.walk_headroom_low organization=%s pages=%d max_page_bytes=%d seconds=%.1f"' in (
        GITHUB_CATALOG_PY.read_text()
    )
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", f)
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", a)
    assert re.search(r'log_group_name\s*=\s*"/aws/lambda/\$\{var\.project_name\}-github-sync"', f)
    assert re.search(r'pattern\s*=\s*"\\"github_jit\.catalog\.walk_headroom_low\\""', f)
    assert re.search(r'name\s*=\s*"GitHubCatalogWalkHeadroomLow"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/GitHubJit"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanOrEqualToThreshold"', a)
    assert re.search(r"threshold\s*=\s*6\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a
    assert "aws_cloudwatch_log_metric_filter.github_catalog_walk_headroom[0].metric_transformation[0].name" in a
    assert "a 1 MiB page cliff -> per_page=50 for this walk; a time cliff -> raise the sync budget" in a


ENTITLEMENT_STORE_PY = ROOT / "src" / "github_jit" / "entitlement_store.py"


def test_github_reconcile_scan_slow_alarm_shape():
    f = _gh_filter("github_reconcile_scan_slow")
    a = _gh_alarm("github_reconcile_scan_slow")

    assert '"github_jit.reconcile.in_flight_scan_slow pages=%d scanned=%d matched=%d seconds=%.1f"' in (
        ENTITLEMENT_STORE_PY.read_text()
    )
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", f)
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", a)
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.github_reconcile\[0\]\.name", f)
    assert re.search(r'pattern\s*=\s*"\\"github_jit\.reconcile\.in_flight_scan_slow\\""', f)
    assert re.search(r'name\s*=\s*"GitHubReconcileScanSlow"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/GitHubJit"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r"period\s*=\s*3600\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanOrEqualToThreshold"', a)
    assert re.search(r"threshold\s*=\s*6\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a
    assert "aws_cloudwatch_log_metric_filter.github_reconcile_scan_slow[0].metric_transformation[0].name" in a


def test_github_snapshot_prune_failed_alarm_shape():
    f = _gh_filter("github_snapshot_prune_failed")
    a = _gh_alarm("github_snapshot_prune_failed")

    # The lines the code really emits, rendered the way logging renders them.
    catalog_src = GITHUB_CATALOG_PY.read_text()
    fmt = "github_jit.%s.prune_failed organization=%s generation=%s -- orphaned, will need a one-off cleanup"
    assert fmt in catalog_src
    assert "github_jit.catalog.prune_incomplete organization=%s generation=%s unprocessed=%s" in catalog_src
    emitted = [
        fmt % ("catalog", "10000001", 7),
        fmt % ("identity", "10000001", 7),
        "github_jit.catalog.prune_incomplete organization=10000001 generation=7 unprocessed=2",
        fmt % ("teams", "10000001", 7),
    ]
    terms = re.findall(r'\?\\"([^"\\]+)\\"', f)
    assert sorted(terms) == [
        "github_jit.catalog.prune_failed",
        "github_jit.catalog.prune_incomplete",
        "github_jit.identity.prune_failed",
        "github_jit.teams.prune_failed",
    ]
    for line in emitted:
        assert any(term in line for term in terms), line
    assert all(any(term in line for line in emitted) for term in terms)
    assert f.count('?\\"') == 4  # OR-ed terms, one per emitted token
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", f)
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", a)
    assert re.search(r'log_group_name\s*=\s*"/aws/lambda/\$\{var\.project_name\}-github-sync"', f)
    assert re.search(r'name\s*=\s*"GitHubSnapshotPruneFailed"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/GitHubJit"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r"threshold\s*=\s*1\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a
    assert a.isascii() and f.isascii()
    assert "aws_cloudwatch_log_metric_filter.github_snapshot_prune_failed[0].metric_transformation[0].name" in a


APP_GITHUB_SYNC_PY = ROOT / "src" / "app_github_sync.py"


def test_github_sync_refused_alarm_shape():
    f = _gh_filter("github_sync_refused")
    a = _gh_alarm("github_sync_refused")

    # Both log formats _refuse can emit, rendered the way logging renders them.
    src = APP_GITHUB_SYNC_PY.read_text()
    assert 'logger.error("github_jit.sync.refused reason=%s", reason)' in src
    assert 'logger.error("github_jit.sync.refused organization=%s reason=%s", organization_id, reason)' in src
    emitted = [
        "github_jit.sync.refused reason=unconfigured",
        "github_jit.sync.refused organization=100000002 reason=app_key_unreadable",
    ]
    terms = re.findall(r'pattern\s*=\s*"\\"([^"\\]+)\\""', f)
    assert terms == ["github_jit.sync.refused"]
    for line in emitted:
        assert terms[0] in line
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", f)
    assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0", a)
    assert re.search(r'log_group_name\s*=\s*"/aws/lambda/\$\{var\.project_name\}-github-sync"', f)
    assert re.search(r'name\s*=\s*"GitHubSyncRefused"', f)
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/GitHubJit"', f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f)
    assert re.search(r"period\s*=\s*300\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanOrEqualToThreshold"', a)
    assert re.search(r"threshold\s*=\s*1\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", a, re.M)
    assert "ok_actions" not in a  # only the five approved alarms announce recovery
    assert "aws_cloudwatch_log_metric_filter.github_sync_refused[0].metric_transformation[0].name" in a
