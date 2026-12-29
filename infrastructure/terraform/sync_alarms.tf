# Alarms for the account/user sync (src/services/sync.py), kept apart from alarms.tf
# on purpose: batch G edits that file heavily and this one stays conflict-free.
#
# Why these lines: a failed provider listing or write used to leave only a log line
# and an audit row (GROW-3, CRED-12, API-4, API-7), and a run that came close to the
# 300 s Lambda limit gave no warning before the kill (GROW-2). The filters match sync log
# tokens byte for byte; tests/terraform/test_sync_failure_alarms.py binds each term to
# a real logger call.
#
# Two runs, not one: runs are 6 h apart (scheduler.tf, cron(0 2/6 * * ? *)) and each
# run emits at most one `sync.run_listing_failed` line (count of providers whose account
# or user listing stage failed; this filter matches only that token). The per-provider
# "fetch failed" / "sync failed" lines stay in the log for diagnosis but do not feed the
# metric. The period is 18000 s (5 h), so no 5 h window can hold two runs, and 2 of 2
# pages only on two consecutive failed runs; a fail/ok/fail sequence cannot page. A
# failed listing writes nothing, so waiting for the second run loses no data.
#
# treat_missing_data = "notBreaching": the signal is the presence of a log line.
# Silence means no sync logged a failure, and a failing run always emits a 1, so
# "missing" can never hide a failure. The metric filters also carry default_value 0
# so the alarms do not sit in INSUFFICIENT_DATA between runs.

resource "aws_cloudwatch_log_metric_filter" "sync_listing_failed" {
  name           = "${var.project_name}-sync-listing-failed"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"sync.run_listing_failed\""

  metric_transformation {
    name          = "SyncListingFailed"
    namespace     = "CloudAccessBot/Sync"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "sync_listing_failed" {
  alarm_name          = "${var.project_name}-sync-listing-failed"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 0
  period              = 18000
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.sync_listing_failed.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.sync_listing_failed.metric_transformation[0].namespace

  alarm_description  = "Two consecutive provider syncs failed to list or write accounts or users (Tencent, Alicloud, AWS, OCI, GCP). New users on that cloud get 'user not found'. Search the revoke log for sync.run_listing_failed, then the 'fetch failed' / 'sync failed' lines: provider= and error_class= name the cloud; the sync.failed audit row carries error_code. Check the provider credentials first. Runbook: docs/runbooks/provider-sync.md."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_log_metric_filter" "sync_run_budget" {
  name           = "${var.project_name}-sync-run-budget"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "?\"sync.deadline_skipped\" ?\"sync.run_slow\""

  metric_transformation {
    name          = "SyncRunBudget"
    namespace     = "CloudAccessBot/Sync"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "sync_run_budget" {
  alarm_name          = "${var.project_name}-sync-run-budget"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.sync_run_budget.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.sync_run_budget.metric_transformation[0].namespace

  alarm_description  = "The account sync ran with under 120 s of its 300 s left, or skipped a provider that could not finish (sync.deadline_skipped). Runbook: docs/runbooks/provider-sync.md."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}
