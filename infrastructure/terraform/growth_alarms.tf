# Alarms added by the growth-limits batch (Tasks 7-9), kept apart from alarms.tf so
# peer batches that edit that file do not conflict. Every alarm pages
# aws_sns_topic.ops_email with a single-line alarm_actions and has no ok_actions.

# The Slack users.list walk (src/services/sync.py sync_slack_users) logs
# "Slack user sync failed: ..." and returns zeros when Slack stays rate limited past
# its 30 s walk budget or is down. The cache is then not refreshed. Runs are 6 h apart
# (scheduler.tf); two of two periods pages only on two consecutive failed runs. Filter
# terms are case-sensitive, so sync_listing_failed ("sync.run_listing_failed") and the
# provider "User sync failed" line never feed this metric.
resource "aws_cloudwatch_log_metric_filter" "slack_user_sync_failed" {
  name           = "${var.project_name}-slack-user-sync-failed"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"Slack user sync failed\""

  metric_transformation {
    name          = "SlackUserSyncFailed"
    namespace     = "CloudAccessBot/Sync"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "slack_user_sync_failed" {
  alarm_name          = "${var.project_name}-slack-user-sync-failed"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 0
  period              = 21600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.slack_user_sync_failed.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.slack_user_sync_failed.metric_transformation[0].namespace

  alarm_description  = "Two consecutive Slack users.list syncs failed, so the email-to-Slack-ID cache is going stale and new users may get 'user not found'. Search the revoke log for 'Slack user sync failed' (a Slack 429 that outlasted the 30 s walk budget may also log slack_ratelimit.wait). Check Slack status and the bot token."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# A Slack 429 inside the boundary's gateway_response is now returned as an ok:false
# "ratelimited" body instead of raising, so it no longer reaches the boundary Lambda's
# Errors metric. The boundary is the only code path that logs the token
# (src/security/slack_gateway.py gateway_response), so one filter on its log group
# covers it. Threshold 20 per 15 minutes: a handful of 429s is normal Slack
# back-pressure that callers retry; more than 20 in a quarter hour is a sustained
# storm. Silence means no 429s, so missing data is not breaching.
resource "aws_cloudwatch_log_metric_filter" "slack_gateway_ratelimited" {
  name           = "${var.project_name}-slack-gateway-ratelimited"
  log_group_name = aws_cloudwatch_log_group.slack_boundary.name
  pattern        = "\"slack_gateway.ratelimited\""

  metric_transformation {
    name          = "SlackGatewayRatelimited"
    namespace     = "CloudAccessBot/Slack"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "slack_gateway_ratelimited" {
  alarm_name          = "${var.project_name}-slack-gateway-ratelimited"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 20
  period              = 900
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.slack_gateway_ratelimited.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.slack_gateway_ratelimited.metric_transformation[0].namespace

  alarm_description  = "More than 20 Slack 429 responses in 15 minutes at the Slack boundary. Callers see SlackApiError(ratelimited) and ack-path calls fail. Search the slack-boundary log for slack_gateway.ratelimited (method= and retry_after= name the call). Check for a runaway caller or a Slack incident."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# The GCP drift report walks projects stalest-first inside a 25 s budget (lane_drift.DRIFT_RUN_SECONDS).
# budget_exhausted=true means the walk was healthy but the budget ran out before every project
# was attempted. Four or more in an hour (of six 10-minute runs, so two missed runs are tolerated) means the scope has outgrown one run.
# This is early warning only: lane_drift_open pages on a project that goes unread.
resource "aws_cloudwatch_log_metric_filter" "gcp_drift_budget_exhausted" {
  name           = "${var.project_name}-gcp-drift-budget-exhausted"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"gcp_drift.coverage\" \"budget_exhausted=true\""

  metric_transformation {
    name          = "GcpDriftBudgetExhausted"
    namespace     = "CloudAccessBot/Revoke"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "gcp_drift_budget_exhausted" {
  alarm_name          = "${var.project_name}-gcp-drift-budget-exhausted"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  threshold           = 4
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.gcp_drift_budget_exhausted.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.gcp_drift_budget_exhausted.metric_transformation[0].namespace

  alarm_description  = "At least four of the six GCP drift runs in the last hour ran out of its time budget before reading every project, so the drift report no longer fits one run. Search the revoke log for gcp_drift.coverage (scope, read, attempted and stalest_age_s say how far behind it is). Raise lane_drift.DRIFT_RUN_SECONDS or shard the walk before projects start to go unread."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# A Google 4xx that _classify does not recognise is never a refusal (the grant fails as an
# unknown error), so a new Google phrase for a known limit would go unnoticed. The lane logs
# status, a sanitised reason code and the method only (src/lanes/gcp/client.py _send), never
# the message text. Any occurrence in an hour is worth a look: it needs a probe and a new phrase.
resource "aws_cloudwatch_log_metric_filter" "gcp_lane_unclassified_refusal" {
  count = var.provision_gcp_lane ? 1 : 0

  name           = "${var.project_name}-gcp-lane-unclassified-refusal"
  log_group_name = aws_cloudwatch_log_group.gcp_lane[0].name
  pattern        = "\"lane.gcp.unclassified_refusal\""

  metric_transformation {
    name          = "GcpLaneUnclassifiedRefusal"
    namespace     = "CloudAccessBot/Lanes"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "gcp_lane_unclassified_refusal" {
  count = var.provision_gcp_lane ? 1 : 0

  alarm_name          = "${var.project_name}-gcp-lane-unclassified-refusal"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.gcp_lane_unclassified_refusal[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.gcp_lane_unclassified_refusal[0].metric_transformation[0].namespace

  alarm_description  = "The GCP lane got a Google 4xx it could not classify. Search the gcp-lane log for lane.gcp.unclassified_refusal (status, reason and method are logged, never the message). If it is a new phrase for a known refusal such as the principal limit, probe Google for the text and add it to _REFUSAL_PHRASES."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}
