# Alarms for access drift (docs/runbooks/access-drift.md). One file so each task
# appends its own filters and alarms without touching alarms.tf or sync_alarms.tf.
#
# Section 1: Tencent user-sync quota (API-2). assign_role refuses a grant with the
# token below when CreateUserSyncProvisioning reports the CIC quota full. Provisionings
# are never deleted (DeletionStrategy="Keep"), so the quota only fills and every later
# Tencent grant hits it. Any of the three functions that can run assign_role may log
# it, so each log group gets a filter publishing the same metric.
#
# treat_missing_data = "notBreaching": the signal is the presence of a log line; the
# filters carry default_value 0 so the alarm does not sit in INSUFFICIENT_DATA.
# One period and one datapoint: a hit in any 300 s window pages, and the alarm pages
# again only after a window with no hit has returned it to OK.

resource "aws_cloudwatch_log_metric_filter" "tencent_user_sync_limit_grant_worker" {
  name           = "${var.project_name}-tencent-user-sync-limit-grant-worker"
  log_group_name = aws_cloudwatch_log_group.grant_worker.name
  pattern        = "\"cloud_access.tencent.user_sync_limit\""

  metric_transformation {
    name          = "TencentUserSyncLimit"
    namespace     = "CloudAccessBot/AccessDrift"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "tencent_user_sync_limit_main" {
  name           = "${var.project_name}-tencent-user-sync-limit-main"
  log_group_name = aws_cloudwatch_log_group.main.name
  pattern        = "\"cloud_access.tencent.user_sync_limit\""

  metric_transformation {
    name          = "TencentUserSyncLimit"
    namespace     = "CloudAccessBot/AccessDrift"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "tencent_user_sync_limit_api" {
  name           = "${var.project_name}-tencent-user-sync-limit-api"
  log_group_name = aws_cloudwatch_log_group.api.name
  pattern        = "\"cloud_access.tencent.user_sync_limit\""

  metric_transformation {
    name          = "TencentUserSyncLimit"
    namespace     = "CloudAccessBot/AccessDrift"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "tencent_user_sync_limit" {
  alarm_name          = "${var.project_name}-tencent-user-sync-limit"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.tencent_user_sync_limit_grant_worker.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.tencent_user_sync_limit_grant_worker.metric_transformation[0].namespace

  alarm_description  = "A Tencent grant was refused because the CIC user-sync quota is full. Runbook: docs/runbooks/access-drift.md section 1."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# Section 2: truncated coverage walk (GROW-13). find_covering_grant logs
# grant_coverage.walk_truncated when the walk hits its page cap, so "no later grant covers
# this assignment" is unproven. The revoke, main and api functions can all run the walk.
# Hourly window: a truncation is rare and not urgent per occurrence; the alarm clears when
# no line lands for an hour. Runbook: docs/runbooks/access-drift.md section 5.

resource "aws_cloudwatch_log_metric_filter" "coverage_walk_truncated_revoke" {
  name           = "${var.project_name}-coverage-walk-truncated-revoke"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"grant_coverage.walk_truncated\""

  metric_transformation {
    name          = "CoverageWalkTruncated"
    namespace     = "CloudAccessBot/AccessDrift"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "coverage_walk_truncated_main" {
  name           = "${var.project_name}-coverage-walk-truncated-main"
  log_group_name = aws_cloudwatch_log_group.main.name
  pattern        = "\"grant_coverage.walk_truncated\""

  metric_transformation {
    name          = "CoverageWalkTruncated"
    namespace     = "CloudAccessBot/AccessDrift"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "coverage_walk_truncated_api" {
  name           = "${var.project_name}-coverage-walk-truncated-api"
  log_group_name = aws_cloudwatch_log_group.api.name
  pattern        = "\"grant_coverage.walk_truncated\""

  metric_transformation {
    name          = "CoverageWalkTruncated"
    namespace     = "CloudAccessBot/AccessDrift"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "coverage_walk_truncated" {
  alarm_name          = "${var.project_name}-coverage-walk-truncated"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.coverage_walk_truncated_revoke.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.coverage_walk_truncated_revoke.metric_transformation[0].namespace

  alarm_description  = "A grant-coverage walk hit its page cap, so an expiring assignment could not be proven uncovered. Runbook: docs/runbooks/access-drift.md section 5."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}
