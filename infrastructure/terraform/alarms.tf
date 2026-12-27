locals {
  # Send alarms to the alerts topic and the email / optional Chatbot topic.
  ops_alarm_actions = [aws_sns_topic.alerts.arn, aws_sns_topic.ops_email.arn]
}

# SNS topic -- alarms that use local.ops_alarm_actions publish here. It has no
# subscribers of its own.
resource "aws_sns_topic" "alerts" {
  name = "${var.project_name}-alerts"
}

# Allow CloudWatch to publish to the SNS topic
resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "SNS:Publish"
      Resource  = aws_sns_topic.alerts.arn
    }]
  })
}

# SNS email topic for ops team alerts (AWS Chatbot posts it to the ops channel,
# ops_chatbot.tf)
resource "aws_sns_topic" "ops_email" {
  name = "${var.project_name}-ops-email"
}

# Email subscription for ops alerts. AWS sends a confirmation link to
# this address; the subscription stays "pending confirmation" until clicked.
resource "aws_sns_topic_subscription" "ops_email" {
  topic_arn = aws_sns_topic.ops_email.arn
  protocol  = "email"
  endpoint  = var.ops_email
}

# --- CloudWatch Alarms for monitored failure surfaces ---

resource "aws_cloudwatch_log_metric_filter" "main_submission_delivery_lease_retry" {
  name           = "${var.project_name}-main-submission-delivery-lease-retry"
  log_group_name = aws_cloudwatch_log_group.main.name
  pattern        = "%^\\[ERROR\\] SubmissionDeliveryInProgress: %"

  metric_transformation {
    name          = "SubmissionDeliveryLeaseRetry"
    namespace     = "CloudAccessBot/Main"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "main_lambda_errors" {
  alarm_name          = "${var.project_name}-main-lambda-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  alarm_description   = "${var.main_lambda_function_name}: Lambda errors, except the deliberate SubmissionDeliveryInProgress lease retry on async deliver_submission invocations."
  alarm_actions       = local.ops_alarm_actions

  metric_query {
    id          = "errors"
    return_data = false
    metric {
      metric_name = "Errors"
      namespace   = "AWS/Lambda"
      period      = 300
      stat        = "Sum"
      dimensions = {
        FunctionName = var.main_lambda_function_name
      }
    }
  }

  metric_query {
    id          = "lease_retries"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.main_submission_delivery_lease_retry.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.main_submission_delivery_lease_retry.metric_transformation[0].namespace
      period      = 300
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "unexpected_errors"
    expression  = "FILL(errors, 0) - FILL(lease_retries, 0)"
    label       = "Errors excluding the submission-delivery lease retry"
    return_data = true
  }
}

resource "aws_cloudwatch_metric_alarm" "revoke_lambda_errors" {
  alarm_name          = "${var.project_name}-revoke-lambda-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "${var.project_name}-revoke"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    FunctionName = "${var.project_name}-revoke"
  }
}

# Issue #46. A scheduled expiry whose provider delete was DECLINED or RAISED.
# src/app_revoke.py returns normally on that branch, so revoke_lambda_errors
# above never counts it. The opt-in retry lane can retry unresolved failures;
# this filter counts the _alert_expiry_delete_failed event logged before its
# best-effort Slack post, so the page does not depend on Slack. The token is
# asserted against the module by tests/terraform/test_revoke_expiry_failure_alarm.py.
#
# ops_email only: it is the human topic AWS Chatbot posts to the ops channel
# (ops_chatbot.tf). The alerts topic's alarms now also publish to ops_email
# (local.ops_alarm_actions), so this alarm needs no alerts-topic copy.
# No ok_actions here. Recovery is announced only by the alarms that opt in
# (pinned exactly by tests/terraform/test_alarm_signal_tuning.py).
resource "aws_cloudwatch_log_metric_filter" "revoke_expiry_delete_failed" {
  name           = "${var.project_name}-revoke-expiry-delete-failed"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"cloud_access.revoke.expiry_delete_failed\""

  metric_transformation {
    name      = "RevokeExpiryDeleteFailed"
    namespace = "CloudAccessBot/Revoke"
    value     = "1"
    # Emitting 0 on non-matching events keeps the alarm out of
    # INSUFFICIENT_DATA, which on a dashboard looks identical to healthy.
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "revoke_expiry_delete_failed" {
  alarm_name          = "${var.project_name}-revoke-expiry-delete-failed"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 60
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.revoke_expiry_delete_failed.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.revoke_expiry_delete_failed.metric_transformation[0].namespace

  alarm_description  = "A scheduled expiry could not remove cloud access; it may be live past its approved expiry. Any automatic retries (revoke.expiry_retry) are already exhausted or could not be scheduled. The admin DM names the request."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_log_metric_filter" "sync_account_count_high" {
  name           = "${var.project_name}-sync-account-count-high"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"sync.account_count_high\""

  metric_transformation {
    name          = "SyncAccountCountHigh"
    namespace     = "CloudAccessBot/Sync"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "sync_account_count_high" {
  alarm_name          = "${var.project_name}-sync-account-count-high"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.sync_account_count_high.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.sync_account_count_high.metric_transformation[0].namespace

  alarm_description  = "A provider reached 300 accounts (3 pages of 100); the Slack account picker starts losing accounts past this point. Plan the account-search projection before more accounts are added."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# src/services/sync.py logs ERROR "Role catalog sync failed" when the Tencent/Alicloud
# role catalog stage fails, and "Role catalog alert not delivered" when the ops Slack
# post for a removed role fails. Either one means catalogs were left as they were, or a
# removal went unannounced. Without this alarm a stuck stage is only noticed when the
# picker heartbeat alarm fires, about 13 hours later.
# The sync runs every 6 hours. With a 3600 s period and treat_missing_data =
# "notBreaching" the alarm returns to OK about an hour after a failing sync and goes
# back to ALARM, emailing ops_email again, on each later sync that fails.
resource "aws_cloudwatch_log_metric_filter" "sync_role_catalog_problem" {
  name           = "${var.project_name}-sync-role-catalog-problem"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "?\"Role catalog sync failed\" ?\"Role catalog alert not delivered\""

  metric_transformation {
    name          = "SyncRoleCatalogProblem"
    namespace     = "CloudAccessBot/Sync"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "sync_role_catalog_problem" {
  alarm_name          = "${var.project_name}-sync-role-catalog-problem"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.sync_role_catalog_problem.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.sync_role_catalog_problem.metric_transformation[0].namespace

  alarm_description  = "The Tencent/Alicloud role catalog sync failed, or its removed-role ops alert was not delivered. Catalogs are left as they were (accounts may be missing roles or a removal went unannounced). Check the revoke log for 'Role catalog' lines; kill switch: make kill FLAG=sync.provider_role_catalogs."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "main_lambda_duration" {
  alarm_name          = "${var.project_name}-main-lambda-duration"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  extended_statistic  = "p95"
  metric_name         = "Duration"
  namespace           = "AWS/Lambda"
  period              = 300
  threshold           = 25000
  alarm_description   = var.main_lambda_function_name
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    FunctionName = var.main_lambda_function_name
  }
}

# Per-table: AWS/DynamoDB ThrottledRequests is published per-TableName, so a
# dimensionless alarm matches no metric stream. Covers the tables whose
# throttling has a security consequence (grant ledger, config posture,
# credentials) -- and the OAuth tables, which anonymous endpoints write.
resource "aws_cloudwatch_metric_alarm" "dynamodb_throttles" {
  for_each = {
    access_requests = aws_dynamodb_table.access_requests.name
    accounts        = aws_dynamodb_table.accounts.name
    config          = aws_dynamodb_table.config.name
    api_keys        = aws_dynamodb_table.api_keys.name
    oauth_clients   = aws_dynamodb_table.oauth_clients.name
    oauth_flows     = aws_dynamodb_table.oauth_flows.name
    oauth_tokens    = aws_dynamodb_table.oauth_tokens.name
  }

  alarm_name          = "${var.project_name}-dynamodb-throttles-${each.key}"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ThrottledRequests"
  namespace           = "AWS/DynamoDB"
  period              = 300
  statistic           = "Sum"
  threshold           = 5
  alarm_description   = "DynamoDB throttling on ${each.value}"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    TableName = each.value
  }
}

resource "aws_cloudwatch_metric_alarm" "apigw_5xx" {
  alarm_name          = "${var.project_name}-apigw-5xx"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "5XXError"
  namespace           = "AWS/ApiGateway"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "API Gateway 5XX errors"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    ApiName = "${var.project_name}-api"
  }
}

resource "aws_cloudwatch_metric_alarm" "api_lambda_errors" {
  alarm_name          = "${var.project_name}-api-lambda-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "${var.project_name}-api"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    FunctionName = "${var.project_name}-api"
  }
}

# HTTP APIs emit "5xx" (lowercase) with the ApiId dimension — NOT the REST API's
# "5XXError"/ApiName pair used by aws_cloudwatch_metric_alarm.apigw_5xx above.
# Copying that alarm's shape here would produce an alarm that never fires.
resource "aws_cloudwatch_metric_alarm" "api_v1_5xx" {
  alarm_name          = "${var.project_name}-api-v1-5xx"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "5xx"
  namespace           = "AWS/ApiGateway"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "Cloud access v1 HTTP API 5xx errors"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    ApiId = aws_apigatewayv2_api.api_v1.id
  }
}


# Something is probing the Slack ingress hard enough for WAF to block it.
# Coupling to note: the WebACL dimension below uses
# aws_wafv2_web_acl.slack_ingress.name, which today equals waf.tf's top-level
# visibility_config.metric_name ("${var.project_name}-slack-ingress") --
# CloudWatch publishes WAFV2 metrics keyed by that visibility_config name, not
# the resource's `name` attribute per se. They happen to be identical strings
# today; editing one without the other (e.g. renaming the ACL but not its
# visibility_config, or vice versa) silently re-inerts this alarm.
resource "aws_cloudwatch_metric_alarm" "waf_blocked_requests" {
  alarm_name          = "${var.project_name}-waf-blocked-requests"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "BlockedRequests"
  namespace           = "AWS/WAFV2"
  period              = 300
  statistic           = "Sum"
  threshold           = 100
  alarm_description   = "WAF is blocking a burst of requests on the Slack ingress"
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    WebACL = aws_wafv2_web_acl.slack_ingress.name
    Region = var.aws_region
    Rule   = "ALL"
  }
}

resource "aws_cloudwatch_metric_alarm" "api_v1_4xx" {
  alarm_name          = "${var.project_name}-api-v1-4xx"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "4xx"
  namespace           = "AWS/ApiGateway"
  period              = 900
  statistic           = "Sum"
  threshold           = 300
  alarm_description   = "Sustained 4xx burst on the v1 HTTP API (credential stuffing / throttling) -- routine scanner 404s are below this bar by design"
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    ApiId = aws_apigatewayv2_api.api_v1.id
  }
}

# Forged-signature floods on the Slack ingress surface as Bolt 401s -> 4XXError.
resource "aws_cloudwatch_metric_alarm" "apigw_rest_4xx" {
  alarm_name          = "${var.project_name}-apigw-rest-4xx"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "4XXError"
  namespace           = "AWS/ApiGateway"
  period              = 300
  statistic           = "Sum"
  threshold           = 50
  alarm_description   = "4xx burst on the Slack ingress (forged signatures / scanning / throttling)"
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    ApiName = "${var.project_name}-api"
  }
}

# Meaningful once Task 8's reservations exist: a throttled revoke is either an
# attack in progress or an under-provisioned reservation -- both are pages.
resource "aws_cloudwatch_metric_alarm" "revoke_throttles" {
  alarm_name          = "${var.project_name}-revoke-throttles"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Throttles"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "The revoke worker is being throttled -- expired grants may be outliving their TTL"
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = "${var.project_name}-revoke"
  }
}

# Mirrors revoke_throttles above exactly, scoped to the api Lambda instead.
# Reservation throttling on this function surfaces to callers as an HTTP 5xx
# (API Gateway integration failure), NOT a 429 -- the gateway-level throttle
# alarms (api_v1_4xx / apigw_rest_4xx) never see it. This alarm is the only
# direct signal that the api Lambda's reserved_concurrent_executions (Task 8,
# resized to 35 above) is the thing actually rejecting requests.
resource "aws_cloudwatch_metric_alarm" "api_lambda_throttles" {
  alarm_name          = "${var.project_name}-api-lambda-throttles"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Throttles"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "The api Lambda is being throttled -- reservation throttling surfaces to callers as 5xx, not 429"
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = "${var.project_name}-api"
  }
}

resource "aws_cloudwatch_metric_alarm" "slack_boundary_pc_spillover" {
  alarm_name          = "${var.project_name}-slack-boundary-pc-spillover"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "ProvisionedConcurrencySpilloverInvocations"
  namespace           = "AWS/Lambda"
  period              = 3600
  statistic           = "Sum"
  threshold           = 30
  alarm_description   = "The trusted Slack boundary's Provisioned Concurrency pool is being exhausted -- spillover invocations are served on-demand and cold"
  alarm_actions       = local.ops_alarm_actions
  ok_actions          = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.slack_boundary.function_name
    Resource     = "${aws_lambda_function.slack_boundary.function_name}:${aws_lambda_alias.slack_boundary_live.name}"
  }
}

resource "aws_cloudwatch_metric_alarm" "slack_ingress_latency" {
  alarm_name          = "${var.project_name}-slack-ingress-latency"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Latency"
  namespace           = "AWS/ApiGateway"
  period              = 300
  statistic           = "Maximum"
  threshold           = 3000
  alarm_description   = "At least one Slack ingress request took >= 3 s (3000 ms), so Slack's 3 s ack window was missed and the user's click or command may have failed. Usual cause: a burst of Re-request clicks exhausting the boundary's Provisioned Concurrency."
  alarm_actions       = local.ops_alarm_actions
  ok_actions          = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    ApiName = aws_api_gateway_rest_api.main.name
    Stage   = aws_api_gateway_stage.prod.stage_name
  }
}

# Same shape and the same 30/h threshold as slack_boundary_pc_spillover above
# (without its ok_actions). One user clicking Re-request on 4-7 expired grants in seconds fans out
# (~3 main executions per click: sync ack plus async submission_delivery and
# grant_reconciliation self-invokes) past PC=2, producing 5-12 spillover/h with
# no user impact (acks 1.4-1.8 s even cold). 30/h clears every observed burst
# and still pages on a sustained shortfall. Dimensioned on the function and its
# `live` alias, the same way the boundary alarm is.
resource "aws_cloudwatch_metric_alarm" "main_pc_spillover" {
  alarm_name          = "${var.project_name}-main-pc-spillover"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "ProvisionedConcurrencySpilloverInvocations"
  namespace           = "AWS/Lambda"
  period              = 3600
  statistic           = "Sum"
  threshold           = 30
  alarm_description   = "Main spilled >= 30 invocations past its Provisioned Concurrency (PC=2) in an hour, i.e. sustained, not a burst. Usual cause: one user's Slack Re-request clicks on many expired grants fan out into async delivery and reconcile self-invokes (small bursts are expected and do not page). Before raising PC, check main p95/errors and Slack ack latency (slack-boundary p95 should stay under 3 s)."
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.main.function_name
    Resource     = "${aws_lambda_function.main.function_name}:${aws_lambda_alias.main_live.name}"
  }
}

resource "aws_cloudwatch_metric_alarm" "api_pc_spillover" {
  alarm_name          = "${var.project_name}-api-pc-spillover"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "ProvisionedConcurrencySpilloverInvocations"
  namespace           = "AWS/Lambda"
  period              = 3600
  statistic           = "Sum"
  threshold           = 10
  alarm_description   = "The api Lambda's Provisioned Concurrency pool is exhausted -- spillover web requests run on-demand and cold (on-demand init ~3.3 s). Correlates with fresh console loads (GET /v1/me)."
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.api.function_name
    Resource     = "${aws_lambda_function.api.function_name}:${aws_lambda_alias.api_live.name}"
  }
}

# --- F3 account-search projection (spec section 9) --------------------------
# Filters are unconditional, like the others in this file: while the flag is
# off nothing emits these lines, so every metric reads 0. Only the fallback-share
# and heartbeat alarms are gated (below). Log tokens are asserted against the
# real lines by tests/terraform/test_picker_projection_alarms.py.

# Writer outcomes, one filter per provider. Metric names are distinct because a
# metric filter's dimensions need a structured pattern.
resource "aws_cloudwatch_log_metric_filter" "picker_projection_written_aws" {
  name           = "${var.project_name}-picker-projection-written-aws"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"picker_projection_publish provider=aws outcome=written\""

  metric_transformation {
    name          = "PickerProjectionWrittenAws"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "picker_projection_written_tencent" {
  name           = "${var.project_name}-picker-projection-written-tencent"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"picker_projection_publish provider=tencent outcome=written\""

  metric_transformation {
    name          = "PickerProjectionWrittenTencent"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "picker_projection_written_alicloud" {
  name           = "${var.project_name}-picker-projection-written-alicloud"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"picker_projection_publish provider=alicloud outcome=written\""

  metric_transformation {
    name          = "PickerProjectionWrittenAlicloud"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "picker_projection_written_aws_gov" {
  name           = "${var.project_name}-picker-projection-written-aws-gov"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"picker_projection_publish provider=aws-gov outcome=written\""

  metric_transformation {
    name          = "PickerProjectionWrittenAwsGov"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

# Every refusal, tombstone, publish error, and a hook that raises before the
# publisher logs (picker_projection hook failed). This is a pure OR with no
# required term. CloudWatch ignores ? terms when they are combined with other
# terms (CloudWatch Logs filter-pattern docs), so a required term would silently
# disable the OR. Confirmed by those docs and by `aws logs test-metric-filter` on
# the real publish, hook and reader lines. The trailing space in "outcome=error "
# keeps that term exact. The reader's fallback_error and the picker_projection_error
# line (no outcome= token) do not match.
resource "aws_cloudwatch_log_metric_filter" "picker_projection_refused" {
  name           = "${var.project_name}-picker-projection-refused"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "?\"outcome=refused_\" ?\"outcome=tombstoned_oversize\" ?\"outcome=error \" ?\"picker_projection hook failed\""

  metric_transformation {
    name          = "PickerProjectionRefused"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "picker_projection_size_high" {
  name           = "${var.project_name}-picker-projection-size-high"
  log_group_name = aws_cloudwatch_log_group.revoke.name
  pattern        = "\"picker_projection_size_high\""

  metric_transformation {
    name          = "PickerProjectionSizeHigh"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

# Reader outcomes on the main log group. The denominator of the fallback share
# is hits + fallbacks: a request that runs out of budget logs only
# picker_budget_exhausted, so it is in neither count.
resource "aws_cloudwatch_log_metric_filter" "picker_projection_hit" {
  name           = "${var.project_name}-picker-projection-hit"
  log_group_name = aws_cloudwatch_log_group.main.name
  pattern        = "\"picker_projection provider=\" \"outcome=hit\""

  metric_transformation {
    name          = "PickerProjectionHit"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "picker_projection_fallback" {
  name           = "${var.project_name}-picker-projection-fallback"
  log_group_name = aws_cloudwatch_log_group.main.name
  pattern        = "\"picker_projection provider=\" \"outcome=fallback_\""

  metric_transformation {
    name          = "PickerProjectionFallback"
    namespace     = "CloudAccessBot/PickerProjection"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "picker_projection_refused" {
  alarm_name          = "${var.project_name}-picker-projection-refused"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.picker_projection_refused.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.picker_projection_refused.metric_transformation[0].namespace

  alarm_description  = "The account-picker projection publish was refused, tombstoned as oversize, or errored for a provider. The Slack picker keeps serving the previous projection or falls back to the live scan; check the picker_projection_publish lines for the provider and outcome."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "picker_projection_size_high" {
  alarm_name          = "${var.project_name}-picker-projection-size-high"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 3600
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.picker_projection_size_high.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.picker_projection_size_high.metric_transformation[0].namespace

  alarm_description  = "A picker projection item is above 240 KB. The oversize limit is 300 KB; the size escape hatch (gzip, then shards) is in the account-picker projection runbook."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# Fallback share: the reader served from the scan instead of the projection for
# more than 5% of picker requests in the hour. Gated on the flag: with it off the
# reader logs nothing, so the share has no meaning. notBreaching: zero traffic
# (0/0) does not alarm.
resource "aws_cloudwatch_metric_alarm" "picker_projection_fallback_share" {
  count = var.flag_slack_account_search_projection ? 1 : 0

  alarm_name          = "${var.project_name}-picker-projection-fallback-share"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 5
  treat_missing_data  = "notBreaching"

  alarm_description = "More than 5% of account-picker requests in the hour fell back from the projection to the live scan. Check picker_projection outcome=fallback_* lines by outcome; fallback_absent after a sync means the projection did not publish."
  alarm_actions     = [aws_sns_topic.ops_email.arn]

  metric_query {
    id          = "hit"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.picker_projection_hit.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.picker_projection_hit.metric_transformation[0].namespace
      period      = 3600
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "fb"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.picker_projection_fallback.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.picker_projection_fallback.metric_transformation[0].namespace
      period      = 3600
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "share"
    expression  = "100 * FILL(fb, 0) / (FILL(hit, 0) + FILL(fb, 0))"
    label       = "Picker projection fallback share (%)"
    return_data = true
  }
}

# Heartbeat, one per provider: no `written` publish for 13 consecutive hours.
#
# The publish metric is SPARSE (one datapoint per 6-hour sync), so a plain
# period with treat_missing_data = "breaching" cannot guarantee a 13-hour
# trigger: CloudWatch carries older datapoints forward and the missing-data
# setting applies only when there is no data at all. FILL(m1, 0) turns each
# empty hour into a zero, so 13 consecutive zero hours alarm (spec section 9).
#
# Gated three ways: the flag, the provider's own flag for aws-gov (the sync
# publishes aws-gov only while that flag is on), and the staged-activation switch,
# which is set only after the first written line is observed (variables.tf).
resource "aws_cloudwatch_metric_alarm" "picker_projection_heartbeat_aws" {
  count = var.flag_slack_account_search_projection && var.picker_projection_heartbeat_alarm ? 1 : 0

  alarm_name          = "${var.project_name}-picker-projection-heartbeat-aws"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 13
  datapoints_to_alarm = 13
  threshold           = 1
  treat_missing_data  = "breaching"

  alarm_description = "No picker projection was published for aws in 13 hours (two missed 6-hourly syncs plus an hour). The account picker is serving a stale or absent projection for aws."
  alarm_actions     = [aws_sns_topic.ops_email.arn]

  metric_query {
    id          = "m1"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.picker_projection_written_aws.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.picker_projection_written_aws.metric_transformation[0].namespace
      period      = 3600
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "e1"
    expression  = "FILL(m1, 0)"
    label       = "Picker projection written (zero-filled)"
    return_data = true
  }
}

resource "aws_cloudwatch_metric_alarm" "picker_projection_heartbeat_tencent" {
  count = var.flag_slack_account_search_projection && var.picker_projection_heartbeat_alarm ? 1 : 0

  alarm_name          = "${var.project_name}-picker-projection-heartbeat-tencent"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 13
  datapoints_to_alarm = 13
  threshold           = 1
  treat_missing_data  = "breaching"

  alarm_description = "No picker projection was published for tencent in 13 hours (two missed 6-hourly syncs plus an hour). The account picker is serving a stale or absent projection for tencent."
  alarm_actions     = [aws_sns_topic.ops_email.arn]

  metric_query {
    id          = "m1"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.picker_projection_written_tencent.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.picker_projection_written_tencent.metric_transformation[0].namespace
      period      = 3600
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "e1"
    expression  = "FILL(m1, 0)"
    label       = "Picker projection written (zero-filled)"
    return_data = true
  }
}

resource "aws_cloudwatch_metric_alarm" "picker_projection_heartbeat_alicloud" {
  count = var.flag_slack_account_search_projection && var.picker_projection_heartbeat_alarm ? 1 : 0

  alarm_name          = "${var.project_name}-picker-projection-heartbeat-alicloud"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 13
  datapoints_to_alarm = 13
  threshold           = 1
  treat_missing_data  = "breaching"

  alarm_description = "No picker projection was published for alicloud in 13 hours (two missed 6-hourly syncs plus an hour). The account picker is serving a stale or absent projection for alicloud."
  alarm_actions     = [aws_sns_topic.ops_email.arn]

  metric_query {
    id          = "m1"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.picker_projection_written_alicloud.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.picker_projection_written_alicloud.metric_transformation[0].namespace
      period      = 3600
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "e1"
    expression  = "FILL(m1, 0)"
    label       = "Picker projection written (zero-filled)"
    return_data = true
  }
}

resource "aws_cloudwatch_metric_alarm" "picker_projection_heartbeat_aws_gov" {
  count = var.flag_slack_account_search_projection && var.picker_projection_heartbeat_alarm && var.flag_provider_aws_gov ? 1 : 0

  alarm_name          = "${var.project_name}-picker-projection-heartbeat-aws-gov"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 13
  datapoints_to_alarm = 13
  threshold           = 1
  treat_missing_data  = "breaching"

  alarm_description = "No picker projection was published for the GovCloud provider in 13 hours (two missed 6-hourly syncs plus an hour). The account picker is serving a stale or absent projection for that provider."
  alarm_actions     = [aws_sns_topic.ops_email.arn]

  metric_query {
    id          = "m1"
    return_data = false
    metric {
      metric_name = aws_cloudwatch_log_metric_filter.picker_projection_written_aws_gov.metric_transformation[0].name
      namespace   = aws_cloudwatch_log_metric_filter.picker_projection_written_aws_gov.metric_transformation[0].namespace
      period      = 3600
      stat        = "Sum"
    }
  }

  metric_query {
    id          = "e1"
    expression  = "FILL(m1, 0)"
    label       = "Picker projection written (zero-filled)"
    return_data = true
  }
}
