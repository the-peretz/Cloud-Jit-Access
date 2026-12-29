# ---------------------------------------------------------------------------
# GROW-0: A FAILURE DESTINATION FOR THE REVOKE FUNCTION'S ASYNC INVOKES.
# ---------------------------------------------------------------------------
#
# Every scheduled expiry, expiry retry, the sweep, account sync, SCIM
# de-provision, the idle check and the drift reports reach the revoke function
# as an ASYNC (Event) invoke. One that exhausts Lambda's own retries is
# otherwise silent: nothing reads its return value and nothing pages. This
# queue plus alarm makes that failure visible. Modelled on github_jit.tf's
# github_authority destination.
#
# OBSERVABILITY ONLY. Retry count and event age pin today's Lambda defaults
# (2 retries, 6 h), so behaviour is unchanged. Additive: removing any of it
# later is a contract-only release.
resource "aws_sqs_queue" "revoke_async_failures" {
  name                      = "${var.project_name}-revoke-async-failures"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

# The role must hold sqs:SendMessage on the destination before the config is
# created, or the API returns InvalidParameterValueException (hence the
# depends_on below).
resource "aws_iam_role_policy" "revoke_async_failure_destination" {
  name = "${var.project_name}-revoke-async-failure-destination"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = [aws_sqs_queue.revoke_async_failures.arn]
      }
    ]
  })
}

# QUALIFIER = THE `live` ALIAS, NOT $LATEST AND NOT UNQUALIFIED.
#
# An event-invoke config applies only to invokes through its own qualifier.
# Every async invoker targets `live`: schedules use REVOKE_LAMBDA_ARN =
# aws_lambda_alias.revoke_live.arn, SCIM de-provision and account sync use
# Qualifier="live", and static schedules use the alias ARN. Unqualified
# invocations bypass this destination. Check existing schedules before rollout.
# The configuration follows the alias across CodeDeploy version changes.
resource "aws_lambda_function_event_invoke_config" "revoke_live" {
  function_name = aws_lambda_function.revoke.function_name
  qualifier     = aws_lambda_alias.revoke_live.name

  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 21600

  destination_config {
    on_failure {
      destination = aws_sqs_queue.revoke_async_failures.arn
    }
  }

  depends_on = [aws_iam_role_policy.revoke_async_failure_destination]
}

resource "aws_cloudwatch_metric_alarm" "revoke_async_failures_depth" {
  alarm_name          = "${var.project_name}-revoke-async-failures-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_description   = "An async invoke of the revoke function failed after its retries. The queue catches EVERY async action on the function: scheduled expiries, retries, the sweep, account sync, SCIM de-provision, the idle check and the drift reports. Messages carry the request payload, including user_email. Read them with aws sqs receive-message and act on each: nothing else retries these today, so for an expiry message find the request and revoke it from the console, and a SCIM de-provision must be re-run by hand (the sweep covers expiries only once revoke.expiry_sweep and revoke.expiry_sweep_auto_revoke are enabled). Delete each handled message with aws sqs delete-message; purge only as a last resort after every message is recorded. The alarm returns to OK only when the queue is empty. See docs/runbooks/expiry-backstop.md."
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.revoke_async_failures.name
  }
}
