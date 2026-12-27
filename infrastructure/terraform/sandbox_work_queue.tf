# The AWS sandbox lease lane's work queue (Plan 2, Task 1b; spec G1/G2/H1).
#
# Every sandbox operation that reads ISB and then changes a lease, or that deletes, creates or retires
# Identity Center access on a pool account, runs ONLY as a message on this one SQS FIFO queue, consumed by
# the revoke Lambda's `live` alias with batch_size 1. SQS FIFO will not deliver a group's next message
# while an earlier one is in flight (group = account#<id>, or lease#<id> before an account is known;
# src/core/sandbox/work.py), so one account has one writer at a time.
#
# SHIPS DARK. The queue, its DLQ, the alarm, the IAM and the producers' env exist at once, but the
# queue-to-Lambda mapping is count-gated on var.sandbox_work_queue_enabled (default false). While it is
# off, every producer keeps Plan 1's inline path (src/core/sandbox/work.py raises QueueDisabled and the
# caller falls back). A SECOND release flips the variable (Plan 1 release lessons, docs PR #95: never ship
# an event source mapping in the same apply as the code that handles it).
#
# Every IAM grant here is its OWN aws_iam_role_policy resource and never a widened statement in an
# existing policy: scripts/plan_policy.py compares whole statements, so editing one in place counts as
# removing it and blocks any deploy that moves image_digest
# (tests/terraform/test_sandbox_work_queue_terraform.py runs the real policy on a before/after fixture).

variable "sandbox_work_queue_enabled" {
  description = "Mounts the sandbox work queue on the revoke function's live alias (event source mapping) and tells every producer to enqueue instead of running sandbox work inline. Default false: the queue exists but is dark. Flip it in a SECOND release, never in the same apply that ships the code that handles the queue. Turning it back off deletes the mapping, which is a contract change: ship that as its own infrastructure-only release."
  type        = bool
  default     = false
}

resource "aws_sqs_queue" "sandbox_work_dlq" {
  name                        = "cloud-access-bot-sandbox-work-dlq.fifo"
  fifo_queue                  = true
  content_based_deduplication = false
  message_retention_seconds   = 1209600
  sqs_managed_sse_enabled     = true
}

# VISIBILITY TIMEOUT = 6 x THE REVOKE FUNCTION'S HARD TIMEOUT (300 s in lambda.tf). That ratio is what makes
# the single-writer property real (spec G2): the in-flight message of a group becomes visible again only
# after this timeout, and Lambda terminates an invocation at ITS timeout, so by the time any other
# invocation can work on the group the previous one has stopped running and nothing superseded can resume.
# tests/terraform/test_sandbox_work_queue_terraform.py derives the bound from the real revoke timeout:
# raising that timeout without raising this one fails CI.
#
# content_based_deduplication = false: producers supply MessageDeduplicationId
# (sha256(group + action + payload + 5-minute bucket)); a body-hash default would also collapse work that
# is legitimately identical but separate.
resource "aws_sqs_queue" "sandbox_work" {
  name                        = "cloud-access-bot-sandbox-work.fifo"
  fifo_queue                  = true
  content_based_deduplication = false
  visibility_timeout_seconds  = 1800
  message_retention_seconds   = 1209600
  sqs_managed_sse_enabled     = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.sandbox_work_dlq.arn
    maxReceiveCount     = 5
  })
}

# One dead-lettered message is sandbox work that did not run (a lease stuck mid-lifecycle, a pool account
# whose cleanup did not happen). Same shape as github_grant_dlq_depth: threshold 0 pages on ONE message, and
# notBreaching because an empty DLQ emits no datapoints and "missing" would sit in INSUFFICIENT_DATA, which
# on a dashboard looks identical to healthy.
resource "aws_cloudwatch_metric_alarm" "sandbox_work_dlq_depth" {
  alarm_name          = "${var.project_name}-sandbox-work-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_description   = "A sandbox lease work message was dead-lettered: a lease or a pool account may be stuck mid-lifecycle"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.sandbox_work_dlq.name
  }
}

# THE DARK PART. count = 0 until var.sandbox_work_queue_enabled is flipped in its own release.
#
# batch_size 1 + ReportBatchItemFailures: one message per invocation, so one slow lease cannot hold the
# visibility window of nine others, and a message the handler acknowledged (including a non-transient
# failure it has already alerted on) is not redriven.
#
# maximum_concurrency caps how many invocations the queue can drive. revoke_live shares the function's
# reserved concurrency of 10 with the scheduled revokes, account sync and the readiness hook ("revocation can
# never be starved by public traffic"), so the queue may take at most three of those ten. FIFO already
# serialises within a group; this bounds how many groups run at once.
resource "aws_lambda_event_source_mapping" "sandbox_work" {
  count = var.sandbox_work_queue_enabled ? 1 : 0

  event_source_arn = aws_sqs_queue.sandbox_work.arn
  function_name    = aws_lambda_alias.revoke_live.arn
  batch_size       = 1

  function_response_types = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = 3
  }
}

# --- IAM: producers (send) --------------------------------------------------
#
# Who enqueues, by call site (task report): revoke runs the schedule dispatcher, the event consumer and the
# scheduled/pool-row revoke surface; main and api run core.approvals.finalize_approval (the post-assign
# recheck) and core.grants.revoke. NOT the slack boundary: it serves only GitHub JIT in-process and forwards
# every other Slack and web request to main/api, and its own MANIFEST records that it never performs grant or
# revoke execution (import-reachable, not call-time reachable). grant_worker and agent_vend reach none of
# these. A function that later turns out to enqueue gets a new policy resource, not a widened statement.
#
# Resource is the queue ARN by reference: no constructed string, no wildcard, nothing for the DLQ.

resource "aws_iam_role_policy" "revoke_sandbox_work_send" {
  name = "${var.project_name}-revoke-sandbox-work-send-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.sandbox_work.arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "api_sandbox_work_send" {
  name = "${var.project_name}-api-sandbox-work-send-policy"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.sandbox_work.arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "lambda_exec_sandbox_work_send" {
  name = "${var.project_name}-lambda-sandbox-work-send-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.sandbox_work.arn
      },
    ]
  })
}

# --- IAM: the consumer (receive) --------------------------------------------
#
# NOT count-gated, unlike the mapping: AWS checks the function role's receive permission when the mapping is
# created, so the grant must already exist when the flip release lands.
resource "aws_iam_role_policy" "revoke_sandbox_work_consume" {
  name = "${var.project_name}-revoke-sandbox-work-consume-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.sandbox_work.arn
      },
    ]
  })
}
