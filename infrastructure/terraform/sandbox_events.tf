# The AWS sandbox lease lane's ISB event queue (Plan 2, Task 6; spec R10 and R12).
#
# ISB publishes lease and account events on its own EventBridge bus in the HUB account. A rule there delivers
# them to this queue (sender side: docs/runbooks/aws-sandbox-isb.md, owned by whoever deploys ISB). The revoke
# Lambda's `live` alias consumes it (src/core/sandbox/events.py). Events are TRIGGERS ONLY: the consumer reads
# identifiers from one, enqueues `converge_lease` on the sandbox work queue, and decides nothing from the rest of
# it. A lost, duplicated or reordered event is repaired by the 15-minute convergence pass, which re-reads ISB.
#
# A STANDARD queue, not FIFO. (An EventBridge SQS target CAN set a message group id for a FIFO queue, so that is
# not the reason.) Events are triggers only: neither ordering nor exactly-once matters, because `converge_lease`
# re-reads ISB when it runs, and a fixed group id would serialise every event behind one another. The work queue
# the consumer feeds is the FIFO one, and it serialises per lease or account.
#
# SHIPS DARK, behind two independent switches (Plan 1 release lessons, docs PR #95):
#
#   var.isb_event_rule_arn     default empty  -> the queue POLICY. While it is empty nothing can write to the
#                                                queue at all. Set it only once the sender-side rule exists.
#   var.sandbox_events_enabled default false  -> the event source MAPPING on revoke_live. A SECOND release flips
#                                                it, never the apply that ships the consumer code.
#
# Every IAM grant is its OWN aws_iam_role_policy resource and never a widened statement in an existing policy:
# scripts/plan_policy.py compares whole statements, so editing one in place counts as removing it. Nothing here
# is named like the work queue: tests/terraform/test_sandbox_work_queue_terraform.py finds "its" policies by the
# substrings `aws_sqs_queue.sandbox_work` and `sandbox-work` and asserts exactly four of them.

variable "isb_event_rule_arn" {
  description = "ARN of the EventBridge rule that delivers ISB events to the sandbox events queue: the rule on the ISB hub account's event bus, or, under the V5 fallback (hub bus forwards to this account's default bus), the bot-side rule that targets the queue. Empty (the default) creates no queue policy, so nothing can write to the queue. The policy admits events.amazonaws.com only when aws:SourceArn equals this value."
  type        = string
  default     = ""
  validation {
    condition     = can(regex("^$|^arn:aws:events:[a-z0-9-]+:[0-9]{12}:rule/[A-Za-z0-9._/-]+$", var.isb_event_rule_arn))
    error_message = "isb_event_rule_arn must be empty or the ARN of an EventBridge rule (arn:aws:events:<region>:<account>:rule/...)."
  }
}

variable "sandbox_events_enabled" {
  description = "Mounts the ISB events queue on the revoke function's live alias (event source mapping). Default false: the queue exists but nothing consumes it. Flip it in a SECOND release, never in the same apply that ships the consumer code, and only once the work queue is on: an event's only job is to enqueue lease convergence, which refuses while the work queue is off. Turning it back off deletes the mapping, which is a contract change: ship that as its own infrastructure-only release."
  type        = bool
  default     = false
}

resource "aws_sqs_queue" "sandbox_events_dlq" {
  name                      = "cloud-access-bot-sandbox-isb-events-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

# VISIBILITY TIMEOUT = 6 x THE REVOKE FUNCTION'S HARD TIMEOUT (300 s in lambda.tf): AWS's guidance for an
# SQS-triggered Lambda, so a delivery being retried inside the function never becomes visible to a second
# consumer. tests/terraform/test_sandbox_events_terraform.py derives the bound from the real revoke timeout.
#
# maxReceiveCount = 5: an event that cannot be consumed (a malformed body, an unreadable hub-account config, an
# enqueue that keeps failing) reaches the DLQ, where the alarm below pages a human, rather than retrying forever.
resource "aws_sqs_queue" "sandbox_events" {
  name                       = "cloud-access-bot-sandbox-isb-events"
  visibility_timeout_seconds = 1800
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.sandbox_events_dlq.arn
    maxReceiveCount     = 5
  })
}

# One dead-lettered event is an ISB lease or account change the bot was not told about. The 15-minute
# convergence pass still repairs lease state, but a malformed event or a hub-account misconfiguration is a
# defect a human must see. Same shape as github_grant_dlq_depth: threshold 0 pages on ONE message, and
# notBreaching because an empty DLQ emits no datapoints.
resource "aws_cloudwatch_metric_alarm" "sandbox_events_dlq_depth" {
  alarm_name          = "${var.project_name}-sandbox-events-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_description   = "An ISB sandbox event was dead-lettered: a malformed event, an unreadable hub account setting, or a failing enqueue"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.sandbox_events_dlq.name
  }
}

# THE DARK SENDER GATE. count = 0 until var.isb_event_rule_arn is set.
#
# events.amazonaws.com is a service principal: any EventBridge rule in any account could use it. The Condition on
# aws:SourceArn is what pins it to the ONE rule named by the variable. The same statement serves both ends of
# the V5 choice: a rule in the hub account that targets this queue directly (cross-account), or a bot-side rule
# fed by the hub bus; only the ARN differs.
resource "aws_sqs_queue_policy" "sandbox_events" {
  count = var.isb_event_rule_arn != "" ? 1 : 0

  queue_url = aws_sqs_queue.sandbox_events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowTheIsbEventRule"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.sandbox_events.arn
        Condition = {
          ArnEquals = { "aws:SourceArn" = var.isb_event_rule_arn }
        }
      },
    ]
  })
}

# THE DARK CONSUMER. count = 0 until var.sandbox_events_enabled is flipped in its own release, AND only while the
# work queue's mapping is on as well (var.sandbox_work_queue_enabled): an event's only job is to enqueue
# `converge_lease`, so with the work queue off every event would fail on QueueDisabled, redeliver five times and
# dead-letter. Gating on both makes turning the work queue off take this mapping down in the same release, which
# a tfvars check cannot (it misses a quoted "true", a -var override and a same-change flip).
#
# batch_size 1 + ReportBatchItemFailures: one event per invocation, and a record the handler acknowledged is not
# redriven. maximum_concurrency caps how many invocations this queue can drive: revoke_live shares the
# function's reserved concurrency of 10 with scheduled revokes, account sync, the readiness hook and the work
# queue's mapping (at most 3), so events take at most 2 (SQS's minimum). An event handler only reads a row and
# enqueues, so two is plenty.
resource "aws_lambda_event_source_mapping" "sandbox_events" {
  count = var.sandbox_events_enabled && var.sandbox_work_queue_enabled ? 1 : 0

  event_source_arn = aws_sqs_queue.sandbox_events.arn
  function_name    = aws_lambda_alias.revoke_live.arn
  batch_size       = 1

  function_response_types = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = 2
  }
}

# --- IAM: the consumer (receive) --------------------------------------------
#
# NOT count-gated, unlike the mapping: AWS checks the function role's receive permission when the mapping is
# created, so the grant must already exist when the flip release lands. No send grant exists for anyone: the
# queue is written only by EventBridge, through the queue policy above.
resource "aws_iam_role_policy" "revoke_sandbox_events_consume" {
  name = "${var.project_name}-revoke-sandbox-events-consume-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.sandbox_events.arn
      },
    ]
  })
}
