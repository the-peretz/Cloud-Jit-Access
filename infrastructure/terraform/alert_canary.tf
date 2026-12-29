# Weekly alarm-path canary (docs/runbooks/alert-delivery.md section 6).
#
# Every Monday the scheduler's universal SetAlarmState target drives a dedicated
# alarm to ALARM. That publishes to ops_email, so an email reaches each confirmed
# subscriber and Chatbot posts in the ops channel: CloudWatch -> SNS -> (email,
# Chatbot) end to end. Only a person can notice the message is MISSING, which is
# why the runbook makes it an expected weekly event. It does not exercise the
# bot's own Slack gateway path.
#
# Nothing publishes AlertPathCanary, so the alarm rests in OK. Each SetAlarmState
# is then a state change (which is what triggers the action) and the alarm returns
# to OK at its next evaluation. No ok_actions: the return to OK stays silent.
resource "aws_cloudwatch_metric_alarm" "ops_alert_canary" {
  alarm_name          = "${var.project_name}-ops-alert-canary"
  alarm_description   = "WEEKLY CANARY - not an incident. The scheduler sets this alarm to ALARM every Monday 08:00 UTC to prove alarm delivery (email and the ops channel). If this message did NOT arrive on a Monday, the alarm path is broken. Runbook: docs/runbooks/alert-delivery.md section 6."
  namespace           = "CloudAccessBot/Ops"
  metric_name         = "AlertPathCanary"
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops_email.arn]
}

# Deliberately NOT aws_iam_role.scheduler_role: Lambdas pass that role to runtime
# per-grant schedules, and it must not gain CloudWatch writes.
resource "aws_iam_role" "ops_alert_canary_scheduler" {
  name = "${var.project_name}-ops-alert-canary-scheduler"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.aws_account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "ops_alert_canary_scheduler" {
  name = "set-canary-alarm-state"
  role = aws_iam_role.ops_alert_canary_scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["cloudwatch:SetAlarmState"]
      Resource = aws_cloudwatch_metric_alarm.ops_alert_canary.arn
    }]
  })
}

resource "aws_scheduler_schedule" "ops_alert_canary" {
  name       = "${var.project_name}-ops-alert-canary"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "cron(0 8 ? * MON *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:cloudwatch:setAlarmState"
    role_arn = aws_iam_role.ops_alert_canary_scheduler.arn
    input = jsonencode({
      AlarmName   = aws_cloudwatch_metric_alarm.ops_alert_canary.alarm_name
      StateValue  = "ALARM"
      StateReason = "Weekly alert-path canary: if you see this in email and in the ops channel, alarm delivery works."
    })
  }
}
