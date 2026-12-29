"""Exercise public alert delivery independently of private CI workflows."""

from tests.terraform._hcl import block, no_comments, tf_text


def test_canary_targets_the_ops_topic_weekly():
    text = no_comments(tf_text("alert_canary.tf"))
    alarm = block(text, "aws_cloudwatch_metric_alarm", "ops_alert_canary")
    schedule = block(text, "aws_scheduler_schedule", "ops_alert_canary")
    assert "[aws_sns_topic.ops_email.arn]" in alarm
    assert '"notBreaching"' in alarm
    assert "ok_actions" not in alarm
    assert '"cron(0 8 ? * MON *)"' in schedule and '"UTC"' in schedule
    assert '"arn:aws:scheduler:::aws-sdk:cloudwatch:setAlarmState"' in schedule
    assert "aws_cloudwatch_metric_alarm.ops_alert_canary.alarm_name" in schedule
    assert '"ALARM"' in schedule
    assert "aws_iam_role.ops_alert_canary_scheduler.arn" in schedule


def test_only_dedicated_scheduler_role_can_drive_the_canary():
    text = no_comments(tf_text("alert_canary.tf"))
    trust = block(text, "aws_iam_role", "ops_alert_canary_scheduler")
    assert 'Service = "scheduler.amazonaws.com"' in trust
    assert '"aws:SourceAccount" = var.aws_account_id' in trust
    policy = block(text, "aws_iam_role_policy", "ops_alert_canary_scheduler")
    assert "aws_iam_role.ops_alert_canary_scheduler.id" in policy
    assert '["cloudwatch:SetAlarmState"]' in policy
    assert "aws_cloudwatch_metric_alarm.ops_alert_canary.arn" in policy
    assert '"*"' not in policy
