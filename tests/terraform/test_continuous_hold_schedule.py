"""The weekly continuous-hold report schedule is a staged switch, off by default."""

import re

from tests.terraform._hcl import block, no_comments, tf_text, variable_block


def _attr(body: str, key: str) -> str:
    match = re.search(rf"^\s*{key}\s*=\s*(.+?)\s*$", body, re.MULTILINE)
    assert match, f"{key} not set"
    return match.group(1)


def test_schedule_is_off_by_default_and_targets_the_revoke_alias():
    schedule = block(no_comments(tf_text("scheduler.tf")), "aws_scheduler_schedule", "continuous_hold_report")
    assert _attr(schedule, "count") == "var.continuous_hold_report_schedule ? 1 : 0"
    assert _attr(schedule, "schedule_expression") == '"cron(0 7 ? * MON *)"'
    assert _attr(schedule, "schedule_expression_timezone") == '"UTC"'
    assert _attr(schedule, "arn") == "aws_lambda_alias.revoke_live.arn"
    assert _attr(schedule, "role_arn") == "aws_iam_role.scheduler_role.arn"
    assert _attr(schedule, "input") == 'jsonencode({ action = "continuous_hold_report" })'
    variable = variable_block(no_comments(tf_text("variables.tf")), "continuous_hold_report_schedule")
    assert _attr(variable, "type") == "bool"
    assert _attr(variable, "default") == "false"
