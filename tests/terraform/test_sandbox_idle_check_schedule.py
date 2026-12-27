"""The AWS sandbox convergence pass runs on a 15-minute EventBridge schedule.

The schedule invokes the revoke Lambda's `sandbox_idle_check` action through
the `live` alias, with the same group and role as the account-sync schedule.
"""

import re

from tests.terraform._hcl import block, no_comments, tf_text


def _schedule(name: str) -> str:
    return block(no_comments(tf_text("scheduler.tf")), "aws_scheduler_schedule", name)


def _attr(body: str, key: str) -> str:
    match = re.search(rf"^\s*{key}\s*=\s*(.+?)\s*$", body, re.MULTILINE)
    assert match, f"{key} not set"
    return match.group(1)


def test_sandbox_idle_check_schedule_targets_revoke_live_every_15_minutes():
    schedule = _schedule("sandbox_idle_check")
    assert _attr(schedule, "name") == '"${var.project_name}-sandbox-idle-check"'
    assert _attr(schedule, "group_name") == "aws_scheduler_schedule_group.main.name"
    assert _attr(schedule, "schedule_expression") == '"rate(15 minutes)"'
    assert _attr(schedule, "schedule_expression_timezone") == '"UTC"'
    assert re.search(r"flexible_time_window\s*\{\s*mode\s*=\s*\"OFF\"\s*\}", schedule)
    assert _attr(schedule, "arn") == "aws_lambda_alias.revoke_live.arn"
    assert _attr(schedule, "role_arn") == "aws_iam_role.scheduler_role.arn"
    assert _attr(schedule, "input") == 'jsonencode({ action = "sandbox_idle_check" })'
