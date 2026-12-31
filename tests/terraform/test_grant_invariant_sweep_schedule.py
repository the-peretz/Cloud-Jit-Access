"""The grant-invariant sweep runs on a 15-minute EventBridge schedule.

The schedule invokes the revoke Lambda's `sweep_grant_invariants` action through
the `live` alias. It is always declared: the function's runtime flags decide what
a run does.
"""

import re

from src.app_revoke import SWEEP_ACTION
from tests.terraform._hcl import block, no_comments, tf_text


def _attr(body: str, key: str) -> str:
    match = re.search(rf"^\s*{key}\s*=\s*(.+?)\s*$", body, re.MULTILINE)
    assert match, f"{key} not set"
    return match.group(1)


def test_sweep_schedule_targets_revoke_live_every_15_minutes():
    schedule = block(no_comments(tf_text("scheduler.tf")), "aws_scheduler_schedule", "sweep_grant_invariants")
    assert "count" not in schedule
    assert _attr(schedule, "name") == '"${var.project_name}-sweep-grant-invariants"'
    assert _attr(schedule, "group_name") == "aws_scheduler_schedule_group.main.name"
    assert _attr(schedule, "schedule_expression") == '"rate(15 minutes)"'
    assert _attr(schedule, "schedule_expression_timezone") == '"UTC"'
    assert re.search(r"flexible_time_window\s*\{\s*mode\s*=\s*\"OFF\"\s*\}", schedule)
    assert _attr(schedule, "arn") == "aws_lambda_alias.revoke_live.arn"
    assert _attr(schedule, "role_arn") == "aws_iam_role.scheduler_role.arn"
    assert _attr(schedule, "input") == f'jsonencode({{ action = "{SWEEP_ACTION}" }})'
