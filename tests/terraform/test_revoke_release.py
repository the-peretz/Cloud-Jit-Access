"""Phase 3, function 3 of 6. revoke gains a `live` alias, every NEW schedule
targets it, and the UNQUALIFIED scheduler permission is retained -- on BOTH
the resource-based Lambda permission and the scheduler role's own IAM
identity policy -- for schedules already in flight; removing either would
leave live grants that never expire.

Uses tests/terraform/_hcl.py's shared helpers (`block`/`function_block`/
`no_comments`/`tf_text`) rather than a second hand-rolled comment-stripper or
brace-counter, matching test_agent_vend_release.py's and
test_grant_worker_release.py's own stated rule. Fix round 1 (review finding
I1): the first version of this file hand-rolled both, and its private
`_no_comments` did not strip `/* */` block comments -- unlike the brief's
literal version, which did and would have silently truncated
`allow_scheduler_alias`'s block (a `/*` inside an ARN glob string,
`.../schedule/${var.project_name}/*`, is not a real block comment; see
_hcl.py's own module docstring for why the shared helper never strips them).
That bug lived only in this file's private copy and never touched
tests/terraform/_hcl.py itself.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, function_block, no_comments, tf_text

LAMBDA_WITH_COMMENTS = tf_text("lambda.tf")
LAMBDA = no_comments(LAMBDA_WITH_COMMENTS)
API_V1 = no_comments(tf_text("api_v1.tf"))
IAM = no_comments(tf_text("iam.tf"))
SCHED = no_comments(tf_text("scheduler.tf"))
GROUPS = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")


def test_revoke_image_from_digest_and_publishes():
    fn = function_block(LAMBDA_WITH_COMMENTS, "revoke")
    assert "var.image_digest" in fn
    assert ":latest" not in fn
    assert "ignore_changes" not in fn
    assert re.search(r"publish\s*=\s*true", fn)


def test_revoke_live_alias_is_codedeploy_owned():
    alias = block(LAMBDA, "aws_lambda_alias", "revoke_live")
    assert re.search(r'name\s*=\s*"live"', alias)
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", alias)


def _revoke_lambda_arn_line(env_text: str) -> str:
    return next(line for line in env_text.splitlines() if "REVOKE_LAMBDA_ARN" in line and "=" in line)


def test_revoke_lambda_arn_env_var_names_the_alias_on_main():
    fn = function_block(LAMBDA_WITH_COMMENTS, "main")
    line = _revoke_lambda_arn_line(fn)
    assert "aws_lambda_alias.revoke_live.arn" in line, (
        "this ARN becomes an EventBridge Scheduler target; unqualified means future revocations fire against $LATEST"
    )


def test_revoke_lambda_arn_env_var_names_the_alias_on_api():
    """I2/M5: the brief's own test only covered `main`; api's (correct,
    out-of-brief) repoint is otherwise unpinned and could silently revert."""
    fn = function_block(tf_text("api_v1.tf"), "api")
    line = _revoke_lambda_arn_line(fn)
    assert "aws_lambda_alias.revoke_live.arn" in line


def test_scheduler_may_still_invoke_the_unqualified_function():
    """Schedules already in flight hold the unqualified ARN. Removing this
    permission means live grants stop expiring -- a security failure."""
    perm = block(LAMBDA, "aws_lambda_permission", "allow_scheduler")
    assert "qualifier" not in perm, "this statement is deliberately unqualified"


def test_scheduler_may_also_invoke_the_alias():
    perm = block(LAMBDA, "aws_lambda_permission", "allow_scheduler_alias")
    assert "aws_lambda_alias.revoke_live.name" in perm
    assert re.search(r'\bprincipal\s*=\s*"scheduler\.amazonaws\.com"', perm)


def test_the_static_account_sync_schedule_targets_the_alias():
    sched = block(SCHED, "aws_scheduler_schedule", "account_sync")
    assert "aws_lambda_alias.revoke_live.arn" in sched
    assert "aws_lambda_function.revoke.arn" not in sched


def test_revoke_has_a_deployment_group_entry():
    assert '"cloud-access-bot-revoke"' in GROUPS


def test_scheduler_policy_keeps_the_bare_arn_and_gains_the_alias():
    """I2/M3, the most security-critical line in this cutover: the scheduler
    ROLE's own identity policy (not the Lambda resource permission above) is
    what EventBridge Scheduler actually consults to authorize an invoke via
    its assumed role. A future tidy-up that drops the bare ARN believing
    allow_scheduler alone covers it would pass every OTHER test in this file
    while every in-flight one-shot revocation schedule silently fails
    authorization on fire -- grants that never expire. Both ARN forms must
    be present through the expand/contract window."""
    policy = block(IAM, "aws_iam_role_policy", "scheduler_policy")
    assert "aws_lambda_function.revoke.arn" in policy, (
        "the BARE ARN protects every one-shot schedule already in EventBridge; verify in-flight revoke schedules"
    )
    assert "aws_lambda_alias.revoke_live.arn" in policy, (
        "the ALIAS ARN is required for the retargeted account_sync schedule "
        "and every new one-shot schedule to be authorized at all"
    )
