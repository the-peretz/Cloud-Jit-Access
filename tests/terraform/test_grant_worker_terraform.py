"""Terraform invariants for the private grant worker (2026-09-01 minimal
public-exposure reduction, spec step 2 and section 6).

Text assertions over the HCL, following tests/test_terraform_security.py's
established pattern -- they run offline, with no AWS credentials, which is the
only way any of this is verifiable in the current environment.
"""

import re
from pathlib import Path

from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments, policy_statements
from tests.test_terraform_security import _statements_granting

TERRAFORM_DIR = Path(__file__).parents[2] / "infrastructure" / "terraform"


def _grant_worker_tf() -> str:
    return (TERRAFORM_DIR / "grant_worker.tf").read_text()


def _grant_worker_policy() -> str:
    return (
        _grant_worker_tf()
        .split('resource "aws_iam_role_policy" "grant_worker_exec"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )


def _revoke_exec_policy_block() -> str:
    """The revoke Lambda's OWN execution policy (``revoke_exec``, grant_worker.tf) --
    not ``grant_worker_exec`` above, which is the unrelated grant worker's role."""
    return _block(no_comments(_grant_worker_tf()), "aws_iam_role_policy", "revoke_exec")


def test_the_revoke_role_can_scan_and_batch_write_the_slack_users_cache():
    """sync_slack_users() -> core/slack_identity.py's refresh_slack_user_cache
    -> dynamo.sync_users() runs entirely on the revoke Lambda (src/app_revoke.py's
    scheduled ``sync_accounts`` action), which executes under ``revoke_exec`` --
    NOT ``lambda_exec`` (that split happened later, in the release-engineering
    work, and this grant was never carried over).

    dynamo.sync_users() does a full ``table.scan()`` to read every existing
    row, then a ``batch_writer`` that does BOTH ``batch.put_item`` (upsert) and
    ``batch.delete_item`` (purge departed users) -- i.e. dynamodb:Scan AND
    dynamodb:BatchWriteItem, exactly. A Scan-only grant would just move the
    AccessDeniedException from the scan to the first batch write.

    This must be its OWN statement, not folded into the broad
    "copied verbatim from lambda_exec_policy" DynamoDB statement above (whose
    comment claims exact parity with lambda_exec) -- that would also hand the
    revoke role GetItem/UpdateItem/DeleteItem/Query on this table, none of
    which sync_users() (or anything else on this Lambda) uses.
    """
    policy = _revoke_exec_policy_block()

    slack_users_statements = [
        statement for statement in policy_statements(policy) if "aws_dynamodb_table.slack_users.arn" in statement
    ]
    assert slack_users_statements, (
        "revoke_exec has no statement at all granting access to aws_dynamodb_table.slack_users -- "
        "the scheduled sync_accounts action's sync_slack_users() will AccessDeniedException on scan"
    )

    actions: set[str] = set()
    for statement in slack_users_statements:
        actions.update(re.findall(r'"(dynamodb:\w+)"', statement))

    assert actions == {"dynamodb:Scan", "dynamodb:BatchWriteItem"}, (
        f"revoke_exec's slack_users grant is {sorted(actions)}, expected exactly "
        "Scan + BatchWriteItem (dynamo.sync_users' scan-then-batch-write shape) -- "
        "not folded into, or widened by, the broad verbatim-copied statement"
    )

    # The broad "copied verbatim from lambda_exec_policy" statement must NOT
    # also carry slack_users -- that would silently grant Get/Put/Update/
    # Delete/Query on top of the dedicated Scan+BatchWriteItem statement above,
    # breaking the "verbatim" parity its own comment claims with lambda_exec
    # (which itself only grants slack_users GetItem+PutItem, see iam.tf).
    broad_statements = [s for s in policy_statements(policy) if "aws_dynamodb_table.accounts.arn" in s]
    assert broad_statements, "the broad verbatim-copied DynamoDB statement was not found by its accounts.arn anchor"
    for statement in broad_statements:
        assert "aws_dynamodb_table.slack_users.arn" not in statement, (
            "slack_users must not be folded into the broad verbatim-copied statement -- "
            "it needs a dedicated Scan+BatchWriteItem-only statement instead"
        )


def test_the_grant_worker_memory_is_1024_mb():
    'Test the grant worker memory is 1024 mb.'
    block = no_comments(_grant_worker_tf()).split('resource "aws_lambda_function" "grant_worker"', maxsplit=1)[1]
    block = block.split("\nresource ", maxsplit=1)[0]

    assert re.search(r"memory_size\s*=\s*1024\b", block)


def test_the_grant_worker_function_exists_with_the_right_handler():
    block = (
        _grant_worker_tf()
        .split('resource "aws_lambda_function" "grant_worker"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )

    assert 'command = ["src.app_grant_worker.lambda_handler"]' in block
    assert "aws_iam_role.grant_worker_exec.arn" in block
    assert "reserved_concurrent_executions = 13" in block
    # Plan 3 Task 6: terraform now owns the image (var.image_digest,
    # publish = true); ignore_changes on image_uri is gone -- see
    # tests/terraform/test_grant_worker_release.py for the replacement
    # contract.
    assert "ignore_changes = [image_uri]" not in block

    # CRITICAL FIX (code review): the first cut of this file had NO
    # environment block at all. src/config.py's _get_ssm_secret falls
    # through to a bare os.environ[direct_env_var] KeyError whenever the
    # matching SSM_* var is unset, so every tencent/alicloud
    # assign/check/verify call this worker makes would have returned
    # provider_error the moment the seam was flipped on. Pin all six.
    for ssm_var in (
        "SSM_TENCENT_SECRET_ID",
        "SSM_TENCENT_SECRET_KEY",
        "SSM_TENCENT_ZONE_ID",
        "SSM_ALICLOUD_ACCESS_KEY_ID",
        "SSM_ALICLOUD_ACCESS_KEY_SECRET",
        "SSM_ALICLOUD_DIRECTORY_ID",
    ):
        assert ssm_var in block, f"{ssm_var} missing from the grant worker's environment block"


def test_the_grant_worker_has_a_live_alias_and_no_provisioned_concurrency():
    """Plan 3 Task 6: grant-worker gains a `live` alias CodeDeploy owns (spec
    4.2 -- every released function gets one, including private workers), so
    the pre-Task-6 "no alias by design" invariant is superseded. It still
    gets no Provisioned Concurrency: it is a private worker, not a
    Slack-ack-latency-tuned entry point."""
    text = _grant_worker_tf()

    assert 'resource "aws_lambda_alias" "grant_worker_live"' in text
    assert 'resource "aws_lambda_provisioned_concurrency_config"' not in text


def test_nothing_public_may_invoke_the_grant_worker():
    """No resource-based policy at all -- the two callers reach it purely via
    their own identity-based IAM grants, the same model EventBridge Scheduler
    uses for main's live alias."""
    assert 'resource "aws_lambda_permission"' not in _grant_worker_tf()


def test_no_lambda_function_url_exists_anywhere():
    """Spec section 6: a Function URL would be an unauthenticated public route
    straight past API Gateway, CloudFront and the WAF."""
    for tf_file in TERRAFORM_DIR.glob("*.tf"):
        assert "aws_lambda_function_url" not in tf_file.read_text(), tf_file.name


def test_the_grant_worker_ssm_allowlist_is_the_provider_secrets_and_no_slack_token():
    statements = _statements_granting(_grant_worker_policy(), "ssm:GetParameter")

    assert statements, "the grant worker must be able to read the provider secrets"
    joined = "\n".join(statements)
    assert "local.provider_ssm_parameter_arns" in joined
    # Never a path wildcard, and never the Slack token: all Slack rendering
    # stays on main/api.
    assert "parameter/cloud-access-bot/*" not in joined
    assert "slack-bot-token" not in joined
    assert "slack_ssm_parameter_arns" not in joined


def test_the_grant_worker_assume_role_is_guarded_and_scoped():
    text = _grant_worker_tf()
    block = text.split('resource "aws_iam_role_policy" "grant_worker_assume_org_role"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]

    assert 'count = var.aws_org_role_arn != "" ? 1 : 0' in block
    assert "role = aws_iam_role.grant_worker_exec.id" in block
    assert "Resource = var.aws_org_role_arn" in block
    assert 'Resource = "*"' not in block


def test_the_grant_worker_can_never_write_a_tombstone():
    """Same deny-only posture as agent_vend_exec: this role consumes revocation
    state, it never authors it."""
    policy = _grant_worker_policy()
    actions = set()
    for chunk in policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if "aws_dynamodb_table.grant_tombstones.arn" in statement:
            actions.update(re.findall(r'"(dynamodb:\w+)"', statement))

    assert actions == {"dynamodb:GetItem"}, sorted(actions)


def test_the_oci_grants_are_separate_statements_and_leave_the_get_pin_alone():
    """The stamp and the fenced `-> granted` transaction need UpdateItem on access_requests and
    ConditionCheckItem on the marker table. Each is its OWN policy resource: the inline policy above (and its
    GetItem-only tombstone pin) is untouched, so the release plan policy sees pure additions."""
    inline = _grant_worker_policy()
    assert "ConditionCheckItem" not in inline
    assert "UpdateItem" not in inline

    for resource, action, table in (
        ("grant_worker_deprovision_marker_check", "dynamodb:ConditionCheckItem", "deprovision_markers"),
        ("grant_worker_oci_request_update", "dynamodb:UpdateItem", "access_requests"),
    ):
        body = (TERRAFORM_DIR / "grant_worker.tf").read_text()
        policy = body.split(f'resource "aws_iam_role_policy" "{resource}"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]
        assert "role = aws_iam_role.grant_worker_exec.id" in policy
        assert re.findall(r'"(dynamodb:\w+)"', policy) == [action]
        assert f"Resource = aws_dynamodb_table.{table}.arn" in policy
        assert policy.count("Effect") == 1


def test_the_revoke_lambda_has_its_own_role_and_keeps_its_scheduler_permission():
    """Spec 3 decision 1: only the execution role changes. The name, handler
    and Scheduler permission stay, so legacy one-shot expiry schedules need no
    migration."""
    lambda_tf = (TERRAFORM_DIR / "lambda.tf").read_text()
    revoke_block = lambda_tf.split('resource "aws_lambda_function" "revoke"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]

    assert "aws_iam_role.revoke_exec.arn" in revoke_block
    assert "aws_iam_role.lambda_exec.arn" not in revoke_block
    assert 'command = ["src.app_revoke.lambda_handler"]' in revoke_block
    assert 'function_name = "${var.project_name}-revoke"' in revoke_block

    permission = lambda_tf.split('resource "aws_lambda_permission" "allow_scheduler"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]
    assert "aws_lambda_function.revoke.function_name" in permission
    assert 'principal     = "scheduler.amazonaws.com"' in permission


def _assignment_count(text: str, var_name: str) -> int:
    """Count actual `VAR_NAME = ...` assignment lines, not any mention of the
    name -- a bare substring count (the original version of this test used
    str.count on the whole file) is fooled by the name also appearing in
    explanatory comments a few lines above/below its own assignment, which
    is exactly what this file's env blocks do for every var here. Anchored
    to line-start (plus leading whitespace) so a comment like
    "# REVOKE_LAMBDA_NAME being set is NOT a signal ..." does not count."""
    return len(re.findall(rf"^\s*{re.escape(var_name)}\s*=", text, flags=re.MULTILINE))


def test_both_workers_get_the_grant_worker_and_revoke_function_names():
    """Unset = the direct provider call, so a missing var is a silent no-op of
    the whole seam. Pin the wiring per-block, not just file-wide presence.

    FIX-WAVE FINDING (CRITICAL, post-review): FLAG_PROVIDER_REVOKE_VIA_WORKER is
    deliberately NOT wired onto revoke's own environment block, unlike
    REVOKE_LAMBDA_NAME which IS (mirroring GRANT_WORKER_FUNCTION_NAME's own
    x1-not-x2 asymmetry below): the revoke Lambda IS the provider-authority
    tier a seam flag would route INTO, not a caller that dispatches to it.
    revoke_worker_enabled() (src/services/grant_execution.py) has no
    self-awareness of which Lambda it is running on -- it only reads the two
    env vars -- so setting the flag on revoke's own block would make
    scim_deprovision's core.grants.revoke path (which runs ON revoke, per
    src/app_revoke.py) read its own REVOKE_LAMBDA_NAME and self-invoke.
    revoke_exec's lambda:InvokeFunction grant (grant_worker.tf) only covers
    main/main_live, never itself, so that self-invoke would always
    AccessDenied -- correctly, since a self-invoke grant is a
    reserved-concurrency deadlock hazard on a function whose
    reserved_concurrent_executions=13 is its floor guarantee against being
    starved by public traffic. The fix is omission, not a new grant.

    LIVE-PLAN FINDING (2026-09-02): revoke's own REVOKE_LAMBDA_NAME assignment
    (`REVOKE_LAMBDA_NAME = aws_lambda_function.revoke.function_name` inside
    aws_lambda_function.revoke's own environment block) is a terraform
    self-reference -- "Configuration for aws_lambda_function.revoke may not
    refer to itself" -- caught only by a live `terraform plan`, not by any
    offline text test. It is also a dead assignment: this function's only
    reader of the var, enqueue_scim_deprovision
    (src/services/scim_deprovision.py:252), is called from the api tier only,
    never from anything running on the revoke Lambda itself. The fix is
    omission (see lambda.tf's "NO REVOKE_LAMBDA_NAME HERE" comment on
    revoke's block), not a resource-reference workaround -- main keeps its
    own copy for the (unrelated) grant-worker seam and api keeps its copy for
    enqueue_scim_deprovision.

    Expected assignment counts (one line per Lambda's own environment
    block, not counting comment prose):
      lambda.tf:  GRANT_WORKER_FUNCTION_NAME x1 (main only -- revoke never
                  grant-creates), REVOKE_LAMBDA_NAME x1 (main only -- revoke
                  no longer gets its own copy: self-reference, and no reader
                  on that tier anyway), FLAG_PROVIDER_REVOKE_VIA_WORKER x1 (main
                  only -- see the fix-wave finding above for why revoke does
                  NOT get this flag either)
      api_v1.tf:  each of the three x1 (api's single environment block)
    """
    lambda_tf = (TERRAFORM_DIR / "lambda.tf").read_text()
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()

    assert _assignment_count(lambda_tf, "GRANT_WORKER_FUNCTION_NAME") == 1
    assert _assignment_count(lambda_tf, "REVOKE_LAMBDA_NAME") == 1
    assert _assignment_count(lambda_tf, "FLAG_PROVIDER_REVOKE_VIA_WORKER") == 1

    assert _assignment_count(api_tf, "GRANT_WORKER_FUNCTION_NAME") == 1
    assert _assignment_count(api_tf, "REVOKE_LAMBDA_NAME") == 1
    assert _assignment_count(api_tf, "FLAG_PROVIDER_REVOKE_VIA_WORKER") == 1

    # Both GRANT_WORKER_FUNCTION_NAME assignments must be the conditional
    # gated on var.flag_provider_grant_via_worker, not a direct unconditional
    # reference -- an unconditional wire would make the apply immediately
    # live rather than dark-by-default. Plan 3 Task 6: the armed branch now
    # names the alias with ":live" (grant_worker.tf's aws_lambda_alias.
    # grant_worker_live), not the bare function -- see
    # tests/terraform/test_grant_worker_release.py for the dedicated
    # dark-default/armed-branch regression tests.
    grant_worker_conditional = (
        'var.flag_provider_grant_via_worker ? "${aws_lambda_alias.grant_worker_live.function_name}:live" : ""'
    )
    assert grant_worker_conditional in lambda_tf
    assert grant_worker_conditional in api_tf

    for text in (lambda_tf, api_tf):
        assert "aws_lambda_alias.grant_worker_live.function_name" in text


def test_flag_provider_grant_via_worker_variable_defaults_dark():
    """The gate variable itself: bool, default false, so an apply with no
    tfvars override never wires GRANT_WORKER_FUNCTION_NAME live."""
    variables_tf = (TERRAFORM_DIR / "variables.tf").read_text()
    block = variables_tf.split('variable "flag_provider_grant_via_worker"', maxsplit=1)[1].split(
        '\nvariable "', maxsplit=1
    )[0]

    assert "type        = bool" in block
    assert "default     = false" in block
