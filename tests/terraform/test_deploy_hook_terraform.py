"""The hook stack, shipped DARK.

The whole point of phase 2 is that this exists and changes nothing. The
assertions below split into two halves: what must be true for Plan 3 to
build on it, and what must be ABSENT so that nothing routes to it yet.
"""

import re

from tests.terraform._hcl import LANE_GROUPS, REPO_ROOT, all_tf_text, block, no_comments, tf_text

HANDLER_PATH = REPO_ROOT / "deploy" / "hook" / "handler.py"

#: boto3 client-attribute -> IAM action-name prefix. The handler calls
#: methods on three different clients (codedeploy, a plain lambda client
#: variable, cloudwatch); this maps each call site to the service whose
#: action namespace it belongs to.
_CLIENT_ACTION_PREFIX = {
    "codedeploy": "codedeploy",
    "lambda_client": "lambda",
    "cloudwatch": "cloudwatch",
}


def _handler_boto3_calls() -> set[str]:
    """Every ``service:Action`` the hook handler actually invokes, derived
    from its source rather than hand-copied, so this test rots loudly (a
    call added to the handler with no matching IAM grant) instead of
    silently drifting from the real contract."""
    text = HANDLER_PATH.read_text()
    calls = set()
    for client, action in re.findall(r"\b(codedeploy|lambda_client|cloudwatch)\.([a-z_]+)\(", text):
        prefix = _CLIENT_ACTION_PREFIX[client]
        pascal_action = "".join(part.capitalize() for part in action.split("_"))
        calls.add(f"{prefix}:{pascal_action}")
    return calls


def deploy_hook() -> str:
    return no_comments(tf_text("deploy_hook.tf"))


def test_the_iam_policy_grants_every_action_the_handler_actually_calls():
    """Contract test: the handler's own boto3 call sites, not a hand
    maintained list, drive this assertion -- so a new call added to
    deploy/hook/handler.py with no matching IAM grant fails here instead
    of failing silently at 3am in production."""
    policy = no_comments(block(tf_text("deploy_hook.tf"), "aws_iam_role_policy", "deploy_hook_exec"))
    handler_calls = _handler_boto3_calls()
    assert handler_calls, "no boto3 calls parsed out of deploy/hook/handler.py -- has it moved or been rewritten?"

    missing = {action for action in handler_calls if action not in policy}
    assert not missing, f"handler calls these APIs with no matching IAM grant: {sorted(missing)}"


def test_the_hook_is_a_zip_on_the_managed_runtime():
    """Not the application image (design 4.3): a hook in the shared image
    that always reported Failed would roll back every later release,
    including the one that fixed the hook."""
    body = block(tf_text("deploy_hook.tf"), "aws_lambda_function", "deploy_hook")
    body = no_comments(body)

    assert 'runtime       = "python3.12"' in body
    assert 'handler       = "handler.handler"' in body
    assert "image_uri" not in body
    assert "filename" in body


def test_the_hook_ignores_the_out_of_band_tags():
    """An account-level tagging automation applies CreatedAt/CreatedBy to
    every new Lambda -- same treatment as trusted_authority.tf's
    slack_boundary. Without this, every post-apply
    plan proposes stripping tags AWS never asked for and terraform cannot
    converge on its own (they get re-applied out of band). NOT
    image_uri -- this is a zip Lambda whose code terraform owns outright."""
    body = no_comments(block(tf_text("deploy_hook.tf"), "aws_lambda_function", "deploy_hook"))

    m = re.search(r"ignore_changes\s*=\s*\[([^\]]*)\]", body)
    assert m, "deploy_hook has no lifecycle.ignore_changes block"
    ignored = [item.strip() for item in m.group(1).split(",")]
    assert "tags" in ignored
    assert "tags_all" in ignored
    assert "image_uri" not in ignored, "the hook is a zip; terraform owns its code outright"


def test_the_zip_is_built_from_the_hook_source_by_archive_file():
    text = deploy_hook()

    assert 'data "archive_file" "deploy_hook"' in text
    assert "deploy/hook" in text
    assert "source_code_hash" in text, "without it, a source change never redeploys the zip"


def test_the_codedeploy_application_is_a_lambda_application():
    body = no_comments(block(tf_text("deploy_hook.tf"), "aws_codedeploy_app", "releases"))

    assert 'compute_platform = "Lambda"' in body


def test_only_the_shape_deployment_group_exists_anywhere():
    """PHASE 2 SHIPPED DARK with no `aws_codedeploy_deployment_group` at
    all. Plan 3 Task 4 (codedeploy_groups.tf) adds the resource's SHAPE --
    one block, `for_each`-ed over `local.release_functions` -- while
    keeping it a no-op by starting that map empty; a deployment group would
    make CodeDeploy the traffic owner for a function whose alias
    `make deploy` still moves out of band, and that stays true until a
    cutover task (5-10) actually adds an entry.

    UPDATED from "the string appears nowhere" (Plan 2's fact) to "exactly
    one such resource exists, named 'this', in codedeploy_groups.tf" (Plan
    3 Task 4's fact) -- see tests/terraform/test_codedeploy_groups.py for
    the shape/emptiness assertions in full.
    """
    everything = "\n".join(no_comments(text) for text in all_tf_text().values())

    names = set(re.findall(r'resource\s+"aws_codedeploy_deployment_group"\s+"(\w+)"', everything))
    assert names == {"this"} | LANE_GROUPS, (
        f"expected the only aws_codedeploy_deployment_group resources anywhere to be 'this' plus the lane groups "
        f"{sorted(LANE_GROUPS)} (codedeploy_groups.tf), got {names or 'none'}"
    )


def test_the_hook_role_can_report_to_codedeploy_and_invoke_versions():
    """The four calls the handler actually makes, plus the two it needs to
    discover WHICH lifecycle event is running (the payload does not say)."""
    policy = no_comments(block(tf_text("deploy_hook.tf"), "aws_iam_role_policy", "deploy_hook_exec"))

    for action in (
        "codedeploy:PutLifecycleEventHookExecutionStatus",
        "codedeploy:GetDeployment",
        "codedeploy:GetApplicationRevision",
        "codedeploy:GetDeploymentTarget",
        "codedeploy:ListDeploymentTargets",
        "lambda:InvokeFunction",
        "lambda:ListProvisionedConcurrencyConfigs",
        "lambda:GetAlias",
        "cloudwatch:PutMetricData",
    ):
        assert action in policy, action


def test_get_application_revision_is_scoped_to_the_application_arn():
    """The 2026-09-15 fix, pinned at the IAM layer.

    GetDeployment returns only the AppSpec's sha256, so the hook reads the
    body through GetApplicationRevision -- and THAT call authorizes against
    the APPLICATION arn, not the `deploymentgroup:<app>/*` arn every other
    codedeploy grant in this policy uses. Granting it on the deployment-group
    scope would produce an AccessDenied indistinguishable from the KeyError
    it replaced, and the first real release would fail BeforeAllowTraffic a
    second time.
    """
    policy = no_comments(block(tf_text("deploy_hook.tf"), "aws_iam_role_policy", "deploy_hook_exec"))

    statements = re.split(r"\bSid\s*=", policy)[1:]
    grants = [s for s in statements if "codedeploy:GetApplicationRevision" in s]
    assert len(grants) == 1, "expected exactly one statement granting codedeploy:GetApplicationRevision"
    grant = grants[0]

    assert ":application:${aws_codedeploy_app.releases.name}" in grant, (
        "GetApplicationRevision must be scoped to the CodeDeploy APPLICATION arn"
    )
    assert "deploymentgroup" not in grant, "GetApplicationRevision does not authorize against a deployment-group arn"


def test_the_hook_role_cannot_change_anything():
    """It reports and it reads. A hook that could move an alias or delete a
    PC config would be a second traffic owner with no review in front of
    it -- and the reconciler is specified to alarm, never to delete.

    ``cloudwatch:PutMetricData`` is AWS-mandated ``Resource = ["*"]`` (no
    resource-level permission exists for it) -- confirmed against the
    CloudWatch permissions reference. That is the ONE legitimate wildcard
    in this policy, gated by the ``cloudwatch:namespace`` condition, so the
    ban below targets any OTHER wildcard resource instead of banning the
    substring outright: every codedeploy/lambda statement must be scoped to
    a real ARN, and the PutMetricData statement's Resource must be the
    sole "*" anywhere in the policy.
    """
    policy = no_comments(block(tf_text("deploy_hook.tf"), "aws_iam_role_policy", "deploy_hook_exec"))

    for forbidden in (
        "lambda:UpdateAlias",
        "lambda:UpdateFunctionCode",
        "lambda:PublishVersion",
        "lambda:DeleteProvisionedConcurrencyConfig",
        "lambda:PutProvisionedConcurrencyConfig",
        "codedeploy:CreateDeployment",
    ):
        assert forbidden not in policy, forbidden

    # Exactly one wildcard Resource, and it belongs to PutMetricData. Split
    # on "Sid" rather than brace-matching (this policy nests one nested
    # Condition block per statement, which trips a naive non-nested regex)
    # -- each statement in this file starts with a Sid line, so the chunk
    # from one Sid up to the next contains exactly one statement's body.
    assert policy.count('"*"') == 1, "every wildcard Resource but PutMetricData's must be scoped to a real ARN"
    statements = re.split(r"\bSid\s*=", policy)[1:]
    put_metric_data_statements = [s for s in statements if "cloudwatch:PutMetricData" in s]
    assert put_metric_data_statements, "cloudwatch:PutMetricData statement not found"
    assert '"*"' in put_metric_data_statements[0]


def test_the_invoke_grant_is_scoped_to_the_deployed_functions():
    """lambda:InvokeFunction on * would let a compromised hook call any
    function in the account, including the private workers whose whole
    purpose is a narrow caller set."""
    policy = no_comments(block(tf_text("deploy_hook.tf"), "aws_iam_role_policy", "deploy_hook_exec"))

    assert "var.main_lambda_function_name" in policy
    assert "aws_lambda_function.api.function_name" in policy


def test_the_reconciler_runs_daily():
    text = deploy_hook()

    assert 'resource "aws_cloudwatch_event_rule" "pc_reconcile"' in text
    assert "rate(1 day)" in text
    assert '"action"' in text and "pc_reconcile" in text


def test_the_reconciler_anomaly_metric_alarms_to_the_existing_ops_topic():
    """alarms.tf's local.ops_alarm_actions (alerts + ops_email), not a new
    topic: one ops bus."""
    text = deploy_hook()

    assert "local.ops_alarm_actions" in text
    assert "aws_sns_topic" not in text, "no topic of its own"
    assert "PcReconcileAnomalies" in text


def test_the_hook_has_its_own_error_alarm():
    """The hook failing silently is indistinguishable from every release
    being unhealthy. Alarm on its errors specifically."""
    text = deploy_hook()

    assert 'resource "aws_cloudwatch_metric_alarm" "deploy_hook_errors"' in text


def test_the_hook_is_told_which_functions_to_reconcile():
    """PC_RECONCILE_FUNCTIONS, so adding a function to the release fleet is
    a terraform change rather than a code change in the zip."""
    body = no_comments(block(tf_text("deploy_hook.tf"), "aws_lambda_function", "deploy_hook"))

    assert "PC_RECONCILE_FUNCTIONS" in body
