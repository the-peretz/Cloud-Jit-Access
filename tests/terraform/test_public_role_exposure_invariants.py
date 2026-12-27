"""Spec section 6's testable invariant: internet-facing execution roles hold no
provider credentials and cannot assume any provider role.

These are the tests that make step 4 a GATE rather than a hope. Every one is a
set-equality or an absence assertion -- never a denylist, which would pass a
newly-added grant nobody reviewed.
"""

import re
from pathlib import Path

from tests.test_terraform_security import _statements_granting

TERRAFORM_DIR = Path(__file__).parents[2] / "infrastructure" / "terraform"


def _iam_tf() -> str:
    return (TERRAFORM_DIR / "iam.tf").read_text()


def _lambda_exec_policy() -> str:
    return (
        _iam_tf()
        .split('resource "aws_iam_role_policy" "lambda_exec_policy"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )


def _api_policy() -> str:
    return (
        _iam_tf()
        .split('resource "aws_iam_role_policy" "api_policy"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )


def _lambda_exec_worker_invoke() -> str:
    """The invoke grants staged out of lambda_exec_policy (rollout
    split, runbook docs/runbooks/minimal-public-exposure-reduction.md) so §2's
    seam-enabling apply can land them without also landing §4's one-way gate.
    Same end-state permissions, different resource."""
    return (
        _iam_tf()
        .split('resource "aws_iam_role_policy" "lambda_exec_worker_invoke"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )


def _api_worker_invoke() -> str:
    """The invoke grants staged out of api_policy for the same reason as
    _lambda_exec_worker_invoke above."""
    return (
        _iam_tf()
        .split('resource "aws_iam_role_policy" "api_worker_invoke"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )


def test_no_public_role_can_assume_any_provider_role():
    """rollout split: lambda_exec_worker_invoke and
    api_worker_invoke are additional inline policies on these SAME two
    internet-facing roles, so the absence check must cover them too -- an
    sts:AssumeRole grant slipped onto either would sail through the gate
    otherwise, exactly the hole this file's docstring warns a denylist would
    leave, except here it would be an incomplete SPAN rather than a
    denylist."""
    iam_tf = _iam_tf()

    assert 'resource "aws_iam_role_policy" "assume_org_role"' not in iam_tf
    assert 'resource "aws_iam_role_policy" "api_assume_org_role"' not in iam_tf
    assert "sts:AssumeRole" not in _lambda_exec_policy()
    assert "sts:AssumeRole" not in _lambda_exec_worker_invoke()
    assert "sts:AssumeRole" not in _api_policy()
    assert "sts:AssumeRole" not in _api_worker_invoke()


def test_no_public_role_can_read_a_provider_secret():
    """rollout split: the two *_worker_invoke resources are
    invoke-only (no SSM statement), so they are checked for absence of a
    provider secret without the "must still read its own app secrets"
    non-empty requirement the base policies are held to."""
    # GITHUB JIT TASK 6 TIGHTENED THIS, AND TASK 7 FINISHED IT. lambda_exec
    # lost its SSM grant when the two Slack credentials moved to the trusted
    # boundary; api_role lost its last one -- the JumpCloud broker client
    # secret -- when the OAuth flow moved there too. NEITHER internet-facing
    # role now holds any ssm:GetParameter statement at all.
    #
    # The old "must still read its own app secrets" non-empty requirement is
    # therefore gone: it asserted the presence of exactly the grant this
    # milestone removed. What replaces it is stronger, not weaker -- an empty
    # set is checked EXACTLY, so re-adding any SSM grant to either public role
    # fails here rather than passing a loosened membership test.
    for policy, label in ((_lambda_exec_policy(), "lambda_exec"), (_api_policy(), "api_role")):
        statements = _statements_granting(policy, "ssm:GetParameter")
        assert statements == [], (
            f"{label} must hold NO SSM grant: identity and provider secrets both live "
            f"in the trusted boundary role now, but found: {statements}"
        )
        joined = "\n".join(statements)
        # No path wildcard: the whole point of the allowlist.
        assert "parameter/cloud-access-bot/*" not in joined, label
        assert "local.provider_ssm_parameter_arns" not in joined, label
        for secret in (
            "tencent-secret-id",
            "tencent-secret-key",
            "tencent-zone-id",
            "alicloud-access-key-id",
            "alicloud-access-key-secret",
            "alicloud-directory-id",
        ):
            assert secret not in joined, (label, secret)

    for policy, label in (
        (_lambda_exec_worker_invoke(), "lambda_exec_worker_invoke"),
        (_api_worker_invoke(), "api_worker_invoke"),
    ):
        for secret in (
            "tencent-secret-id",
            "tencent-secret-key",
            "tencent-zone-id",
            "alicloud-access-key-id",
            "alicloud-access-key-secret",
            "alicloud-directory-id",
            "parameter/cloud-access-bot/*",
        ):
            assert secret not in policy, (label, secret)


def test_the_public_ssm_allowlists_are_exactly_the_app_secrets():
    """Not a membership check: `Resource = local.slack_ssm_parameter_arns` (or
    api_policy's concat) matched as a MEMBERSHIP check would also pass a
    `concat(local.slack_ssm_parameter_arns, [something_nobody_reviewed.arn])`
    -- exactly the kind of silent widening this whole test file exists to
    catch. Pin the entire `Resource = ...` expression as an exact line, so an
    extra concat member fails here instead of passing invisibly.
    """
    # GITHUB JIT TASK 6: the Slack parameters left BOTH allowlists. Holding
    # either is a forgery capability -- the signing secret forges the
    # evidence of an approval, the bot token forges its display -- so the
    # pinned expressions changed with them. Still pinned as EXACT lines, for
    # the reason in the docstring: a membership check would pass a silently
    # widened concat.
    lambda_statements = "\n".join(_statements_granting(_lambda_exec_policy(), "ssm:GetParameter"))
    assert lambda_statements == "", lambda_statements

    api_statements = "\n".join(_statements_granting(_api_policy(), "ssm:GetParameter"))
    # GITHUB JIT TASK 7: was an exact-line pin on the JumpCloud broker secret.
    # That grant moved to the boundary with the OAuth flow, so the api_role's
    # allowlist is now EMPTY -- pinned exactly, for the same reason the old
    # line was: an empty-string equality cannot be satisfied by a silently
    # widened concat.
    assert api_statements == "", api_statements
    assert "slack_ssm_parameter_arns" not in api_statements


def test_the_lambda_exec_invoke_allowlist_is_exactly_five_targets():
    """rollout split: the revoke/grant_worker grants now live on
    the standalone lambda_exec_worker_invoke resource rather than inside
    lambda_exec_policy itself (staged so §2's seam-enabling apply can land
    them without also landing §4's one-way gate) -- so the allowlist is
    aggregated over BOTH resources' statements. The final set every role can
    actually invoke is unchanged; only which resource grants it moved."""
    assert 'resource "aws_iam_role_policy" "lambda_exec_worker_invoke"' in _iam_tf()

    worker_invoke = _lambda_exec_worker_invoke()
    assert (
        "role = aws_iam_role.lambda_exec.id" in worker_invoke or "role  = aws_iam_role.lambda_exec.id" in worker_invoke
    )

    statements = _statements_granting(_lambda_exec_policy(), "lambda:InvokeFunction") + _statements_granting(
        worker_invoke, "lambda:InvokeFunction"
    )
    joined = "\n".join(statements)
    targets = set(re.findall(r"aws_lambda_(?:function|alias)\.(\w+)", joined))

    # GITHUB JIT TASK 6 added slack_boundary: it is the general bot's ONLY
    # route to Slack now that the bot token left this role. Deliberately
    # still an exact set, so a sixth target cannot appear unreviewed.
    assert targets == {
        "main",
        "main_live",
        "revoke",
        "grant_worker",
        "slack_boundary",
    }, sorted(targets)


def test_the_api_role_invoke_allowlist_is_exactly_four_targets():
    """rollout split: the agent_vend/grant_worker grants now live
    on the standalone api_worker_invoke resource rather than inside
    api_policy itself, for the same staged-rollout reason as
    lambda_exec_worker_invoke above. Aggregated over both resources; the
    final invokable set is unchanged."""
    assert 'resource "aws_iam_role_policy" "api_worker_invoke"' in _iam_tf()

    worker_invoke = _api_worker_invoke()
    assert "role = aws_iam_role.api_role.id" in worker_invoke or "role  = aws_iam_role.api_role.id" in worker_invoke

    statements = _statements_granting(_api_policy(), "lambda:InvokeFunction") + _statements_granting(
        worker_invoke, "lambda:InvokeFunction"
    )
    joined = "\n".join(statements)
    targets = set(re.findall(r"aws_lambda_function\.(\w+)", joined))

    # GITHUB JIT TASK 6 added slack_boundary: every API write path calls
    # get_slack_client(), which in Lambda is the gateway adapter.
    assert targets == {"revoke", "api", "agent_vend", "grant_worker", "slack_boundary"}, sorted(targets)


def test_every_new_invoke_grant_covers_the_qualified_call():
    """iam.tf:681-688: Lambda compares the policy Resource against BOTH
    FunctionName and Qualifier, so an unqualified-only ARN DENIES a qualified
    call. This repo has hit that silent AccessDenied twice.

    rollout split: grant_worker's invoke statement moved off
    lambda_exec_policy/api_policy onto the two standalone *_worker_invoke
    resources, so this now aggregates base + worker-invoke per role rather
    than guarding the assertion behind an `if` -- an unguarded assertion so a
    dropped ':*' form (or a dropped grant_worker ARN entirely) fails loudly
    instead of this test silently checking nothing."""
    for policy in (
        _lambda_exec_policy() + _lambda_exec_worker_invoke(),
        _api_policy() + _api_worker_invoke(),
    ):
        joined = "\n".join(_statements_granting(policy, "lambda:InvokeFunction"))
        assert "aws_lambda_function.grant_worker.arn" in joined
        assert '"${aws_lambda_function.grant_worker.arn}:*"' in joined


def test_the_revoke_scheduler_permission_survives_the_gate():
    """Spec section 6 names this explicitly: every legacy one-shot expiry
    schedule invokes this function, and losing the permission would silently
    strand every pending expiry."""
    lambda_tf = (TERRAFORM_DIR / "lambda.tf").read_text()
    permission = lambda_tf.split('resource "aws_lambda_permission" "allow_scheduler"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]

    assert "aws_lambda_function.revoke.function_name" in permission
    assert 'principal     = "scheduler.amazonaws.com"' in permission


def test_neither_worker_has_a_public_resource_policy():
    """Spec section 6: the workers' absence of public resource policies."""
    for filename in ("grant_worker.tf", "agent_vending.tf"):
        assert 'resource "aws_lambda_permission"' not in (TERRAFORM_DIR / filename).read_text(), filename


def test_the_provider_env_var_names_deliberately_remain_on_the_public_lambdas():
    """The IAM grant is the control; the env var is only a parameter NAME and
    carries no secret. Removing them from `main` would be a second env-var
    change on a PC-pinned function -- a second full PC/alias dance for zero
    security value. This test exists so a later reader does not tidy them away
    believing it hardens anything."""
    lambda_tf = (TERRAFORM_DIR / "lambda.tf").read_text()

    assert "SSM_TENCENT_SECRET_ID" in lambda_tf
    assert "the IAM grant is the control" in lambda_tf
