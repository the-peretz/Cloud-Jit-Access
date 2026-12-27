"""Tests for scripts/emit_ceiling_actions.py.

Task 15 brief: the ceiling Allow list is DERIVED from
src.core.agent_scope_catalog.SCOPES, never hand-typed. These tests pin three
properties of that derivation (union correctness, no wildcard, determinism)
plus a drift gate proving the committed CloudFormation template
(infrastructure/terraform/templates/cab-agent-vendor.yaml) is byte-identical
to what a fresh emit produces right now -- so a catalog change that isn't
followed by regenerating the template fails CI instead of silently drifting.
"""

from __future__ import annotations

from pathlib import Path

from scripts.emit_ceiling_actions import (
    DEFAULT_TEMPLATE_PATH,
    derive_ceiling_actions,
    render_template,
)
from src.core.agent_scope_catalog import SCOPES

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_PATH = REPO_ROOT / "infrastructure" / "terraform" / "templates" / "cab-agent-vendor.yaml"


def _expected_union() -> set[str]:
    # AWS-only (Task 21): the ceiling is an AWS IAM managed policy bounding
    # an AWS STS-vended session -- Tencent/Alicloud scope actions must never
    # appear in it. Mirrors derive_ceiling_actions' own provider filter so
    # this stays an independent re-derivation, not a copy of its logic that
    # could silently drift the same way twice.
    actions: set[str] = set()
    for definition in SCOPES.values():
        if definition.provider != "aws":
            continue
        actions.update(definition.actions)
    return actions


def test_derived_union_equals_exact_union_over_the_catalog():
    assert set(derive_ceiling_actions()) == _expected_union()


def test_derived_union_contains_no_wildcard_action():
    actions = derive_ceiling_actions()
    assert actions, "the catalog must not be empty -- an empty ceiling Allow list is not a meaningful test"
    for action in actions:
        assert "*" not in action, f"wildcard action leaked into the derived ceiling: {action!r}"


def test_derived_union_excludes_non_aws_provider_actions():
    """Task 21: cab-agent-ceiling-v1 is an AWS::IAM::ManagedPolicy bounding an
    AWS STS-vended session. A Tencent/Alicloud scope's action strings
    (cos:*, cvm:*, oss:*, ecs:*) have no meaning in an AWS IAM policy and no
    vending path exists for those providers -- they must never appear in the
    derived ceiling, regardless of what the catalog otherwise contains."""
    non_aws_prefixes = {
        definition.actions[0].split(":")[0] for definition in SCOPES.values() if definition.provider != "aws"
    }
    assert non_aws_prefixes, "catalog has no non-aws scopes -- this test is not exercising anything"
    actions = derive_ceiling_actions()
    for action in actions:
        prefix = action.split(":")[0]
        assert prefix not in non_aws_prefixes, f"non-AWS action leaked into the AWS ceiling: {action!r}"


def test_derivation_is_deterministic():
    first = derive_ceiling_actions()
    second = derive_ceiling_actions()
    assert first == second
    # Sorted, not merely set-equal: the rendered template embeds this list
    # verbatim, so a stable order is what makes the drift test below
    # meaningful (a non-deterministic order would make every regen a diff).
    assert first == sorted(first)


def test_derived_union_matches_manually_enumerated_actions_today():
    """A change-detector pinned to the catalog's current contents (not just
    its shape) -- if this test ever fails because a scope's actions changed,
    that failure is the intended signal to also regenerate the committed
    template.
    """
    assert set(derive_ceiling_actions()) == {
        "cloudwatch:DescribeAlarms",
        "cloudwatch:GetMetricData",
        "cloudwatch:ListMetrics",
        "dynamodb:BatchGetItem",
        "dynamodb:DescribeTable",
        "dynamodb:GetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "ec2:DescribeAvailabilityZones",
        "ec2:DescribeInstanceStatus",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeTags",
        "ec2:DescribeVolumes",
        "ec2:DescribeVpcs",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams",
        "logs:FilterLogEvents",
        "logs:GetLogEvents",
        "s3:GetBucketLocation",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:ListBucket",
        "s3:PutObject",
    }


def test_default_template_path_points_at_the_committed_template():
    assert DEFAULT_TEMPLATE_PATH == TEMPLATE_PATH


def test_committed_template_is_byte_identical_to_a_fresh_emit():
    """Drift gate (brief requirement): the committed YAML is a build
    artifact. If src/core/agent_scope_catalog.py changes without
    regenerating infrastructure/terraform/templates/cab-agent-vendor.yaml,
    this test fails.
    """
    assert TEMPLATE_PATH.exists(), (
        f"{TEMPLATE_PATH} does not exist -- generate it with "
        "`.venv/bin/python -m scripts.emit_ceiling_actions emit-template "
        f"--out {TEMPLATE_PATH}`"
    )
    committed = TEMPLATE_PATH.read_text()
    fresh = render_template(derive_ceiling_actions())
    assert committed == fresh, (
        "infrastructure/terraform/templates/cab-agent-vendor.yaml is stale relative to the current catalog -- "
        "regenerate with `.venv/bin/python -m scripts.emit_ceiling_actions emit-template "
        f"--out {TEMPLATE_PATH}` and commit the result"
    )


def test_rendered_template_contains_the_three_ceiling_statement_groups_in_order():
    rendered = render_template(derive_ceiling_actions())
    allow_idx = rendered.index("CabAgentCeilingAllow")
    deny_sensitive_idx = rendered.index("CabAgentCeilingDenySensitive")
    structural_idx = rendered.index("CabAgentCeilingStructuralMaximum")
    assert allow_idx < deny_sensitive_idx < structural_idx

    # Statement 2: explicit Deny on the four sensitive prefixes.
    for prefix_action in ("iam:*", "organizations:*", "account:*", "sts:*"):
        assert f'"{prefix_action}"' in rendered

    # Statement 3 uses NotAction (not Action) -- the structural maximum.
    assert "NotAction:" in rendered


def test_rendered_template_role_and_trust_shape():
    rendered = render_template(derive_ceiling_actions())
    assert "RoleName: cab-agent-vendor" in rendered
    assert "MaxSessionDuration: 3600" in rendered
    assert "ManagedPolicyName: cab-agent-ceiling-v1" in rendered
    assert '"sts:AssumeRole"' in rendered
    assert '"sts:TagSession"' in rendered
    assert '"sts:SetSourceIdentity"' in rendered
    assert '"sts:ExternalId": !Ref ExternalId' in rendered
    assert "AWS: !Ref AgentVendExecRoleArn" in rendered


def test_rendered_template_allow_and_structural_maximum_share_the_same_action_set():
    """The structural maximum's NotAction list must be the SAME derived
    union as the Allow statement's Action list (brief: "the same generated
    union") -- not independently derived, not a stale copy.
    """
    actions = derive_ceiling_actions()
    rendered = render_template(actions)
    allow_block = rendered.split("CabAgentCeilingAllow", 1)[1].split("CabAgentCeilingDenySensitive", 1)[0]
    structural_block = rendered.split("CabAgentCeilingStructuralMaximum", 1)[1]

    for action in actions:
        assert f'"{action}"' in allow_block
        assert f'"{action}"' in structural_block
