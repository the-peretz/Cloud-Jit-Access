"""The sandbox gate's IAM change must be ADDITIVE at the statement level.

PR #93 widened an existing statement's `Resource` list on grant_worker_exec and
agent_vend_exec. scripts/plan_policy.py (`_rule_expand_contract`) compares whole
statements, so the old statement counted as REMOVED and the release plan policy
refused the deploy (an image_digest change rides in the same plan). A widened
statement is a shrink of the old one; a new, separate statement is not.

This pins every pre-#93 statement of both roles (taken from 6e311f23, comments
stripped, whitespace collapsed) as still present, byte for byte. A fixture and
not `git show`: CI checkouts are shallow and the base commit may be absent.

WHEN A GRANT IS LEGITIMATELY CONTRACTED (its own infrastructure-only release,
per CLAUDE.md "expand/contract"), delete that statement from the fixture in the
same PR. Editing a statement in place does not belong here, ever: add a new one.
"""

import re

import pytest

from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments, policy_statements, tf_text

_LOGS = (
    'Effect="Allow"Action=["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"]'
    'Resource="arn:aws:logs:${var.aws_region}:${var.aws_account_id}:*"'
)
_ECR = (
    'Effect="Allow"Action=["ecr:GetDownloadUrlForLayer","ecr:BatchGetImage"]Resource=aws_ecr_repository.app.arn',
    'Effect="Allow"Action=["ecr:GetAuthorizationToken"]Resource="*"',
)
_KILL = 'Effect="Allow"Action=["dynamodb:Scan","dynamodb:DescribeTable"]Resource=[aws_dynamodb_table.kill_switches.arn]'

PRE_SANDBOX_STATEMENTS = {
    ("grant_worker.tf", "grant_worker_exec"): [
        _KILL,
        _LOGS,
        'Effect="Allow"Action=["dynamodb:GetItem"]Resource=['
        "aws_dynamodb_table.access_requests.arn,aws_dynamodb_table.grant_tombstones.arn,]",
        'Effect="Allow"Action=["dynamodb:GetItem"]Resource=['
        "aws_dynamodb_table.aws_users.arn,aws_dynamodb_table.tencent_users.arn,aws_dynamodb_table.alicloud_users.arn,]",
        'Effect="Allow"Action=["dynamodb:GetItem"]Resource=aws_dynamodb_table.config.arn',
        'Effect="Allow"Action=["ssm:GetParameter"]Resource=local.provider_ssm_parameter_arns',
        *_ECR,
    ],
    ("agent_vending.tf", "agent_vend_exec"): [
        _KILL,
        _LOGS,
        'Effect="Allow"Action=["dynamodb:GetItem"]Resource=['
        "aws_dynamodb_table.access_requests.arn,aws_dynamodb_table.grant_tombstones.arn,"
        "aws_dynamodb_table.token_family_tombstones.arn,]",
        'Effect="Allow"Action=["dynamodb:PutItem"]Resource=aws_dynamodb_table.agent_issuances.arn',
        'Effect="Allow"Action=["ssm:GetParameter"]Resource=local.agent_vendor_external_id_arn',
        'Effect="Allow"Action=["ssm:GetParameter"]Resource=local.agent_vend_ssm_parameter_arns',
        'Effect="Allow"Action=["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]'
        'Resource="arn:aws:iam::*:role/cab-agent-vendor"',
        *_ECR,
    ],
}


def _current(filename: str, resource_name: str) -> list[str]:
    body = _block(no_comments(tf_text(filename)), "aws_iam_role_policy", resource_name)
    return [re.sub(r"\s+", "", s) for s in policy_statements(body)]


@pytest.mark.parametrize("key", sorted(PRE_SANDBOX_STATEMENTS), ids=lambda k: k[1])
def test_every_pre_sandbox_statement_is_still_present_unchanged(key):
    current = _current(*key)

    for statement in PRE_SANDBOX_STATEMENTS[key]:
        assert statement in current, (
            f"{key[1]}: a statement that existed before the sandbox gate was removed or edited in place. "
            "The release plan policy counts that as a removal and refuses the deploy; "
            f"add a NEW statement instead.\n  missing: {statement}"
        )
