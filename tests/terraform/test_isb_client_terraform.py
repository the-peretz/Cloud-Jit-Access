"""Terraform wiring for the ISB client (Plan 2, Task 3): ExternalId parameter, revoke env/IAM, additive proof.

Every IAM addition is its own `aws_iam_role_policy` resource. A widened statement counts as a removal
for scripts/plan_policy.py (see test_sandbox_gate_iam_additive.py), so this file pins both that the new
grants are separate resources and that every pre-existing revoke statement is still present, byte for byte.
"""

import re

import pytest

from scripts.plan_policy import evaluate
from tests.terraform._hcl import block, function_block, no_comments, policy_statements, tf_text, all_tf_text

# Statements of the three policies attached to revoke_exec before this task (comments stripped, whitespace
# collapsed). Statements ADDED beside them are fine; editing one in place never is: add a new statement.
PRE_ISB_REVOKE_STATEMENTS = {
    "revoke_exec": [
        'Effect="Allow"Action=["dynamodb:Scan","dynamodb:DescribeTable"]Resource=[aws_dynamodb_table.kill_switches.arn]',
        'Effect="Allow"Action=["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"]Resource="arn:aws:logs:${var.aws_region}:${var.aws_account_id}:*"',
        'Effect="Allow"Action=["dynamodb:GetItem","dynamodb:PutItem","dynamodb:UpdateItem","dynamodb:DeleteItem","dynamodb:Query","dynamodb:Scan","dynamodb:BatchWriteItem"]Resource=[aws_dynamodb_table.accounts.arn,"${aws_dynamodb_table.accounts.arn}/index/*",aws_dynamodb_table.access_requests.arn,"${aws_dynamodb_table.access_requests.arn}/index/*",aws_dynamodb_table.config.arn,aws_dynamodb_table.tencent_users.arn,aws_dynamodb_table.alicloud_users.arn,aws_dynamodb_table.aws_users.arn,aws_dynamodb_table.audit_log.arn,]',
        'Effect="Allow"Action=["dynamodb:BatchGetItem"]Resource=[aws_dynamodb_table.accounts.arn]',
        'Effect="Allow"Action=["dynamodb:Scan","dynamodb:BatchWriteItem"]Resource=aws_dynamodb_table.slack_users.arn',
        'Effect="Allow"Action=["dynamodb:GetItem","dynamodb:Query","dynamodb:Scan"]Resource=[aws_dynamodb_table.scim_users.arn,"${aws_dynamodb_table.scim_users.arn}/index/*",aws_dynamodb_table.scim_groups.arn,aws_dynamodb_table.role_policies.arn,]',
        'Effect="Allow"Action=["dynamodb:Scan"]Resource=aws_dynamodb_table.workflows.arn',
        'Effect="Allow"Action=["dynamodb:GetItem","dynamodb:UpdateItem","dynamodb:Scan"]Resource=aws_dynamodb_table.oauth_tokens.arn',
        'Effect="Allow"Action=["dynamodb:PutItem"]Resource=[aws_dynamodb_table.grant_tombstones.arn,aws_dynamodb_table.token_family_tombstones.arn,]',
        'Effect="Allow"Action=["ssm:GetParameter"]Resource=local.provider_ssm_parameter_arns',
        'Effect="Allow"Action=["ssm:GetParameter"]Resource="arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/slack-bot-token"',
        'Effect="Allow"Action=["scheduler:CreateSchedule","scheduler:DeleteSchedule","scheduler:GetSchedule"]Resource="arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"',
        'Effect="Allow"Action=["iam:PassRole"]Resource=aws_iam_role.scheduler_role.arn',
        'Effect="Allow"Action=["lambda:InvokeFunction"]Resource=[aws_lambda_function.main.arn,aws_lambda_alias.main_live.arn,]',
        'Effect="Allow"Action=["lambda:InvokeFunction"]Resource=[aws_lambda_function.slack_boundary.arn,"${aws_lambda_function.slack_boundary.arn}:*",]',
        'Effect="Allow"Action=["sqs:SendMessage"]Resource=["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-revoke"]',
        'Effect="Allow"Action=["dynamodb:GetItem","dynamodb:Query"]Resource=[local.github_entitlements_table_arn,local.github_catalog_table_arn,]',
        'Effect="Allow"Action=["ecr:GetDownloadUrlForLayer","ecr:BatchGetImage"]Resource=aws_ecr_repository.app.arn',
        'Effect="Allow"Action=["ecr:GetAuthorizationToken"]Resource="*"',
    ],
    "revoke_aws_partitions": [
        'Effect="Allow"Action=["ssm:GetParameter"]Resource=local.aws_partition_grant_ssm_parameter_arns',
        'Effect="Allow"Action=["ssm:GetParameters"]Resource=local.aws_partition_grant_ssm_parameter_arns',
        'Effect="Allow"Action=["dynamodb:GetItem","dynamodb:PutItem","dynamodb:UpdateItem","dynamodb:DeleteItem","dynamodb:Query","dynamodb:Scan","dynamodb:BatchWriteItem"]Resource=[aws_dynamodb_table.aws_gov_users.arn]',
    ],
    "revoke_assume_org_role": [
        'Effect="Allow"Action="sts:AssumeRole"Resource=var.aws_org_role_arn',
    ],
}

_ISB_POLICIES = ("revoke_isb_external_id", "revoke_assume_isb_m2m_role")


def _statements(resource_name, filename):
    body = block(no_comments(tf_text(filename)), "aws_iam_role_policy", resource_name)
    return [re.sub(r"\s+", "", s) for s in policy_statements(body)]


@pytest.mark.parametrize("name", sorted(PRE_ISB_REVOKE_STATEMENTS))
def test_every_pre_isb_revoke_statement_is_still_present_unchanged(name):
    current = _statements(name, "grant_worker.tf")

    for statement in PRE_ISB_REVOKE_STATEMENTS[name]:
        assert statement in current, (
            f"{name}: a statement that existed before the ISB client was removed or edited in place. "
            "The release plan policy counts that as a removal and refuses the deploy; add a NEW statement instead.\n"
            f"  missing: {statement}"
        )


def test_the_isb_m2m_role_variable_defaults_to_empty():
    match = re.search(r'variable "isb_m2m_role_arn" \{(.*?)\n\}', no_comments(tf_text("variables.tf")), re.DOTALL)
    assert match, "variable isb_m2m_role_arn not found"
    body = match.group(1)

    assert re.search(r'default\s*=\s*""', body)
    assert re.search(r"type\s*=\s*string", body)


def test_the_external_id_is_only_referenced_by_path():
    body = no_comments(tf_text("isb_client.tf"))
    assert '"/cloud-access-bot/isb-external-id"' in body
    assert 'resource "aws_ssm_parameter"' not in body
    assert 'data "aws_ssm_parameter"' not in body


def test_revoke_gets_a_count_gated_assume_role_on_exactly_the_isb_role_as_its_own_policy():
    body = block(no_comments(tf_text("isb_client.tf")), "aws_iam_role_policy", "revoke_assume_isb_m2m_role")

    assert 'count = var.isb_m2m_role_arn != "" ? 1 : 0' in body
    assert "role  = aws_iam_role.revoke_exec.id" in body or "role = aws_iam_role.revoke_exec.id" in body
    statements = [re.sub(r"\s+", "", s) for s in policy_statements(body)]
    assert statements == ['Effect="Allow"Action="sts:AssumeRole"Resource=var.isb_m2m_role_arn']


def test_revoke_may_read_only_the_external_id_parameter_through_its_own_policy():
    body = block(no_comments(tf_text("isb_client.tf")), "aws_iam_role_policy", "revoke_isb_external_id")

    assert "role = aws_iam_role.revoke_exec.id" in body or "role  = aws_iam_role.revoke_exec.id" in body
    statements = [re.sub(r"\s+", "", s) for s in policy_statements(body)]
    assert statements == ['Effect="Allow"Action=["ssm:GetParameter"]Resource=local.isb_external_id_arn']


def test_no_other_role_can_read_the_external_id_or_assume_the_isb_role():
    for filename, text in all_tf_text().items():
        if filename in ("isb_client.tf", "variables.tf"):
            continue
        stripped = no_comments(text)
        for needle in ("isb_external_id", "isb_m2m_role_arn", "SSM_ISB_EXTERNAL_ID"):
            # The only other legitimate mention is the revoke function's environment line in lambda.tf.
            if filename == "lambda.tf" and needle in ("isb_external_id", "SSM_ISB_EXTERNAL_ID"):
                continue
            if filename == "runtime.tf" and needle == "isb_m2m_role_arn":
                assert 'resource "aws_iam_' not in stripped
                assert "isb_m2m_role_arn = var.isb_m2m_role_arn" in stripped
                continue
            assert needle not in stripped, f"{filename} mentions {needle}"


def test_only_the_revoke_function_carries_the_external_id_env_var():
    text = no_comments(tf_text("lambda.tf"))
    carriers = [
        name
        for name in re.findall(r'resource "aws_lambda_function" "(\w+)"', text)
        if "SSM_ISB_EXTERNAL_ID" in function_block(text, name)
    ]

    assert carriers == ["revoke"]
    assert re.search(
        r"SSM_ISB_EXTERNAL_ID\s*=\s*local\.isb_external_id_path", function_block(text, "revoke")
    )


def test_the_revoke_manifest_requires_the_external_id_env_var():
    from src.app_revoke import MANIFEST

    assert "SSM_ISB_EXTERNAL_ID" in MANIFEST.required_env


def _digest_move():
    image = "900000001001.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot@sha256:"
    return {
        "address": "aws_lambda_function.main",
        "type": "aws_lambda_function",
        "name": "main",
        "mode": "managed",
        "change": {
            "actions": ["update"],
            "before": {"image_uri": image + "1" * 64},
            "after": {"image_uri": image + "2" * 64},
        },
    }


def _create(address, after):
    resource_type, name = address.split(".")
    return {
        "address": address,
        "type": resource_type,
        "name": name,
        "mode": "managed",
        "change": {"actions": ["create"], "before": None, "after": after},
    }


def test_creating_the_isb_policies_and_parameter_beside_a_digest_move_trips_no_release_rule():
    plan = {
        "resource_changes": [
            _digest_move(),
            _create("aws_ssm_parameter.isb_external_id", {"name": "/cloud-access-bot/isb-external-id"}),
            _create("aws_iam_role_policy.revoke_isb_external_id", {"name": "x", "policy": "{}"}),
            _create("aws_iam_role_policy.revoke_assume_isb_m2m_role", {"name": "y", "policy": "{}"}),
        ]
    }

    violations = [v for v in evaluate(plan, legacy_image_uri="warn") if "isb" in v.address]

    assert violations == []


def test_widening_an_existing_revoke_statement_beside_a_digest_move_is_still_refused():
    """The control: the shape this task avoids really is refused, so the test above is not vacuous."""
    old = '{"Effect":"Allow","Action":["ssm:GetParameter"],"Resource":["a"]}'
    widened = '{"Effect":"Allow","Action":["ssm:GetParameter"],"Resource":["a","b"]}'
    policy = {
        "address": "aws_iam_role_policy.revoke_exec",
        "type": "aws_iam_role_policy",
        "name": "revoke_exec",
        "mode": "managed",
        "change": {
            "actions": ["update"],
            "before": {"policy": '{"Version":"2012-10-17","Statement":[' + old + "]}"},
            "after": {"policy": '{"Version":"2012-10-17","Statement":[' + widened + "]}"},
        },
    }

    violations = evaluate({"resource_changes": [_digest_move(), policy]}, legacy_image_uri="warn")

    assert ("expand_contract", "aws_iam_role_policy.revoke_exec") in {(v.rule, v.address) for v in violations}
