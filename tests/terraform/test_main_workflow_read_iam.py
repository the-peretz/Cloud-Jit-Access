"""The main Lambda's role reads ONE workflow row by key for the Auto-Approved notice.

`services.submission_delivery._deciding_workflow_name` -> `core.workflow_store.get_workflow` is a keyed
GetItem. `lambda_exec` held only Scan on the workflows table, so the read raised AccessDenied and every
workflow-approved Slack notice silently dropped the workflow's name (2026-11-08).

The grant is a NEW standalone `aws_iam_role_policy`, never a widened statement: scripts/plan_policy.py counts
a widened statement as a removal and refuses a deploy that moves image_digest. It stays READ ONLY: the Slack
bot applies workflows and never authors one.
"""

import re

from scripts.plan_policy import evaluate
from tests.terraform._hcl import all_tf_text, block, no_comments, policy_statements, tf_text

POLICY = "lambda_exec_workflow_read"
GET_STATEMENT = 'Effect="Allow"Action=["dynamodb:GetItem"]Resource=aws_dynamodb_table.workflows.arn'
SCAN_STATEMENT = 'Effect="Allow"Action=["dynamodb:Scan"]Resource=aws_dynamodb_table.workflows.arn'
WRITE_ACTIONS = ("PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem")


def _body(resource_name):
    return block(no_comments(tf_text("iam.tf")), "aws_iam_role_policy", resource_name)


def _statements(resource_name):
    return [re.sub(r"\s+", "", s) for s in policy_statements(_body(resource_name))]


def test_the_get_grant_is_its_own_resource_with_exactly_one_scoped_statement():
    assert _statements(POLICY) == [GET_STATEMENT]


def test_the_get_grant_is_attached_to_the_main_role():
    assert re.search(r"role\s*=\s*aws_iam_role\.lambda_exec\.id", _body(POLICY))


def test_the_existing_scan_statement_is_untouched():
    statements = _statements("lambda_exec_policy")
    assert SCAN_STATEMENT in statements
    assert not any("workflows" in s and "GetItem" in s for s in statements), (
        "GetItem must be a NEW resource, not a widened statement"
    )


def test_the_main_role_still_cannot_write_a_workflow():
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for match in re.finditer(r'resource "aws_iam_role_policy" "([^"]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", match.group(1))
            if not re.search(r"role\s*=\s*aws_iam_role\.lambda_exec\.id", body):
                continue
            for statement in policy_statements(body):
                if "aws_dynamodb_table.workflows" in statement:
                    assert not any(action in statement for action in WRITE_ACTIONS), (filename, match.group(1))


def test_the_policy_names_do_not_collide_with_existing_ones():
    names = []
    for text in all_tf_text().values():
        names += re.findall(r'resource "aws_iam_role_policy" "([^"]+)"', no_comments(text))
    assert len(names) == len(set(names))


def test_creating_the_policy_beside_a_digest_move_trips_no_release_rule():
    image = "900000001001.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot@sha256:"
    plan = {
        "resource_changes": [
            {
                "address": "aws_lambda_function.main",
                "type": "aws_lambda_function",
                "name": "main",
                "mode": "managed",
                "change": {
                    "actions": ["update"],
                    "before": {"image_uri": image + "1" * 64},
                    "after": {"image_uri": image + "2" * 64},
                },
            },
            {
                "address": f"aws_iam_role_policy.{POLICY}",
                "type": "aws_iam_role_policy",
                "name": POLICY,
                "mode": "managed",
                "change": {"actions": ["create"], "before": None, "after": {"name": POLICY, "policy": "{}"}},
            },
        ]
    }
    assert [v for v in evaluate(plan, legacy_image_uri="warn") if v.address.endswith(POLICY)] == []
