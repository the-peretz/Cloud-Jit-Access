"""Access reviews can record decisions without modifying grants."""

import re

from tests.terraform._hcl import block, no_comments, policy_statements, tf_text


def test_review_worker_has_only_read_access_to_requests():
    text = no_comments(tf_text("access_reviews.tf"))
    statements = policy_statements(block(text, "aws_iam_role_policy", "access_reviews"))
    grants = [s for s in statements if "aws_dynamodb_table.access_requests.arn" in s]
    assert len(statements) == 3 and len(grants) == 1
    assert re.search(r'Action\s*=\s*\["dynamodb:Scan", "dynamodb:ConditionCheckItem"\]', grants[0])
    assert re.search(r"Resource\s*=\s*aws_dynamodb_table.access_requests.arn\s*$", grants[0])
    assert all('Resource = "*"' not in s for s in statements)


def test_review_permission_binds_role_to_same_alias():
    text = no_comments(tf_text("access_reviews.tf"))
    permission = block(text, "aws_lambda_permission", "access_reviewer")
    assert re.search(r"principal\s*=\s*data\.aws_iam_role\.access_reviewer\[each.key\]\.arn\s*$", permission, re.M)
    assert re.search(r"qualifier\s*=\s*aws_lambda_alias\.access_reviewer\[each.key\]\.name\s*$", permission, re.M)
