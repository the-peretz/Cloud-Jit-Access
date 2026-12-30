"""The boundary reads offboarding closures, and can do nothing else to them."""

from tests.terraform._hcl import block, env_block, no_comments, policy_statements, tf_text


def test_the_boundary_may_only_get_the_closure_rows():
    body = block(
        no_comments(tf_text("trusted_authority.tf")), "aws_iam_role_policy", "slack_boundary_sign_in_closures"
    )
    (statement,) = policy_statements(body)

    assert "aws_iam_role.slack_boundary_exec.id" in body
    assert '["dynamodb:GetItem"]' in statement
    assert "aws_dynamodb_table.token_family_tombstones.arn" in statement


def test_the_boundary_is_told_the_table_name():
    environment = env_block(tf_text("trusted_authority.tf"), "slack_boundary")

    assert "TOKEN_FAMILY_TOMBSTONES_TABLE" in environment
