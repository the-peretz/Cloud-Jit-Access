# Eligibility resolves the live SCIM group set with a keyed BatchGetItem of the
# groups the rules NAME (core.policy_store.get_scim_group_ids ->
# dynamo.batch_get_scim_group_ids), where it used to Scan the whole table.
#
# One STANDALONE policy per role that already holds Scan on scim_groups, never
# a widened statement: scripts/plan_policy.py counts a widened statement as a
# removal and refuses a release that moves image_digest. ADDITIVE ONLY -- the
# Scan grants stay (the SCIM listing routes still use them), and removing any
# of these would be an expand/contract change. moto does not enforce IAM and
# eligible_permissions returns [] on any exception, so a role missing here
# fails silently as empty pickers;
# tests/terraform/test_scim_groups_batch_get.py enumerates every role that
# scans scim_groups and requires this grant beside it.

# main + revoke share this role (iam.tf lambda_exec_policy)
resource "aws_iam_role_policy" "lambda_exec_scim_groups_batch_get" {
  name = "${var.project_name}-lambda-exec-scim-groups-batch-get-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = aws_dynamodb_table.scim_groups.arn
      },
    ]
  })
}

# the API Lambda (iam.tf api_policy): /v1 and MCP evaluate eligibility
resource "aws_iam_role_policy" "api_scim_groups_batch_get" {
  name = "${var.project_name}-api-scim-groups-batch-get-policy"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = aws_dynamodb_table.scim_groups.arn
      },
    ]
  })
}

# the revoke Lambda (grant_worker.tf revoke_exec)
resource "aws_iam_role_policy" "revoke_exec_scim_groups_batch_get" {
  name = "${var.project_name}-revoke-scim-groups-batch-get-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = aws_dynamodb_table.scim_groups.arn
      },
    ]
  })
}

# the Slack boundary (trusted_authority.tf slack_boundary_exec)
resource "aws_iam_role_policy" "slack_boundary_scim_groups_batch_get" {
  name = "${var.project_name}-slack-boundary-scim-groups-batch-get-policy"
  role = aws_iam_role.slack_boundary_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = aws_dynamodb_table.scim_groups.arn
      },
    ]
  })
}

# the GitHub JIT authority (github_jit.tf github_authority_exec)
resource "aws_iam_role_policy" "github_authority_scim_groups_batch_get" {
  name = "${var.project_name}-github-authority-scim-groups-batch-get-policy"
  role = aws_iam_role.github_authority_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = aws_dynamodb_table.scim_groups.arn
      },
    ]
  })
}
