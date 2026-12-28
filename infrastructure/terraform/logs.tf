# CloudWatch log groups for the Lambda functions.
#
# Lambda auto-creates these on first invocation with no retention (never expire).
# Declaring them here pins a retention period and avoids unbounded log storage cost.
# These already exist live, so they must be imported into state (see below) before
# the first apply — otherwise apply fails with "log group already exists".
#
#   terraform import aws_cloudwatch_log_group.main         /aws/lambda/cloud-access-bot-main
#   terraform import aws_cloudwatch_log_group.revoke       /aws/lambda/cloud-access-bot-revoke
#   terraform import aws_cloudwatch_log_group.agent_vend   /aws/lambda/cloud-access-bot-agent-vend
#   terraform import aws_cloudwatch_log_group.grant_worker /aws/lambda/cloud-access-bot-grant-worker
#   terraform import aws_cloudwatch_log_group.slack_boundary /aws/lambda/cloud-access-bot-slack-boundary

# Customer-managed key for the log groups below (security finding "CloudWatch Log
# Group Not Encrypted with KMS", CWE-311). One key, one alias, shared by every
# group that is encrypted -- see tests/terraform/test_logs_kms.py for which
# groups those are and why the two aws-waf-logs-* groups and api_access are not.
#
# THE KEY POLICY NAMES NO LOG GROUP. The logs service statement is conditioned
# on a log-group ARN PATTERN (every group in this account and region), because
# naming each group would make the key depend on the groups, which depend on
# the key (their kms_key_id is this key's ARN) -- a dependency cycle. The
# account-root statement delegates the rest (key administration, and any human
# who needs kms:Decrypt to read an encrypted group) to IAM.
#
# The writer roles are named in the third statement (see its comment). If
# new events still stop landing in an encrypted group after apply, check that
# statement and the 5-minute association delay first.
#
# NOT count-gated: the flag-gated GitHub groups reference it unconditionally.
resource "aws_kms_key" "logs" {
  description             = "Encrypts the cloud-access-bot CloudWatch log groups"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Id      = "cloud-access-bot-logs"
    Statement = [
      {
        Sid       = "EnableIamPolicies"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*",
        ]
        Resource = "*"
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.aws_region}:${var.aws_account_id}:log-group:*"
          }
        }
      },
      {
        # The roles that write the encrypted groups, by exact ARN. Current AWS
        # guidance has callers of PutLogEvents on a CMK-encrypted group carry
        # these actions, usable only through CloudWatch Logs (ViaService).
        # Granting it up front costs nothing if it proves redundant; omitting
        # it would stop ingest silently, and the release_init_failure metric
        # filters (codedeploy_groups.tf) read these same groups.
        #
        # Lambda writes each group with its function's execution role;
        # slack_access is written with the account-level API Gateway role.
        # The roles do not depend on this key, so naming them is no cycle.
        # api_access and the aws-waf-logs-* groups have no role to name and
        # are not encrypted.
        Sid    = "AllowLogWriterRolesViaCloudWatchLogs"
        Effect = "Allow"
        Principal = {
          AWS = concat([
            aws_iam_role.lambda_exec.arn,
            aws_iam_role.revoke_exec.arn,
            aws_iam_role.agent_vend_exec.arn,
            aws_iam_role.grant_worker_exec.arn,
            aws_iam_role.slack_boundary_exec.arn,
            aws_iam_role.api_role.arn,
            aws_iam_role.deploy_hook_exec.arn,
            aws_iam_role.github_authority_exec.arn,
            aws_iam_role.github_revoke_worker_exec.arn,
            aws_iam_role.github_reconciliation_exec.arn,
            aws_iam_role.apigateway_cloudwatch.arn,
          ], aws_iam_role.oci_lane_exec[*].arn, aws_iam_role.gcp_lane_exec[*].arn, aws_iam_role.access_reviews[*].arn, values(aws_iam_role.siem)[*].arn)
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = "logs.${var.aws_region}.amazonaws.com"
          }
        }
      },
    ]
  })
}

resource "aws_kms_alias" "logs" {
  name          = "alias/cloud-access-bot-logs"
  target_key_id = aws_kms_key.logs.key_id
}

resource "aws_cloudwatch_log_group" "main" {
  name              = "/aws/lambda/${var.main_lambda_function_name}"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_cloudwatch_log_group" "revoke" {
  name              = "/aws/lambda/${var.project_name}-revoke"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# Plan 3 Task 5 (review finding I1): codedeploy_groups.tf's
# release_init_failure metric filter attaches to this group by name
# (each.value.log_group). agent-vend has been invoked in production since
# Phase 2/Task 18, so this group already exists live and MUST be imported
# (see the block comment above) before the first apply that includes this
# resource -- otherwise the apply fails with "log group already exists",
# same reasoning as main/revoke/agent above.
resource "aws_cloudwatch_log_group" "agent_vend" {
  name              = "/aws/lambda/${var.project_name}-agent-vend"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_cloudwatch_log_group" "grant_worker" {
  name              = "/aws/lambda/${var.project_name}-grant-worker"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# Oracle Cloud lane (oci_lane.tf). Declared before the function's first invoke so the group is born KMS-encrypted;
# the function depends on it. A NEW group, so nothing to import.
resource "aws_cloudwatch_log_group" "oci_lane" {
  count = var.provision_oci_lane ? 1 : 0

  name              = "/aws/lambda/${var.project_name}-oci-lane"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# Google Cloud lane (gcp_lane.tf). Declared before the function's first invoke so the group is born KMS-encrypted;
# the function depends on it. A NEW group, so nothing to import.
resource "aws_cloudwatch_log_group" "gcp_lane" {
  count = var.provision_gcp_lane ? 1 : 0

  name              = "/aws/lambda/${var.project_name}-gcp-lane"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# Plan 3 Task 9 (P3-R17), MOVED HERE Task 10 (review M1): slack_boundary has
# been invoked in production since well before Task 9 (it is the function
# every Slack and web request enters), so this group already exists live and
# MUST be imported (see the "import before apply" block comment above)
# before the first apply that includes this resource -- otherwise the apply
# fails with "log group already exists", same reasoning as
# main/revoke/agent/agent_vend/grant_worker above. Task 9 originally placed
# this block after the "must NOT be imported" header below; an operator
# reading that header top-down would conclude this group falls under it,
# which is backwards -- moved here, beside the other import-required groups,
# so the file reads correctly without relying on this resource's own comment
# alone to contradict its neighbour.
resource "aws_cloudwatch_log_group" "slack_boundary" {
  name              = "/aws/lambda/${var.project_name}-slack-boundary"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}


resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${var.project_name}-api"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# HTTP API access logs (aws_apigatewayv2_stage.api_v1_default.access_log_settings).
# NOT on the KMS key: HTTP API v2 access logging is a vended-logs delivery
# (the API Gateway service-linked role holds only logs:*LogDelivery actions),
# the same delivery path as the aws-waf-logs-* groups, and delivery into a
# customer-managed-key group is unconfirmed -- see tests/terraform/test_logs_kms.py.
resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${var.project_name}-api-v1"
  retention_in_days = 30
}

# Slack ingress REST API stage access logs (aws_api_gateway_stage.prod.access_log_settings,
# api_gateway.tf).
resource "aws_cloudwatch_log_group" "slack_access" {
  name              = "/aws/apigateway/${var.project_name}-slack-access"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}
