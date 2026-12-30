# Optional plan access for an operator-controlled branch.
resource "aws_iam_openid_connect_provider" "github" {
  count          = try(var.github_actions.oidc_provider_arn == "", false) ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  # `thumbprint_list` is Optional + Computed on this provider (verified
  # against the pinned hashicorp/aws 5.100.0 schema) -- NOT required. AWS
  # validates GitHub's OIDC issuer via its own root-CA trust store rather
  # than this value for well-known issuers including GitHub, so the pin is
  # inert either way. Kept, not omitted, only for explicitness: per AWS
  # provider docs, once a thumbprint_list is configured, later REMOVING the
  # argument is a no-op (terraform keeps using the original list) -- so
  # there is no "add it now, drop it later" path once it exists here.
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

# ---------------------------------------------------------------------------
# cab-ci-plan: read-only, plus the state bucket and the lock table
# ---------------------------------------------------------------------------

resource "aws_iam_role" "cab_ci_plan" {
  count                = var.github_actions == null ? 0 : 1
  name                 = "cab-ci-plan"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = try(aws_iam_openid_connect_provider.github[0].arn, var.github_actions.oidc_provider_arn) }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:${var.github_actions.repository}:ref:refs/heads/${var.github_actions.branch}"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cab_ci_plan_readonly" {
  count      = var.github_actions == null ? 0 : 1
  role       = aws_iam_role.cab_ci_plan[0].name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "cab_ci_plan_state" {
  count = var.github_actions == null ? 0 : 1
  name  = "terraform-state"
  role  = aws_iam_role.cab_ci_plan[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadStateObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = ["arn:aws:s3:::${var.github_actions.state_bucket}", "arn:aws:s3:::${var.github_actions.state_bucket}/*"]
      },
      {
        # A PLAN TAKES THE LOCK. Terraform acquires the state lock before
        # reading, so read-only access to the lock table is not enough --
        # the plan fails on PutItem. DeleteItem is how it releases.
        Sid      = "TakeAndReleaseTheStateLock"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource = ["arn:aws:dynamodb:${var.aws_region}:${var.aws_account_id}:table/${var.github_actions.lock_table}"]
      },
    ]
  })
}

# ReadOnlyAccess reads SSM parameter values. A plan refreshes one parameter under /cloud-access-bot/, the
# Terraform-managed origin-verify-secret; the sign-in, Slack and provider secrets are kept from this role.
# The by-name denies list the secret name families, because a Deny cannot say "all but one" without also
# covering unrelated parameters. The kms:Decrypt deny covers every SecureString in these paths, including
# names added later, with origin-verify-secret as its one exception. oci_lane.tf denies the Oracle paths too.
locals {
  ci_plan_parameter_arn = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter"
  ci_plan_denied_parameters = concat(
    [for name in [
      "*/*", "agent-*", "alicloud-*", "isb-*", "jumpcloud-*", "ops-*", "slack-*", "tencent-*",
    ] : "${local.ci_plan_parameter_arn}/cloud-access-bot/${name}"],
    ["${local.ci_plan_parameter_arn}${local.console_identity_path}/*", local.broker_secret_arn],
  )
}

resource "aws_iam_role_policy" "cab_ci_plan_deny_secrets" {
  count = var.github_actions == null ? 0 : 1
  name  = "deny-secrets"
  role  = aws_iam_role.cab_ci_plan[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Deny"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory"]
        Resource = local.ci_plan_denied_parameters
      },
      {
        Effect   = "Deny"
        Action   = ["kms:Decrypt"]
        Resource = "*"
        Condition = {
          StringLike = {
            "kms:EncryptionContext:PARAMETER_ARN" = [
              "${local.ci_plan_parameter_arn}/cloud-access-bot/*",
              "${local.ci_plan_parameter_arn}${local.console_identity_path}/*",
              local.broker_secret_arn,
            ]
          }
          StringNotEquals = {
            "kms:EncryptionContext:PARAMETER_ARN" = "${local.ci_plan_parameter_arn}${aws_ssm_parameter.origin_verify_secret.name}"
          }
        }
      },
    ]
  })
}

output "cab_ci_plan_role_arn" {
  description = "Plan role for the configured branch"
  value       = var.github_actions == null ? null : aws_iam_role.cab_ci_plan[0].arn
}
