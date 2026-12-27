# ISB (Innovation Sandbox on AWS) client wiring for the sandbox lease lane, Plan 2 Task 3.
#
# Every grant here is its OWN aws_iam_role_policy resource and never a widened statement in an existing
# policy: scripts/plan_policy.py compares whole statements, so editing one in place counts as removing it and
# blocks any deploy that moves image_digest (tests/terraform/test_isb_client_terraform.py pins this).

# Only the runtime role reads this externally provisioned SecureString.
locals {
  isb_external_id_path = "/cloud-access-bot/isb-external-id"
  isb_external_id_arn  = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter${local.isb_external_id_path}"
}

resource "aws_iam_role_policy" "revoke_isb_external_id" {
  name = "revoke-read-isb-external-id"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ssm:GetParameter"]
      Resource = local.isb_external_id_arn
    }]
  })
}

# Count-guarded like revoke_assume_org_role (grant_worker.tf): an unguarded statement would emit an empty
# Resource ARN while the variable is unset. The role lives in the ISB hub account and trusts revoke_exec there.
resource "aws_iam_role_policy" "revoke_assume_isb_m2m_role" {
  count = var.isb_m2m_role_arn != "" ? 1 : 0
  name  = "revoke-assume-isb-m2m-role"
  role  = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = var.isb_m2m_role_arn
    }]
  })
}
