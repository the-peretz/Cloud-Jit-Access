variable "console_oidc_issuers" {
  description = "Opt in to administrator-managed OIDC. Exact trusted issuer URLs mapped to extra discovery endpoint hostnames. Empty restores Terraform sign-in."
  type        = map(set(string))
  default     = {}
  validation {
    condition = length(var.console_oidc_issuers) <= 5 && length(jsonencode(var.console_oidc_issuers)) <= 600 && alltrue([
      for issuer, hosts in var.console_oidc_issuers :
      can(regex("^https://[A-Za-z0-9.-]+[.][a-zA-Z]{2,}(/[a-zA-Z0-9._~-]+)*/?$", issuer)) &&
      alltrue([for host in hosts : can(regex("^[a-z0-9.-]+[.][a-z]{2,}$", host))])
    ])
    error_message = "Choose up to five HTTPS issuers and exact lowercase endpoint hostnames, within 600 characters."
  }
}

locals {
  console_identity_path = "/${var.project_name}/console-oidc"
}

resource "aws_iam_role_policy" "console_identity" {
  count = length(var.console_oidc_issuers) > 0 ? 1 : 0
  name  = "${var.project_name}-console-identity"
  role  = aws_iam_role.slack_boundary_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["ssm:GetParameter", "ssm:PutParameter"]
      Resource = [for slot in ["pending", "active"] :
        "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter${local.console_identity_path}/${slot}"
      ]
    }]
  })
  lifecycle {
    precondition {
      condition     = !startswith(var.broker_secret_path, "${local.console_identity_path}/")
      error_message = "Keep the recovery broker secret separate from console settings."
    }
  }
}
