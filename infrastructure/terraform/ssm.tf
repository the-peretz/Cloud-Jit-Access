# Provision the SecureString outside Terraform. Only the trusted boundary
# receives its name. No parameter resource or data source reads its value.
variable "broker_secret_path" {
  type        = string
  description = "SSM SecureString containing the active confidential OIDC client secret"
  default     = "/cloud-access-bot/jumpcloud-broker-client-secret"

  validation {
    condition     = can(regex("^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$", var.broker_secret_path))
    error_message = "Use an absolute SSM parameter path without wildcard characters."
  }
}

locals {
  broker_secret_arn = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter${var.broker_secret_path}"
}
