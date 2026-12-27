terraform {
  backend "s3" { encrypt = true }
  required_version = ">= 1.9"
  required_providers {
    alicloud = {
      source  = "aliyun/alicloud"
      version = "~> 2.8"
    }
  }
}

variable "target_account_id" {
  type = string
}

variable "trusted_account_id" {
  type = string
  validation {
    condition     = can(regex("^[1-9][0-9]{15}$", var.trusted_account_id))
    error_message = "Supply a 16-digit trusted account ID."
  }
}

variable "trusted_ram_user" {
  type    = string
  default = ""
  validation {
    condition     = var.trusted_ram_user == "" ? var.allow_account_root : can(regex("^[a-zA-Z0-9_.@-]+$", var.trusted_ram_user))
    error_message = "Specify the vending RAM user. Root trust requires explicit opt-in."
  }
}

variable "allow_account_root" {
  type    = bool
  default = false
}

data "alicloud_caller_identity" "current" {}

resource "alicloud_ram_role" "vendor" {
  role_name            = "cab-agent-vendor"
  max_session_duration = 3600
  assume_role_policy_document = jsonencode({
    Version = "1"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        RAM = [var.trusted_ram_user == "" ? "acs:ram::${var.trusted_account_id}:root" : "acs:ram::${var.trusted_account_id}:user/${var.trusted_ram_user}"]
      }
    }]
  })
  lifecycle {
    precondition {
      condition     = data.alicloud_caller_identity.current.account_id == var.target_account_id
      error_message = "Alibaba Cloud account differs from the selected target."
    }
  }
}

resource "alicloud_ram_policy" "ceiling" {
  policy_name = "cab-agent-ceiling-v1"
  policy_document = jsonencode({
    Version = "1"
    Statement = [
      { Action = jsondecode(file("${path.module}/actions.json")), Effect = "Allow", Resource = "*" },
      { Action = ["ram:*"], Effect = "Deny", Resource = "*" }
    ]
  })
  depends_on = [alicloud_ram_role.vendor]
}

resource "alicloud_ram_role_policy_attachment" "vendor" {
  policy_name = alicloud_ram_policy.ceiling.policy_name
  policy_type = "Custom"
  role_name   = alicloud_ram_role.vendor.role_name
}

output "role_arn" {
  value = alicloud_ram_role.vendor.arn
}
