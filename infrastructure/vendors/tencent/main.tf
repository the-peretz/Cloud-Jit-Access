terraform {
  backend "s3" { encrypt = true }
  required_version = ">= 1.9"
  required_providers {
    tencentcloud = {
      source  = "tencentcloudstack/tencentcloud"
      version = "~> 1.0"
    }
  }
}

variable "target_account_id" {
  type = string
}

variable "trusted_owner_uin" {
  type        = string
  description = "UIN of the main account that owns the vending sub-account."
  validation {
    condition     = can(regex("^[1-9][0-9]{4,19}$", var.trusted_owner_uin))
    error_message = "Supply a numeric UIN."
  }
}

variable "trusted_uin" {
  type        = string
  description = "Specific vending principal UIN. Verify this is a dedicated subaccount."
  validation {
    condition     = can(regex("^[1-9][0-9]{4,19}$", var.trusted_uin))
    error_message = "Supply a numeric UIN."
  }
}

data "tencentcloud_sts_caller_identity" "current" {}

resource "tencentcloud_cam_role" "vendor" {
  name             = "cab-agent-vendor"
  session_duration = 3600
  document = jsonencode({
    version = "2.0"
    statement = [{
      effect    = "allow"
      principal = { qcs = ["qcs::cam::uin/${var.trusted_owner_uin}:uin/${var.trusted_uin}"] }
      action    = "name/sts:AssumeRole"
    }]
  })
  lifecycle {
    precondition {
      condition     = data.tencentcloud_sts_caller_identity.current.account_id == var.target_account_id
      error_message = "Tencent account differs from the selected target."
    }
  }
}

resource "tencentcloud_cam_policy" "ceiling" {
  name = "cab-agent-ceiling-v1"
  document = jsonencode({
    version = "2.0"
    statement = [
      { effect = "allow", action = jsondecode(file("${path.module}/actions.json")), resource = "*" },
      { effect = "deny", action = ["cam:*", "organization:*"], resource = "*" }
    ]
  })
  depends_on = [tencentcloud_cam_role.vendor]
}

resource "tencentcloud_cam_role_policy_attachment" "vendor" {
  policy_id = tencentcloud_cam_policy.ceiling.id
  role_id   = tencentcloud_cam_role.vendor.id
}

output "role_arn" {
  value = tencentcloud_cam_role.vendor.role_arn
}
