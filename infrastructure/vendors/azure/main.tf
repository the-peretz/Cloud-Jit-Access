terraform {
  backend "s3" { encrypt = true }
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.10"
    }
  }
}

variable "lane_role_arn" {
  type     = string
  nullable = false
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]{1,48}-azure-lane-role$", var.lane_role_arn))
    error_message = "Supply the exact azure_lane_role_arn output from the platform."
  }
}

variable "create_account_issuer" {
  type     = bool
  default  = false
  nullable = false
}

variable "tenant_id" {
  type     = string
  nullable = false
  validation {
    condition     = var.tenant_id != "00000000-0000-0000-0000-000000000000" && can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.tenant_id))
    error_message = "Use the lowercase Entra tenant GUID."
  }
}

variable "existing_client_id" {
  type    = string
  default = null
  validation {
    condition     = var.existing_client_id == null || (var.existing_client_id != "00000000-0000-0000-0000-000000000000" && can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.existing_client_id)))
    error_message = "Supply a lowercase application client GUID or omit it to create a dedicated registration."
  }
}

variable "user_domain" {
  type     = string
  nullable = false
  validation {
    condition     = length(var.user_domain) <= 253 && can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.user_domain))
    error_message = "Use a lowercase DNS name for the tenant member domain."
  }
}

provider "aws" {
  allowed_account_ids = [split(":", var.lane_role_arn)[4]]
}

provider "azuread" {
  tenant_id = var.tenant_id
}

data "aws_iam_outbound_web_identity_federation" "existing" {
  count = var.create_account_issuer ? 0 : 1
}

resource "aws_iam_outbound_web_identity_federation" "account" {
  count = var.create_account_issuer ? 1 : 0
  lifecycle {
    prevent_destroy = true
  }
}

data "azuread_application" "existing" {
  count     = var.existing_client_id == null ? 0 : 1
  client_id = var.existing_client_id
  lifecycle {
    postcondition {
      condition     = self.sign_in_audience == "AzureADMyOrg"
      error_message = "Use a dedicated single-tenant application."
    }
  }
}

resource "azuread_application_registration" "lane" {
  count            = var.existing_client_id == null ? 1 : 0
  display_name     = "Cloud JIT Azure lane"
  sign_in_audience = "AzureADMyOrg"
}

resource "azuread_service_principal" "lane" {
  count     = var.existing_client_id == null ? 1 : 0
  client_id = azuread_application_registration.lane[0].client_id
}

resource "azuread_application_federated_identity_credential" "lane" {
  application_id = var.existing_client_id == null ? azuread_application_registration.lane[0].id : data.azuread_application.existing[0].id
  display_name   = "cloud-jit-azure-lane"
  issuer         = var.create_account_issuer ? aws_iam_outbound_web_identity_federation.account[0].issuer_identifier : data.aws_iam_outbound_web_identity_federation.existing[0].issuer_identifier
  audiences      = ["api://AzureADTokenExchange"]
  subject        = var.lane_role_arn
}

output "azure_tenant" {
  description = "Value for one entry of the platform azure_tenants map."
  value = {
    tenant_id   = var.tenant_id
    client_id   = var.existing_client_id == null ? azuread_application_registration.lane[0].client_id : var.existing_client_id
    user_domain = var.user_domain
  }
}
