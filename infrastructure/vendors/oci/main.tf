terraform {
  backend "s3" { encrypt = true }
  required_version = ">= 1.9"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "~> 10.1"
    }
  }
}
variable "domain_endpoint" {
  type = string
  validation {
    condition     = can(regex("^https://[a-zA-Z0-9-]+[.]identity[.]oraclecloud[.]com/?$", var.domain_endpoint))
    error_message = "Use the HTTPS Oracle identity domain URL."
  }
}
resource "oci_identity_domains_group" "jit" {
  for_each      = toset(["Admin", "ReadOnly", "Billing"])
  display_name  = "JIT-${each.key}"
  idcs_endpoint = trimsuffix(var.domain_endpoint, "/")
  schemas       = ["urn:ietf:params:scim:schemas:core:2.0:Group"]
  lifecycle { prevent_destroy = true }
}
output "group_ids" {
  value = { for role, group in oci_identity_domains_group.jit : role => group.id }
}
