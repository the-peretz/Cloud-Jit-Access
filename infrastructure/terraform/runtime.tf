variable "identity" {
  description = "Public OIDC metadata only. Supply the secret separately in SSM."
  type = object({
    mode                   = optional(string, "oidc")
    issuer                 = string
    client_id              = string
    authorization_endpoint = string
    token_endpoint         = string
    jwks_uri               = string
    email_claim            = optional(string, "email")
    email_verified_claim   = optional(string, "email_verified")
  })
  validation {
    condition = contains(["oidc", "jumpcloud"], var.identity.mode) && alltrue([for url in [var.identity.issuer, var.identity.authorization_endpoint, var.identity.token_endpoint, var.identity.jwks_uri] :
      can(regex("^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^?#@[:space:]]*)?$", url))
    ]) && alltrue([for field in [var.identity.client_id, var.identity.email_claim, var.identity.email_verified_claim] : trimspace(field) != ""])
    error_message = "Supply HTTPS identity endpoints without credentials, queries or fragments and a non-empty client ID and claim names."
  }
}

variable "initial_access" {
  description = "First-install administrator inventory. Use the protected admin API for later changes."
  type = object({
    reviewed_by      = string
    admin_emails     = set(string)
    admin_users      = set(string)
    approval_channel = string
  })
  validation {
    condition = (
      length(var.initial_access.admin_emails) > 0 && length(var.initial_access.admin_users) > 0 &&
      trimspace(var.initial_access.reviewed_by) != "" &&
      can(regex("^C[A-Z0-9]{7,}$", var.initial_access.approval_channel)) &&
      alltrue([for email in var.initial_access.admin_emails : can(regex("^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+[.][a-zA-Z]+$", email))]) &&
      alltrue([for id in var.initial_access.admin_users : can(regex("^[UW][A-Z0-9]{7,}$", id))])
    )
    error_message = "Provide reviewed admin email addresses, Slack user IDs and an approval channel ID."
  }
}

locals {
  operator_settings = merge({
    api_base_url     = "https://${var.api_domain}"
    approval_channel = var.initial_access.approval_channel
    console_base_url = "https://${var.site_domain}"
    }, var.provider_settings,
    var.identity.mode == "jumpcloud" ? tomap({
      jumpcloud_issuer                 = var.identity.issuer
      jumpcloud_broker_client_id       = var.identity.client_id
      jumpcloud_jwks_url               = var.identity.jwks_uri
      jumpcloud_authorization_endpoint = var.identity.authorization_endpoint
      jumpcloud_token_endpoint         = var.identity.token_endpoint
    }) : tomap({ oidc_broker = jsonencode(var.identity) }),
    var.isb_m2m_role_arn == "" ? {} : { isb_m2m_role_arn = var.isb_m2m_role_arn },
    var.aws_org_role_arn == "" ? {} : { aws_org_role_arn = var.aws_org_role_arn }
  )
  admin_emails = sort(tolist(var.initial_access.admin_emails))
  admin_users  = sort(tolist(var.initial_access.admin_users))
  initial_ruleset = {
    default_action = "deny"
    rules          = []
    version        = 1
  }
  github_installations = { for org in var.github_organizations : "github_installation#${org.organization_id}" => {
    organization_id = org.organization_id
    installation_id = org.installation_id
  } }
  github_limits = { for role in ["read", "triage", "write", "maintain", "admin"] :
    role => { maximum_hours = var.github_max_hours, default_hours = 1 }
  }
  github_catalogs = {
    "duration_catalog#github"      = local.github_limits
    "duration_catalog#github-team" = { member = { maximum_hours = var.github_max_hours, default_hours = 1 } }
  }
  initial_documents = merge({
    admin_emails = { L = [for email in local.admin_emails : { S = email }] }
    admin_users  = { L = [for id in local.admin_users : { S = id }] }
    auto_approve = { BOOL = false }
    workflows    = { L = [] }
    ruleset      = { M = { default_action = { S = "deny" }, rules = { L = [] }, version = { N = "1" } } }
    }, { for key, doc in local.github_installations : key => { M = { for k, v in doc : k => { S = v } } } },
    { for key, roles in local.github_catalogs : key => {
      M = { for role, limits in roles : role => {
        M = { for k, v in limits : k => { N = tostring(v) } }
      } }
  } if length(var.github_organizations) > 0 })
  initial_hashes = merge({
    admin_emails = sha256(jsonencode(local.admin_emails))
    admin_users  = sha256(jsonencode(local.admin_users))
    auto_approve = sha256("false")
    workflows    = sha256("[]")
    ruleset      = sha256(jsonencode(local.initial_ruleset))
    }, { for key, doc in local.github_installations : key => sha256(jsonencode(doc)) },
    { for key, roles in local.github_catalogs : key => sha256(jsonencode(roles)) if length(var.github_organizations) > 0 }
  )
}

variable "github_max_hours" {
  description = "First-install repository and team access ceiling"
  type        = number
  default     = 1
  validation {
    condition     = var.github_max_hours >= 1 && var.github_max_hours <= 24 && floor(var.github_max_hours) == var.github_max_hours
    error_message = "Use a whole number of hours from 1 to 24."
  }
}

resource "aws_dynamodb_table_item" "operator" {
  for_each   = local.operator_settings
  table_name = aws_dynamodb_table.config.name
  hash_key   = "config_key"
  item       = jsonencode({ config_key = { S = each.key }, config_value = { S = each.value } })
}

# Bootstrap only on new tables. The live service owns subsequent revisions.
resource "aws_dynamodb_table_item" "initial_authority" {
  for_each   = local.initial_documents
  table_name = aws_dynamodb_table.policy_authority.name
  hash_key   = "authority_key"
  item = jsonencode({
    authority_key  = { S = each.key }
    value          = each.value
    version        = { N = "1" }
    updated_at     = { S = plantimestamp() }
    updated_by     = { S = var.initial_access.reviewed_by }
    content_sha256 = { S = local.initial_hashes[each.key] }
  })
  lifecycle {
    ignore_changes  = [item]
    prevent_destroy = true
  }
}

resource "aws_dynamodb_table_item" "initial_provenance" {
  for_each   = local.initial_hashes
  table_name = aws_dynamodb_table.policy_authority.name
  hash_key   = "authority_key"
  item = jsonencode({
    authority_key = { S = "PROVENANCE#${each.key}" }
    value = { M = {
      source         = { S = "terraform-bootstrap" }
      reviewed_by    = { S = var.initial_access.reviewed_by }
      seeded_at      = { S = plantimestamp() }
      content_sha256 = { S = each.value }
    } }
    version    = { N = "1" }
    updated_at = { S = plantimestamp() }
    updated_by = { S = var.initial_access.reviewed_by }
  })
  lifecycle {
    ignore_changes  = [item]
    prevent_destroy = true
  }
}

resource "aws_dynamodb_table_item" "initial_projection" {
  for_each   = { for key, value in local.initial_documents : key => value if contains(["admin_emails", "admin_users", "auto_approve"], key) }
  table_name = aws_dynamodb_table.config.name
  hash_key   = "config_key"
  item       = jsonencode({ config_key = { S = each.key }, config_value = each.value })
  depends_on = [aws_dynamodb_table_item.initial_authority, aws_dynamodb_table_item.initial_provenance]
  lifecycle {
    ignore_changes = [item]
  }
}

resource "aws_dynamodb_table_item" "initial_ruleset" {
  table_name = aws_dynamodb_table.role_policies.name
  hash_key   = "policy_id"
  item       = jsonencode(merge({ policy_id = { S = "ruleset" } }, local.initial_documents.ruleset.M))
  depends_on = [aws_dynamodb_table_item.initial_authority, aws_dynamodb_table_item.initial_provenance]
  lifecycle {
    ignore_changes = [item]
  }
}
