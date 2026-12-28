mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}
mock_provider "aws" {
  alias = "chatbot"
}
mock_provider "random" {}
mock_provider "archive" {}

variables {
  release_commit     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  aws_account_id     = "123456789012"
  route53_zone_id    = "ZEXAMPLE123"
  site_domain        = "console.example.com"
  api_domain         = "api.example.com"
  slack_workspace_id = "T01ABCDEFGH"
  spa_bucket_name    = "example-console-bucket"
  ops_email          = "ops@example.com"
  image_digest       = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  identity = {
    issuer                 = "https://id.example.com"
    client_id              = "example-broker"
    authorization_endpoint = "https://id.example.com/authorize"
    token_endpoint         = "https://id.example.com/token"
    jwks_uri               = "https://id.example.com/keys"
  }
  initial_access = {
    admin_users      = ["U01ABCDEFGH"]
    admin_emails     = ["admin@example.com"]
    approval_channel = "C01ABCDEFGH"
    reviewed_by      = "reviewer@example.com"
  }
}

run "private_defaults" {
  command = plan
  assert {
    condition     = length(aws_iam_role_policy.console_identity) == 0
    error_message = "Terraform-managed deployments must not grant console credential writes."
  }
  assert {
    condition     = !jsondecode(aws_s3_object.runtime.content).allowTestTokenInjection && jsondecode(aws_s3_object.runtime.content).apiBaseUrl == "https://api.example.com"
    error_message = "Only production console settings may be published."
  }
  assert {
    condition     = length(aws_dynamodb_table_item.initial_authority) == 5 && jsondecode(aws_dynamodb_table_item.initial_ruleset.item).default_action.S == "deny" && !jsondecode(aws_dynamodb_table_item.initial_authority["auto_approve"].item).value.BOOL
    error_message = "Initial access must require explicit policy and approval."
  }
  assert {
    condition     = length(aws_lambda_function.github_authority) == 0 && length(aws_iam_role.cab_ci_plan) == 0 && length(var.jit_providers) == 0
    error_message = "Fresh installations must exclude optional integrations."
  }
}

run "reject_empty_administrators" {
  command = plan
  variables {
    initial_access = {
      admin_users      = []
      admin_emails     = []
      approval_channel = "C01ABCDEFGH"
      reviewed_by      = "reviewer@example.com"
    }
  }
  expect_failures = [var.initial_access]
}

run "all_vendors" {
  command = plan
  variables {
    risk_approvals = {
      permissions = ["Admin*", "write"]
      accounts    = ["123456789012", "R_example"]
      max_hours   = 4
    }
    route53_zone_id                   = null
    jit_providers                     = ["aws", "tencent", "alicloud"]
    flag_provider_grant_via_worker    = true
    flag_provider_revoke_via_worker   = true
    flag_provider_aws_gov             = true
    provision_oci_lane                = true
    provision_gcp_lane                = true
    flag_provider_oci                 = true
    flag_provider_gcp                 = true
    github_app_id                     = "1234567"
    github_organization_id            = "87654321"
    github_organization_login         = "example-org"
    github_installation_id            = "12345678"
    github_app_private_key_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:github-app-key-AbCdEf"
    flag_github_jit_workers_enabled   = true
    flag_github_jit_accept_requests   = true
    flag_github_jit_grant_enabled     = true
    identity = {
      mode                   = "jumpcloud"
      issuer                 = "https://id.example.com"
      client_id              = "example-broker"
      authorization_endpoint = "https://id.example.com/authorize"
      token_endpoint         = "https://id.example.com/token"
      jwks_uri               = "https://id.example.com/keys"
    }
  }
  assert {
    condition = alltrue([
      for env in [
        aws_lambda_function.main.environment[0].variables,
        aws_lambda_function.api.environment[0].variables,
        aws_lambda_function.slack_boundary.environment[0].variables,
        aws_lambda_function.github_authority[0].environment[0].variables,
      ] : env.RISK_APPROVALS == jsonencode(var.risk_approvals)
    ])
    error_message = "Every approval entry point must receive the same risk policy."
  }
  assert {
    condition     = length(aws_route53_record.platform) == 0 && length(aws_lambda_function.gcp_lane) == 1 && length(aws_lambda_function.oci_lane) == 1 && length(aws_lambda_function.github_authority) == 1
    error_message = "External DNS and all configured workers must coexist."
  }
  assert {
    condition     = length(local.initial_documents) == 7 && contains(keys(local.operator_settings), "jumpcloud_issuer") && !contains(keys(local.operator_settings), "oidc_broker")
    error_message = "Use the selected identity provider and initialize GitHub authority."
  }
}

run "console_identity" {
  command = plan
  variables {
    console_oidc_issuers = { "https://id.example.com" = ["keys.example.com"] }
  }
  assert {
    condition     = length(aws_iam_role_policy.console_identity) == 1 && length(jsondecode(aws_iam_role_policy.console_identity[0].policy).Statement[0].Resource) == 2
    error_message = "Only the pending and active identity parameters should be managed by the trusted boundary."
  }
}

run "reject_untrusted_issuer_format" {
  command = plan
  variables {
    console_oidc_issuers = { "http://id.example.com" = [] }
  }
  expect_failures = [var.console_oidc_issuers]
}


run "risk_unknown" {
  command = plan
  variables {
    risk_approvals = { permission = ["Admin*"] }
  }
  expect_failures = [var.risk_approvals]
}


run "risk_fraction" {
  command = plan
  variables {
    risk_approvals = { max_hours = 2.5 }
  }
  expect_failures = [var.risk_approvals]
}


run "risk_numeric_id" {
  command = plan
  variables {
    risk_approvals = { accounts = [123456789012] }
  }
  expect_failures = [var.risk_approvals]
}


run "risk_empty" {
  command = plan
  variables {
    risk_approvals = { permissions = [] }
  }
  expect_failures = [var.risk_approvals]
}


run "risk_oversized" {
  command = plan
  variables {
    risk_approvals = { accounts = [join("", [for i in range(400) : "a"])] }
  }
  expect_failures = [var.risk_approvals]
}
