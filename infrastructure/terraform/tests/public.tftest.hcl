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
    condition = alltrue([for policy in [
      length(aws_iam_role_policy.github_broker_grant_exec),
      length(aws_iam_role_policy.github_broker_revoke_exec),
      length(aws_iam_role_policy.github_broker_sync_exec),
      length(aws_iam_role_policy.github_team_broker_grant_exec),
      length(aws_iam_role_policy.github_team_broker_revoke_exec),
      length(aws_iam_role_policy.grant_worker_azure_recheck)
    ] : policy == 0])
    error_message = "Optional brokers must never install an empty secret resource list, and Azure checks require opt-in."
  }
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
    condition     = length(aws_lambda_function.github_authority) == 0 && length(aws_iam_role.cab_ci_plan) == 0 && length(var.jit_providers) == 0 && length(aws_lambda_function.azure_lane) == 0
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
      accounts    = ["123456789012", "123456789"]
      max_hours   = 4
    }
    route53_zone_id                 = null
    jit_providers                   = ["aws", "tencent", "alicloud"]
    flag_provider_grant_via_worker  = true
    flag_provider_revoke_via_worker = true
    flag_provider_aws_gov           = true
    provision_oci_lane              = true
    provision_gcp_lane              = true
    flag_provider_oci               = true
    flag_provider_gcp               = true
    github_organizations = [for i in ["1", "2"] : {
      organization_id        = "8765432${i}"
      login                  = "example-org${i}"
      installation_id        = "1234567${i}"
      app_id                 = "123456${i}"
      private_key_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:github-app-key-${i}AbCdEf"
    }]
    github_team_organization_id   = "87654321"
    github_blocked_team_ids       = ["2345"]
    github_blocked_team_names     = { "2345" = "Protected" }
    flag_github_jit_team_requests = true
    provision_azure_lane          = true
    flag_provider_azure_primary   = true
    azure_source_domains          = ["users.example.com"]
    azure_tenants = {
      azure-primary = {
        tenant_id   = "11111111-1111-1111-1111-111111111111"
        client_id   = "22222222-2222-2222-2222-222222222222"
        user_domain = "tenant.example.com"
      }
    }
    provider_settings = {
      azure_primary_role_ids    = jsonencode({ Reader = "acdd72a7-3385-48ef-bd42-f606fba81ae7" })
      azure_primary_role_limits = jsonencode({ Reader = { max_hours = 1 } })
      gcp_excluded_folder_ids   = jsonencode(["1003"])
    }
    flag_github_jit_workers_enabled = true
    flag_github_jit_accept_requests = true
    flag_github_jit_grant_enabled   = true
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
    condition = alltrue([for org in var.github_organizations :
      local.initial_documents["github_installation#${org.organization_id}"].M.installation_id.S == org.installation_id &&
      contains(keys(local.initial_hashes), "github_installation#${org.organization_id}")
    ])
    error_message = "Each installation needs its own protected seed and provenance."
  }
  assert {
    condition = alltrue([for env in [
      aws_lambda_function.azure_lane[0].environment[0].variables,
      aws_lambda_function.grant_worker.environment[0].variables,
      aws_lambda_function.revoke.environment[0].variables
    ] : env.AZURE_SOURCE_DOMAINS == "users.example.com" && jsondecode(env.AZURE_TENANT_IDS)["azure-primary"] == var.azure_tenants["azure-primary"].tenant_id])
    error_message = "Use the same Azure caller and lane settings."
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
    condition     = length(local.initial_documents) == 9 && local.initial_documents["duration_catalog#github-team"].M.member.M.maximum_hours.N == "1" && contains(keys(local.operator_settings), "jumpcloud_issuer") && !contains(keys(local.operator_settings), "oidc_broker")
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


run "team_name_rules_within_the_combined_limit" {
  command = plan
  variables {
    github_blocked_team_reserved_names = [join("", [for i in range(160) : "a"])]
    github_blocked_team_slugs          = [join("", [for i in range(160) : "b"])]
  }
}


run "team_name_rules_over_the_combined_limit" {
  command = plan
  variables {
    github_blocked_team_reserved_names = [join("", [for i in range(200) : "a"])]
    github_blocked_team_slugs          = [join("", [for i in range(200) : "b"])]
  }
  expect_failures = [var.github_blocked_team_name_prefixes]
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


run "risk_approvals_refuses_github_node_ids" {
  command = plan
  variables {
    risk_approvals = { accounts = ["123456789", "R_kgDOExample"] }
  }
  expect_failures = [var.risk_approvals]
}


run "risk_approvals_refuses_older_github_node_ids" {
  command = plan
  variables {
    risk_approvals = { accounts = ["MDEwOlJlcG9zaXRvcnkxMjM0NTY3ODk="] }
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

run "reject_missing_azure_settings" {
  command = plan
  variables {
    flag_provider_azure_dev = true
  }
  expect_failures = [var.provision_azure_lane]
}

run "reject_missing_team_policy" {
  command = plan
  variables {
    flag_github_jit_team_requests = true
  }
  expect_failures = [var.github_team_organization_id, var.github_blocked_team_ids]
}

run "plan_role_reuses_an_existing_oidc_provider" {
  command = plan
  variables {
    github_actions = {
      repository        = "example/repository"
      branch            = "main"
      state_bucket      = "example-state"
      lock_table        = "example-locks"
      oidc_provider_arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  }
  assert {
    condition     = length(aws_iam_openid_connect_provider.github) == 0 && jsondecode(aws_iam_role.cab_ci_plan[0].assume_role_policy).Statement[0].Principal.Federated == var.github_actions.oidc_provider_arn
    error_message = "A supplied provider must be trusted and not created again."
  }
}

run "plan_role_creates_the_oidc_provider_by_default" {
  command = plan
  variables {
    github_actions = {
      repository   = "example/repository"
      branch       = "main"
      state_bucket = "example-state"
      lock_table   = "example-locks"
    }
  }
  assert {
    condition     = length(aws_iam_openid_connect_provider.github) == 1
    error_message = "Without an existing provider the stack creates it."
  }
}
