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

run "empty_seed" {
  command = plan
  assert {
    condition     = length(terraform_data.seed_account) == 0
    error_message = "No default writes."
  }
}

run "inventory" {
  command = plan
  variables {
    initial_accounts = [
      { cloud_provider = "aws", account_id = "111111111111", account_name = "Development" },
      { cloud_provider = "aws-gov", account_id = "222222222222", account_name = "Government" },
      { cloud_provider = "tencent", account_id = "1234567890", account_name = "Example" },
      { cloud_provider = "alicloud", account_id = "1234567890123456", account_name = "Example" },
      { cloud_provider = "oci", account_id = "TEST", account_name = "Test" },
      { cloud_provider = "gcp", account_id = "example-demo", account_name = "Demo" },
      { cloud_provider = "azure-primary", account_id = "33333333-3333-3333-3333-333333333330", account_name = "Example subscription" },
      { cloud_provider = "azure-dev", account_id = "33333333-3333-3333-3333-333333333331", account_name = "Example subscription" },
      { cloud_provider = "azure-research", account_id = "33333333-3333-3333-3333-333333333332", account_name = "Example subscription" },
      { cloud_provider = "github", account_id = "12345678", account_name = "example/demo" },
    ]
    provider_settings = { gcp_role_ids = "{}" }
  }
  assert {
    condition     = length(terraform_data.seed_account) == 10 && aws_dynamodb_table_item.operator["gcp_role_ids"].hash_key == "config_key"
    error_message = "Seed all providers and retain operator-owned settings."
  }
}

run "duplicate_key" {
  command = plan
  variables {
    initial_accounts = [
      { cloud_provider = "aws", account_id = "111111111111", account_name = "Development" },
      { cloud_provider = "tencent", account_id = "111111111111", account_name = "Test" },
    ]
  }
  expect_failures = [var.initial_accounts]
}

run "unknown_provider" {
  command = plan
  variables {
    initial_accounts = [{ cloud_provider = "other", account_id = "111111111111", account_name = "Example" }]
  }
  expect_failures = [var.initial_accounts]
}

run "invalid_id" {
  command = plan
  variables {
    initial_accounts = [{ cloud_provider = "aws", account_id = "not-an-account", account_name = "Example" }]
  }
  expect_failures = [var.initial_accounts]
}

run "reject_extra_fields" {
  command = plan
  variables {
    initial_accounts = [{ cloud_provider = "oci", account_id = "TEST", account_name = "Test", role = "example" }]
  }
  expect_failures = [var.initial_accounts]
}

run "permanent_publication_reservations" {
  command = plan
  assert {
    condition = (
      aws_dynamodb_table.image_reservations.name == "CloudAccess-ImageReservations" &&
      aws_dynamodb_table.image_reservations.hash_key == "image_tag" &&
      aws_dynamodb_table.image_reservations.deletion_protection_enabled &&
      aws_dynamodb_table.image_reservations.point_in_time_recovery[0].enabled &&
      !try(aws_dynamodb_table.image_reservations.ttl[0].enabled, false)
    )
    error_message = "Image reservations must survive ECR expiration."
  }
}
