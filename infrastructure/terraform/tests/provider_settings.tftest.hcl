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


run "google_cloud_requires_excluded_folders" {
  command = plan
  variables {
    provision_gcp_lane = true
    flag_provider_gcp  = true
  }
  expect_failures = [var.provider_settings]
}

run "excluded_folders_must_be_folder_ids" {
  command = plan
  variables {
    provider_settings = {
      gcp_excluded_folder_ids = jsonencode(["projects/demo"])
    }
  }
  expect_failures = [var.provider_settings]
}

run "sandbox_requires_a_keep_list" {
  command = plan
  variables {
    flag_sandbox_leases        = true
    sandbox_work_queue_enabled = true
  }
  expect_failures = [var.provider_settings]
}

run "keep_list_entries_must_be_permission_sets" {
  command = plan
  variables {
    provider_settings = {
      sandbox_keep_permission_set_arns = jsonencode(["AdminAccess"])
    }
  }
  expect_failures = [var.provider_settings]
}

run "pool_roles_must_be_a_list" {
  command = plan
  variables {
    provider_settings = {
      sandbox_pool_roles = jsonencode("DevAdminAccess")
    }
  }
  expect_failures = [var.provider_settings]
}

run "idle_check_mode_is_report_or_enforce" {
  command = plan
  variables {
    provider_settings = {
      sandbox_idle_check_mode = jsonencode("delete")
    }
  }
  expect_failures = [var.provider_settings]
}

run "sandbox_and_folder_settings_are_accepted" {
  command = plan
  variables {
    provider_settings = {
      sandbox_keep_permission_set_arns = jsonencode(["arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111", { permission_set_arn = "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111", principal_type = "GROUP", principal_id = "example" }])
      sandbox_pool_roles               = jsonencode(["PowerUserAccess"])
      sandbox_idle_check_mode          = jsonencode("enforce")
      gcp_excluded_folder_ids          = jsonencode(["123", "folders/456"])
    }
  }
}
