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

run "reviews_off" {
  command = plan
  assert {
    condition     = length(aws_lambda_function.access_reviews) == 0 && length(aws_cloudwatch_event_rule.access_reviews) == 0 && length(aws_dynamodb_table.access_reviews) == 0 && length(aws_lambda_permission.access_reviewer) == 0
    error_message = "Reviews must be opt in."
  }
}
run "reviews_on" {
  command = plan
  variables {
    access_reviews = {
      schedule  = "rate(3 hours)"
      reviewers = { independent = { email = "reviewer@example.org", slack_id = "UOTHER" } }
    }
  }
  assert {
    condition     = aws_cloudwatch_event_rule.access_reviews[0].schedule_expression == "rate(3 hours)" && aws_dynamodb_table.access_reviews[0].ttl[0].enabled && aws_lambda_alias.access_reviewer["independent"].name == "independent" && aws_lambda_permission.access_reviewer["independent"].qualifier == "independent" && data.aws_iam_role.access_reviewer["independent"].name == "independent" && aws_lambda_permission.access_reviewer["independent"].action == "lambda:InvokeFunction"
    error_message = "Preserve the requested schedule, TTL and IAM alias binding."
  }
}
