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

run "siem_off" {
  command = plan
  assert {
    condition     = !aws_dynamodb_table.audit_log.stream_enabled && length(aws_lambda_function.siem) == 0 && length(aws_sqs_queue.siem) == 0 && length(aws_lambda_event_source_mapping.siem) == 0
    error_message = "Export must be opt in."
  }
}

run "siem_on" {
  command = plan
  variables {
    siem_destinations = {
      first  = { host = "logs.example.org", secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:first-ABCDEF" }
      second = { host = "logs.example.com", secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:second-ABCDEF" }
    }
  }
  assert {
    condition     = toset([for source in data.archive_file.siem[0].source : source.filename]) == toset(["siem_export.py", "src/core/provider_catalog.py"])
    error_message = "The standalone worker needs the canonical provider catalog."
  }
  assert {
    condition = aws_dynamodb_table.audit_log.stream_enabled && aws_dynamodb_table.audit_log.stream_view_type == "NEW_IMAGE" && length(aws_lambda_function.siem) == 2 && alltrue([
      for key, dest in var.siem_destinations :
      aws_lambda_function.siem[key].environment[0].variables["HOST"] == dest.host &&
      aws_lambda_function.siem[key].environment[0].variables["SECRET_ARN"] == dest.secret_arn &&
      aws_lambda_event_source_mapping.siem[key].batch_size == 1 &&
      aws_lambda_event_source_mapping.siem[key].maximum_retry_attempts == 3 &&
      length(aws_lambda_event_source_mapping.siem[key].destination_config[0].on_failure) == 1 &&
      aws_sqs_queue.siem[key].sqs_managed_sse_enabled
    ])
    error_message = "Keep destinations and retries isolated."
  }
}

run "reject_url" {
  command = plan
  variables {
    siem_destinations = {
      first = { host = "http://logs.example.org", secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:first-ABCDEF" }
    }
  }
  expect_failures = [var.siem_destinations]
}
