variable "siem_destinations" {
  description = "Up to two independent audit stream consumers, each with a trusted DNS hostname and a complete Secrets Manager ARN."
  type = map(object({
    host       = string
    secret_arn = string
  }))
  default  = {}
  nullable = false
  validation {
    condition = length(var.siem_destinations) <= 2 && alltrue([
      for name, dest in var.siem_destinations :
      can(regex("^[a-z][a-z0-9-]{0,23}$", name)) &&
      length(dest.host) <= 253 &&
      can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", dest.host)) &&
      can(regex("^arn:aws:secretsmanager:us-east-1:[0-9]{12}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$", dest.secret_arn))
    ])
    error_message = "Use at most two named destinations with lowercase DNS hosts and complete us-east-1 secret ARNs."
  }
}

data "archive_file" "siem" {
  count = length(var.siem_destinations) > 0 ? 1 : 0
  type  = "zip"
  source {
    filename = "siem_export.py"
    content  = file("${path.module}/../../src/siem_export.py")
  }
  source {
    filename = "src/core/provider_catalog.py"
    content  = file("${path.module}/../../src/core/provider_catalog.py")
  }
  output_path = "${path.module}/.build/siem.zip"
}

resource "aws_cloudwatch_log_group" "siem" {
  for_each          = var.siem_destinations
  name              = "/aws/lambda/${var.project_name}-siem-${each.key}"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_sqs_queue" "siem" {
  for_each                  = var.siem_destinations
  name                      = "${var.project_name}-siem-${each.key}-failed"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_iam_role" "siem" {
  for_each = var.siem_destinations
  name     = "${var.project_name}-siem-${each.key}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "siem" {
  for_each = var.siem_destinations
  role     = aws_iam_role.siem[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:ListStreams"]
        Resource = aws_dynamodb_table.audit_log.stream_arn
      },
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = each.value.secret_arn
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.siem[each.key].arn
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.siem[each.key].arn}:*"
      }
    ]
  })
}

resource "aws_lambda_function" "siem" {
  for_each         = var.siem_destinations
  function_name    = "${var.project_name}-siem-${each.key}"
  role             = aws_iam_role.siem[each.key].arn
  runtime          = "python3.13"
  filename         = data.archive_file.siem[0].output_path
  source_code_hash = data.archive_file.siem[0].output_base64sha256
  handler          = "siem_export.handler"
  timeout          = 25
  environment {
    variables = {
      HOST       = each.value.host
      SECRET_ARN = each.value.secret_arn
    }
  }
  depends_on = [aws_iam_role_policy.siem]
}

resource "aws_lambda_event_source_mapping" "siem" {
  for_each                      = var.siem_destinations
  event_source_arn              = aws_dynamodb_table.audit_log.stream_arn
  function_name                 = aws_lambda_function.siem[each.key].arn
  starting_position             = "TRIM_HORIZON"
  batch_size                    = 1
  maximum_retry_attempts        = 3
  maximum_record_age_in_seconds = 86400
  filter_criteria {
    filter {
      pattern = jsonencode({ eventName = ["INSERT"] })
    }
  }
  destination_config {
    on_failure {
      destination_arn = aws_sqs_queue.siem[each.key].arn
    }
  }
}
