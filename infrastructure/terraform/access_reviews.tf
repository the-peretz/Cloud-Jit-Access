variable "access_reviews" {
  description = "Optional campaign schedule and dedicated reviewer IAM role names mapped to verified directory identities."
  type = object({
    schedule = optional(string, "rate(1 day)")
    reviewers = map(object({
      email    = string
      slack_id = string
    }))
  })
  default = null
  validation {
    condition = var.access_reviews == null ? true : (
      length(var.access_reviews.reviewers) > 0 && length(jsonencode(var.access_reviews.reviewers)) < 3500 &&
      length(distinct([for name in keys(var.access_reviews.reviewers) : lower(name)])) == length(var.access_reviews.reviewers) &&
      can(regex("^(cron|rate)\\(.+\\)$", var.access_reviews.schedule)) &&
      alltrue([for role, identity in var.access_reviews.reviewers :
        can(regex("^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$", role)) &&
        can(regex("^[^@ ]+@[^@ ]+$", identity.email)) &&
        can(regex("^[UW][A-Z0-9]+$", identity.slack_id))
      ])
    )
    error_message = "Supply a recurring schedule and dedicated, alias-compatible IAM role names with email and Slack ID mappings under 3500 bytes."
  }
}

locals {
  review_enabled = var.access_reviews == null ? 0 : 1
  reviewers      = var.access_reviews == null ? {} : var.access_reviews.reviewers
  review_name    = "${var.project_name}-access-reviews"
}

resource "aws_dynamodb_table" "access_reviews" {
  count        = local.review_enabled
  name         = local.review_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "review_id"
  attribute {
    name = "review_id"
    type = "S"
  }
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  point_in_time_recovery { enabled = true }
}

data "archive_file" "access_reviews" {
  count       = local.review_enabled
  type        = "zip"
  source_file = "${path.module}/../../src/access_reviews.py"
  output_path = "${path.module}/.build/access_reviews.zip"
}

resource "aws_cloudwatch_log_group" "access_reviews" {
  count             = local.review_enabled
  name              = "/aws/lambda/${local.review_name}"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_iam_role" "access_reviews" {
  count = local.review_enabled
  name  = local.review_name
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "access_reviews" {
  count = local.review_enabled
  role  = aws_iam_role.access_reviews[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:ConditionCheckItem"]
        Resource = aws_dynamodb_table.access_requests.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:Scan", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.access_reviews[0].arn
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.access_reviews[0].arn}:*"
      }
    ]
  })
}

resource "aws_lambda_function" "access_reviews" {
  count            = local.review_enabled
  function_name    = local.review_name
  role             = aws_iam_role.access_reviews[0].arn
  runtime          = "python3.13"
  filename         = data.archive_file.access_reviews[0].output_path
  source_code_hash = data.archive_file.access_reviews[0].output_base64sha256
  handler          = "access_reviews.handler"
  timeout          = 300
  publish          = true
  environment {
    variables = {
      REQUESTS  = aws_dynamodb_table.access_requests.name
      REVIEWS   = aws_dynamodb_table.access_reviews[0].name
      REVIEWERS = jsonencode(local.reviewers)
    }
  }
  depends_on = [aws_iam_role_policy.access_reviews]
}

resource "aws_lambda_alias" "access_reviewer" {
  for_each         = local.reviewers
  name             = each.key
  function_name    = aws_lambda_function.access_reviews[0].function_name
  function_version = aws_lambda_function.access_reviews[0].version
}

data "aws_iam_role" "access_reviewer" {
  for_each = local.reviewers
  name     = each.key
}

resource "aws_lambda_permission" "access_reviewer" {
  for_each      = local.reviewers
  function_name = aws_lambda_function.access_reviews[0].function_name
  qualifier     = aws_lambda_alias.access_reviewer[each.key].name
  principal     = data.aws_iam_role.access_reviewer[each.key].arn
  action        = "lambda:InvokeFunction"
}

resource "aws_cloudwatch_event_rule" "access_reviews" {
  count               = local.review_enabled
  name                = local.review_name
  schedule_expression = var.access_reviews.schedule
}

resource "aws_lambda_permission" "access_reviews" {
  count         = local.review_enabled
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.access_reviews[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.access_reviews[0].arn
}

resource "aws_cloudwatch_event_target" "access_reviews" {
  count = local.review_enabled
  rule  = aws_cloudwatch_event_rule.access_reviews[0].name
  arn   = aws_lambda_function.access_reviews[0].arn
  input_transformer {
    input_paths    = { scheduled = "$.time" }
    input_template = "{\"scheduled_time\":<scheduled>}"
  }
  depends_on = [aws_lambda_permission.access_reviews]
}

output "access_review_aliases" {
  value = { for name, alias in aws_lambda_alias.access_reviewer : name => alias.arn }
}
