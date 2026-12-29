# The Azure lane uses the execution role ARN as the Entra federated subject.
# Each invoker reserves five extra slots to cover the lane's synchronous calls.

resource "aws_iam_role" "azure_lane_exec" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-azure-lane-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "azure_lane_rule_version" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-azure-lane-rule-version"
  role = aws_iam_role.azure_lane_exec[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem"]
      Resource = aws_dynamodb_table.policy_authority.arn
      Condition = {
        "ForAllValues:StringEquals" = {
          "dynamodb:LeadingKeys" = ["ruleset"]
          "dynamodb:Attributes"  = ["authority_key", "version"]
        }
        "Null" = { "dynamodb:Attributes" = "false" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "azure_lane_web_identity" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-azure-lane-web-identity"
  role = aws_iam_role.azure_lane_exec[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sts:GetWebIdentityToken"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role_policy" "azure_lane_exec" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-azure-lane-policy"
  role = aws_iam_role.azure_lane_exec[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The one kill-switch statement every flagged function carries (src/core/kill_switches.py).
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:DescribeTable"]
        Resource = [aws_dynamodb_table.kill_switches.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${var.aws_region}:${var.aws_account_id}:*"
      },
    ]
  })
}

resource "aws_lambda_function" "azure_lane" {
  count = var.provision_azure_lane ? 1 : 0

  function_name = "${var.project_name}-azure-lane"
  role          = aws_iam_role.azure_lane_exec[0].arn
  package_type  = "Image"
  # Terraform owns the image; see agent_vending.tf for the full reasoning.
  image_uri = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout   = 30
  # Small on purpose: the lane only signs and issues a few HTTPS requests.
  memory_size                    = 256
  reserved_concurrent_executions = 5

  image_config {
    command = ["src.app_lane_azure.lambda_handler"]
  }

  environment {
    variables = {
      AZURE_TENANTS                = jsonencode(var.azure_tenants)
      POLICY_AUTHORITY_TABLE       = aws_dynamodb_table.policy_authority.name
      KILL_SWITCHES_TABLE          = aws_dynamodb_table.kill_switches.name
      AZURE_TENANT_IDS             = local.azure_tenant_ids
      AZURE_SOURCE_DOMAINS         = join(",", sort(tolist(var.azure_source_domains)))
      FLAG_PROVIDER_AZURE_PRIMARY  = tostring(var.flag_provider_azure_primary)
      FLAG_PROVIDER_AZURE_DEV      = tostring(var.flag_provider_azure_dev)
      FLAG_PROVIDER_AZURE_RESEARCH = tostring(var.flag_provider_azure_research)
    }
  }

  publish = true

  # The log group exists (and is KMS-encrypted) before the first invoke can create an unencrypted one.
  depends_on = [aws_cloudwatch_log_group.azure_lane]

  lifecycle {
    # CreatedAt/CreatedBy are applied out of band at creation; without the ignore every plan carries a phantom diff.
    ignore_changes = [tags, tags_all]
    precondition {
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...); the Azure lane has no out-of-band image path."
    }
  }
}

# CodeDeploy owns the version this alias points at (codedeploy_groups.tf). Callers invoke THIS alias.
resource "aws_lambda_alias" "azure_lane_live" {
  count = var.provision_azure_lane ? 1 : 0

  name             = "live"
  description      = "Traffic alias; version owned by CodeDeploy"
  function_name    = aws_lambda_function.azure_lane[0].function_name
  function_version = aws_lambda_function.azure_lane[0].version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

# No retries, ever: a throttled or timed-out invoke is an UNKNOWN outcome the caller resolves, never something
# Lambda may re-run. The config is per qualifier and callers invoke the live alias, so it names the alias.
resource "aws_lambda_function_event_invoke_config" "azure_lane" {
  count = var.provision_azure_lane ? 1 : 0

  function_name          = aws_lambda_function.azure_lane[0].function_name
  qualifier              = aws_lambda_alias.azure_lane_live[0].name
  maximum_retry_attempts = 0
}

# NOTHING PUBLIC MAY INVOKE THE LANE. No aws_lambda_permission exists for it; the only invokers are grant_worker_exec
# and revoke_exec, through their own identity policies below, scoped to exactly the live alias ARN so no caller can
# reach an unreleased version.
resource "aws_iam_role_policy" "grant_worker_azure_lane_invoke" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-grant-worker-azure-lane-invoke-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_alias.azure_lane_live[0].arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "revoke_azure_lane_invoke" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-revoke-azure-lane-invoke-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_alias.azure_lane_live[0].arn
      },
    ]
  })
}

# Release alarms: CodeDeploy rolls a lane deployment back on these two. Both dimensions, as for the shared functions
# (codedeploy_groups.tf): FunctionName alone would also count direct version invokes, Resource pins the alias.
resource "aws_cloudwatch_metric_alarm" "azure_lane_errors" {
  count = var.provision_azure_lane ? 1 : 0

  alarm_name          = "${var.project_name}-azure-lane-live-errors"
  alarm_description   = "Any error on ${var.project_name}-azure-lane:live. CodeDeploy rolls a lane deployment back on this."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  period              = 60
  threshold           = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  statistic           = "Sum"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    FunctionName = aws_lambda_function.azure_lane[0].function_name
    Resource     = "${aws_lambda_function.azure_lane[0].function_name}:live"
  }
}

# Reserved concurrency 5 makes a throttle the lane's characteristic failure: callers see it as an unknown outcome.
resource "aws_cloudwatch_metric_alarm" "azure_lane_throttles" {
  count = var.provision_azure_lane ? 1 : 0

  alarm_name          = "${var.project_name}-azure-lane-live-throttles"
  alarm_description   = "Any throttle on ${var.project_name}-azure-lane:live (reserved concurrency 5 exhausted)."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  period              = 60
  threshold           = 1
  metric_name         = "Throttles"
  namespace           = "AWS/Lambda"
  statistic           = "Sum"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    FunctionName = aws_lambda_function.azure_lane[0].function_name
    Resource     = "${aws_lambda_function.azure_lane[0].function_name}:live"
  }
}
