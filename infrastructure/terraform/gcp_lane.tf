# Google Cloud lane (spec 5.2): the isolated executor of every Google IAM call.
#
# A pure executor, copied from oci_lane.tf. It holds no DynamoDB (bar the kill-switch read every function has), no
# Slack and no decision logic. It holds NO Google key at all: it will reach Google through Workload Identity
# Federation, presenting its own AWS identity (no SSM parameter, no stored credential), so its role has no ssm:
# action. Only grant_worker and revoke invoke it, and only through its `live` alias (see the invoke grants below).
# The reserved concurrency of 10 is the bulkhead: a stuck Google call can occupy at most ten executions and can
# never take concurrency from the shared functions.
#
# The lane signs in to Google and makes the project IAM calls. With the two empty federation defaults
# (var.gcp_wif_audience, var.gcp_service_account_email) its readiness reports not ok until the runbook's values are
# set; that is intended while the lane is dark.

resource "aws_iam_role" "gcp_lane_exec" {
  count = var.provision_gcp_lane ? 1 : 0

  name = "${var.project_name}-gcp-lane-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  lifecycle {
    prevent_destroy = true
  }
}

# EXACTLY two statements and nothing else: no DynamoDB bar the kill-switch read, no SSM, no KMS, no ECR, no invoke.
resource "aws_iam_role_policy" "gcp_lane_exec" {
  count = var.provision_gcp_lane ? 1 : 0

  name = "${var.project_name}-gcp-lane-policy"
  role = aws_iam_role.gcp_lane_exec[0].id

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

resource "aws_lambda_function" "gcp_lane" {
  count = var.provision_gcp_lane ? 1 : 0

  function_name = "${var.project_name}-gcp-lane"
  role          = aws_iam_role.gcp_lane_exec[0].arn
  package_type  = "Image"
  # Terraform owns the image; see agent_vending.tf for the full reasoning.
  image_uri = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout   = 30
  # Small on purpose: the lane only signs and issues a few HTTPS requests.
  memory_size = 256
  # The bulkhead. It is deliberately small; grant_worker and revoke each reserve 10 more (10 -> 20), one per lane slot, to cover their lane calls.
  reserved_concurrent_executions = 10

  image_config {
    command = ["src.app_lane_gcp.lambda_handler"]
  }

  environment {
    variables = {
      GCP_ORGANIZATION_ID                   = var.gcp_organization_id
      GCP_WIF_AUDIENCE                      = var.gcp_wif_audience
      GCP_SERVICE_ACCOUNT_EMAIL             = var.gcp_service_account_email
      GCP_ALLOWED_MEMBER_DOMAINS            = join(",", var.gcp_allowed_member_domains)
      GCP_EXPIRY_CEILING_HOURS              = tostring(var.gcp_expiry_ceiling_hours)
      KILL_SWITCHES_TABLE                   = aws_dynamodb_table.kill_switches.name
      FLAG_PROVIDER_GCP                     = tostring(var.flag_provider_gcp)
      FLAG_LANES_GCP_PRUNE_EXPIRED_BINDINGS = tostring(var.flag_lanes_gcp_prune_expired_bindings)
    }
  }

  publish = true

  # The log group exists (and is KMS-encrypted) before the first invoke can create an unencrypted one.
  depends_on = [aws_cloudwatch_log_group.gcp_lane]

  lifecycle {
    # CreatedAt/CreatedBy are applied out of band at creation; without the ignore every plan carries a phantom diff.
    ignore_changes = [tags, tags_all]
    precondition {
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...); the Google lane has no out-of-band image path."
    }
  }
}

# CodeDeploy owns the version this alias points at (codedeploy_groups.tf). Callers invoke THIS alias.
resource "aws_lambda_alias" "gcp_lane_live" {
  count = var.provision_gcp_lane ? 1 : 0

  name             = "live"
  description      = "Traffic alias; version owned by CodeDeploy"
  function_name    = aws_lambda_function.gcp_lane[0].function_name
  function_version = aws_lambda_function.gcp_lane[0].version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

# No retries, ever: a throttled or timed-out invoke is an UNKNOWN outcome the caller resolves, never something
# Lambda may re-run. The config is per qualifier and callers invoke the live alias, so it names the alias.
resource "aws_lambda_function_event_invoke_config" "gcp_lane" {
  count = var.provision_gcp_lane ? 1 : 0

  function_name          = aws_lambda_function.gcp_lane[0].function_name
  qualifier              = aws_lambda_alias.gcp_lane_live[0].name
  maximum_retry_attempts = 0
}

# NOTHING PUBLIC MAY INVOKE THE LANE. No aws_lambda_permission exists for it; the only invokers are grant_worker_exec
# and revoke_exec, through their own identity policies below, scoped to exactly the live alias ARN so no caller can
# reach an unreleased version.
resource "aws_iam_role_policy" "grant_worker_gcp_lane_invoke" {
  count = var.provision_gcp_lane ? 1 : 0

  name = "${var.project_name}-grant-worker-gcp-lane-invoke-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_alias.gcp_lane_live[0].arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "revoke_gcp_lane_invoke" {
  count = var.provision_gcp_lane ? 1 : 0

  name = "${var.project_name}-revoke-gcp-lane-invoke-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_alias.gcp_lane_live[0].arn
      },
    ]
  })
}

# Release alarms: CodeDeploy rolls a lane deployment back on these two. Both dimensions, as for the shared functions
# (codedeploy_groups.tf): FunctionName alone would also count direct version invokes, Resource pins the alias.
resource "aws_cloudwatch_metric_alarm" "gcp_lane_errors" {
  count = var.provision_gcp_lane ? 1 : 0

  alarm_name          = "${var.project_name}-gcp-lane-live-errors"
  alarm_description   = "Any error on ${var.project_name}-gcp-lane:live. CodeDeploy rolls a lane deployment back on this."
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
    FunctionName = aws_lambda_function.gcp_lane[0].function_name
    Resource     = "${aws_lambda_function.gcp_lane[0].function_name}:live"
  }
}

# Reserved concurrency 10 makes a throttle the lane's characteristic failure: callers see it as an unknown outcome.
resource "aws_cloudwatch_metric_alarm" "gcp_lane_throttles" {
  count = var.provision_gcp_lane ? 1 : 0

  alarm_name          = "${var.project_name}-gcp-lane-live-throttles"
  alarm_description   = "Any throttle on ${var.project_name}-gcp-lane:live (reserved concurrency 10 exhausted)."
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
    FunctionName = aws_lambda_function.gcp_lane[0].function_name
    Resource     = "${aws_lambda_function.gcp_lane[0].function_name}:live"
  }
}
