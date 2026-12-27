
resource "aws_iam_role" "oci_lane_exec" {
  count = var.provision_oci_lane ? 1 : 0

  name = "${var.project_name}-oci-lane-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# EXACTLY three statements (Task 13 ruling F13-2) and nothing else: no DynamoDB bar the kill-switch read, no KMS (the
# provider SecureStrings use the default aws/ssm key, which needs no key grant), no ECR, no invoke, no sts.
resource "aws_iam_role_policy" "oci_lane_exec" {
  count = var.provision_oci_lane ? 1 : 0

  name = "${var.project_name}-oci-lane-policy"
  role = aws_iam_role.oci_lane_exec[0].id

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
      {
        # The two tenancies' API keys, by constructed ARN (never a wildcard): nothing else may read them.
        Effect = "Allow"
        Action = ["ssm:GetParameter"]
        Resource = [
          "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/oci/tenancy/DEFAULT",
          "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/oci/tenancy/TEST",
        ]
      },
    ]
  })
}

resource "aws_lambda_function" "oci_lane" {
  count = var.provision_oci_lane ? 1 : 0

  function_name = "${var.project_name}-oci-lane"
  role          = aws_iam_role.oci_lane_exec[0].arn
  package_type  = "Image"
  # Terraform owns the image; see agent_vending.tf for the full reasoning.
  image_uri = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout   = 30
  # Small on purpose: the lane only signs and issues a few HTTPS requests.
  memory_size = 256
  # The bulkhead. It is deliberately small; grant_worker and revoke keep their own reservations unchanged.
  reserved_concurrent_executions = 3

  image_config {
    command = ["src.app_lane_oci.lambda_handler"]
  }

  environment {
    variables = {
      # Parameter NAMES, not values: IAM is the control (the role above names the two ARNs).
      SSM_OCI_TENANCY_DEFAULT = "/cloud-access-bot/oci/tenancy/DEFAULT"
      SSM_OCI_TENANCY_TEST    = "/cloud-access-bot/oci/tenancy/TEST"
      KILL_SWITCHES_TABLE     = aws_dynamodb_table.kill_switches.name
      OCI_DEFAULT_LABEL       = var.oci_tenancy_labels.DEFAULT
      OCI_TEST_LABEL          = var.oci_tenancy_labels.TEST
      FLAG_PROVIDER_OCI       = tostring(var.flag_provider_oci)
    }
  }

  publish = true

  # The log group exists (and is KMS-encrypted) before the first invoke can create an unencrypted one.
  depends_on = [aws_cloudwatch_log_group.oci_lane]

  lifecycle {
    # CreatedAt/CreatedBy are applied out of band at creation; without the ignore every plan carries a phantom diff.
    ignore_changes = [tags, tags_all]
    precondition {
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...); the Oracle lane has no out-of-band image path."
    }
  }
}

# CodeDeploy owns the version this alias points at (codedeploy_groups.tf). Callers invoke THIS alias.
resource "aws_lambda_alias" "oci_lane_live" {
  count = var.provision_oci_lane ? 1 : 0

  name             = "live"
  description      = "Traffic alias; version owned by CodeDeploy"
  function_name    = aws_lambda_function.oci_lane[0].function_name
  function_version = aws_lambda_function.oci_lane[0].version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

# No retries, ever: a throttled or timed-out invoke is an UNKNOWN outcome the caller resolves, never something
# Lambda may re-run. The config is per qualifier and callers invoke the live alias, so it names the alias.
resource "aws_lambda_function_event_invoke_config" "oci_lane" {
  count = var.provision_oci_lane ? 1 : 0

  function_name          = aws_lambda_function.oci_lane[0].function_name
  qualifier              = aws_lambda_alias.oci_lane_live[0].name
  maximum_retry_attempts = 0
}

# NOTHING PUBLIC MAY INVOKE THE LANE. No aws_lambda_permission exists for it; the only invokers are grant_worker_exec
# and revoke_exec, through their own identity policies below, scoped to exactly the live alias ARN so no caller can
# reach an unreleased version.
resource "aws_iam_role_policy" "grant_worker_oci_lane_invoke" {
  count = var.provision_oci_lane ? 1 : 0

  name = "${var.project_name}-grant-worker-oci-lane-invoke-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_alias.oci_lane_live[0].arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "revoke_oci_lane_invoke" {
  count = var.provision_oci_lane ? 1 : 0

  name = "${var.project_name}-revoke-oci-lane-invoke-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_alias.oci_lane_live[0].arn
      },
    ]
  })
}

# Release alarms: CodeDeploy rolls a lane deployment back on these two. Both dimensions, as for the shared functions
# (codedeploy_groups.tf): FunctionName alone would also count direct version invokes, Resource pins the alias.
resource "aws_cloudwatch_metric_alarm" "oci_lane_errors" {
  count = var.provision_oci_lane ? 1 : 0

  alarm_name          = "${var.project_name}-oci-lane-live-errors"
  alarm_description   = "Any error on ${var.project_name}-oci-lane:live. CodeDeploy rolls a lane deployment back on this."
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
    FunctionName = aws_lambda_function.oci_lane[0].function_name
    Resource     = "${aws_lambda_function.oci_lane[0].function_name}:live"
  }
}

# Reserved concurrency 3 makes a throttle the lane's characteristic failure: callers see it as an unknown outcome.
resource "aws_cloudwatch_metric_alarm" "oci_lane_throttles" {
  count = var.provision_oci_lane ? 1 : 0

  alarm_name          = "${var.project_name}-oci-lane-live-throttles"
  alarm_description   = "Any throttle on ${var.project_name}-oci-lane:live (reserved concurrency 3 exhausted)."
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
    FunctionName = aws_lambda_function.oci_lane[0].function_name
    Resource     = "${aws_lambda_function.oci_lane[0].function_name}:live"
  }
}

# The identity-domain users cache (src/services/oci_identity.py reads it, the revoke function's sync writes it).
# Each role's grant is its OWN policy resource holding ONE new statement, never a widened one: scripts/plan_policy.py
# counts a widened statement as a removal. main and api only RESOLVE a user id (oci_identity.get_user_id, a GetItem),
# so they get GetItem alone; revoke's sync writes the cache and keeps the write actions.
resource "aws_iam_role_policy" "lambda_exec_oci_users" {
  name = "${var.project_name}-lambda-exec-oci-users-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.oci_users.arn]
      },
    ]
  })
}

resource "aws_iam_role_policy" "revoke_oci_users" {
  name = "${var.project_name}-revoke-oci-users-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
          "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan",
        "dynamodb:BatchWriteItem"]
        Resource = [aws_dynamodb_table.oci_users.arn]
      },
    ]
  })
}

resource "aws_iam_role_policy" "api_oci_users" {
  name = "${var.project_name}-api-oci-users-policy"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.oci_users.arn]
      },
    ]
  })
}

# cab-ci-plan carries AWS ReadOnlyAccess (ci_iam.tf), which includes ssm:Get*, and the OCI keys are SecureStrings on
# the default aws/ssm key, which needs no decrypt grant: without this a PR plan could read the private keys. A
# NEW policy resource with explicit Denies (a Deny beats the managed Allow); the trust policy, boundary and the
# ReadOnlyAccess attachment are untouched. Three routes are closed:
#   1. the by-name reads, on the OCI path only (other providers' parameters are refreshed during plan);
#   2. GetParametersByPath on *: it is authorized against the PATH, so a recursive call on / or /cloud-access-bot
#      would return the OCI keys untouched by a path-scoped deny. Nothing in the repo uses it (plan refresh reads by
#      name);
#   3. kms:Decrypt for any parameter ARN under the OCI path (SSM's encryption context), which blocks decryption
#      through every SSM API.

resource "aws_iam_role_policy" "cab_ci_plan_deny_oci_keys" {
  count = var.github_actions == null ? 0 : 1
  name  = "deny-oci-keys"
  role  = aws_iam_role.cab_ci_plan[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Deny"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory"]
        Resource = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/oci/*"
      },
      {
        Effect   = "Deny"
        Action   = ["ssm:GetParametersByPath"]
        Resource = "*"
      },
      {
        Effect   = "Deny"
        Action   = ["kms:Decrypt"]
        Resource = "*"
        Condition = {
          StringLike = {
            "kms:EncryptionContext:PARAMETER_ARN" = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/oci/*"
          }
        }
      },
    ]
  })
}
