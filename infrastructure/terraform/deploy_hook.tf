
data "archive_file" "deploy_hook" {
  type        = "zip"
  source_dir  = "${path.module}/../../deploy/hook"
  output_path = "${path.module}/.build/deploy_hook.zip"
  excludes    = ["__pycache__"]
}

resource "aws_iam_role" "deploy_hook_exec" {
  name = "${var.project_name}-deploy-hook-exec"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_hook_basic" {
  role       = aws_iam_role.deploy_hook_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "deploy_hook_exec" {
  name = "${var.project_name}-deploy-hook"
  role = aws_iam_role.deploy_hook_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Reporting the verdict IS the contract. CodeDeploy fails a
        # deployment whose hook does not report within one hour. Scoped to
        # this application's deployment groups: no group exists yet in
        # phase 2 (that's Plan 3), but the ARN pattern itself does not
        # require one to exist to be a valid, tighter-than-"*" resource.
        Sid      = "ReportTheVerdict"
        Effect   = "Allow"
        Action   = ["codedeploy:PutLifecycleEventHookExecutionStatus"]
        Resource = ["arn:aws:codedeploy:${var.aws_region}:${var.aws_account_id}:deploymentgroup:${aws_codedeploy_app.releases.name}/*"]
      },
      {
        # GetDeployment reads the git SHA in the description, the
        # applicationName, and the revision DESCRIPTOR handed to
        # GetApplicationRevision below -- it does NOT return the AppSpec
        # body. The two Target calls exist because the hook payload does
        # NOT say which lifecycle event is running -- it is read from
        # lambdaTarget.lifecycleEvents, where exactly one is InProgress.
        # Same deployment-group scoping as above.
        Sid      = "ReadTheDeployment"
        Effect   = "Allow"
        Action   = ["codedeploy:GetDeployment", "codedeploy:GetDeploymentTarget", "codedeploy:ListDeploymentTargets"]
        Resource = ["arn:aws:codedeploy:${var.aws_region}:${var.aws_account_id}:deploymentgroup:${aws_codedeploy_app.releases.name}/*"]
      },
      {
        Sid      = "ReadTheApplicationRevision"
        Effect   = "Allow"
        Action   = ["codedeploy:GetApplicationRevision"]
        Resource = ["arn:aws:codedeploy:${var.aws_region}:${var.aws_account_id}:application:${aws_codedeploy_app.releases.name}"]
      },
      {
        # Scoped to the six shared-image functions this hook probes (the
        # controller's binding function list) and every qualifier of them.
        # InvokeFunction on "*" would let a compromised hook call any
        # function in the account, including the private workers whose
        # entire purpose is a narrow caller set.
        Sid    = "ProbeReadiness"
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = concat(
          [
            "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}",
            "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:*",
          ],
          flatten([
            for name in [
              aws_lambda_function.api.function_name,
              aws_lambda_function.slack_boundary.function_name,
              aws_lambda_function.revoke.function_name,
              aws_lambda_function.agent_vend.function_name,
              aws_lambda_function.grant_worker.function_name,
              ] : [
              "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${name}",
              "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${name}:*",
            ]
          ])
        )
      },
      {
        # The daily reconciler. READ ONLY, deliberately: spec 4.6 says it
        # reports and never deletes, and a role that cannot delete makes
        # that structural rather than a property of the code.
        #
        # R1 (binding): three functions carry Provisioned Concurrency and
        # are reconciled -- the main function (its SAM-generated name),
        # the api function, and slack-boundary. Scoped explicitly rather
        # than a project_name-* wildcard on this action set, matching the
        # PC_RECONCILE_FUNCTIONS list below.
        Sid    = "ReconcileProvisionedConcurrency"
        Effect = "Allow"
        Action = ["lambda:ListProvisionedConcurrencyConfigs", "lambda:GetAlias"]
        Resource = [
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}",
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${aws_lambda_function.api.function_name}",
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${aws_lambda_function.slack_boundary.function_name}",
        ]
      },
      {
        Sid      = "PublishTheAnomalyCount"
        Effect   = "Allow"
        Action   = ["cloudwatch:PutMetricData"]
        Resource = ["*"]
        Condition = {
          StringEquals = { "cloudwatch:namespace" = "CloudAccessBot/Deploy" }
        }
      },
    ]
  })
}

resource "aws_lambda_function" "deploy_hook" {
  function_name = "${var.project_name}-deploy-hook"
  role          = aws_iam_role.deploy_hook_exec.arn
  runtime       = "python3.12"
  handler       = "handler.handler"
  filename      = data.archive_file.deploy_hook.output_path
  # Without this a source change produces a new zip that terraform never
  # notices, and the hook silently keeps running the old code.
  source_code_hash = data.archive_file.deploy_hook.output_base64sha256
  # The readiness probe is a synchronous invoke of a function that may be
  # cold; readiness itself is bounded at ~5s (Plan 3 obligation noted in
  # deploy/hook/handler.py). 120s is generous for one cold start plus a
  # DynamoDB existence check, well above the >= 60s floor.
  timeout     = 120
  memory_size = 256

  environment {
    variables = {
      JIT_RELEASE_PROJECT = var.project_name
      JIT_RELEASE_MAIN    = var.main_lambda_function_name
      # Which functions the daily reconciler checks. A terraform value so
      # adding a function to the release fleet is a variable change, not a
      # code change in the zip. R1 (binding): main, api, slack-boundary --
      # the three functions that carry Provisioned Concurrency. The
      # private workers (grant-worker, revoke, agent-vend) have none.
      PC_RECONCILE_FUNCTIONS = join(",", [
        var.main_lambda_function_name,
        aws_lambda_function.api.function_name,
        aws_lambda_function.slack_boundary.function_name,
      ])
    }
  }

  lifecycle {
    # tags/tags_all: CreatedAt/CreatedBy applied out-of-band at creation; not managed here.
    ignore_changes = [tags, tags_all]
  }
}

resource "aws_cloudwatch_log_group" "deploy_hook" {
  name              = "/aws/lambda/${aws_lambda_function.deploy_hook.function_name}"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# ---------------------------------------------------------------------------
# The CodeDeploy application. NO DEPLOYMENT GROUPS IN THIS PHASE.
# ---------------------------------------------------------------------------

resource "aws_codedeploy_app" "releases" {
  name             = "${var.project_name}-releases"
  compute_platform = "Lambda"
}

# ---------------------------------------------------------------------------
# Daily Provisioned-Concurrency reconciliation (design 4.6)
# ---------------------------------------------------------------------------
#
# `skip_destroy = true` on a PC config means a failed cleanup step leaves an
# old version warm at full price -- about $39/month for one orphaned `main`
# version. This sweep REPORTS it. Deletion stays a reviewed workflow step,
# because a reconciler that deletes is a reconciler that can delete the
# wrong thing at 3am with nobody watching.

resource "aws_cloudwatch_event_rule" "pc_reconcile" {
  name                = "${var.project_name}-pc-reconcile"
  description         = "Daily: exactly one Provisioned Concurrency config per function, on the alias's version"
  schedule_expression = "rate(1 day)"
}

resource "aws_cloudwatch_event_target" "pc_reconcile" {
  rule      = aws_cloudwatch_event_rule.pc_reconcile.name
  target_id = "deploy-hook"
  arn       = aws_lambda_function.deploy_hook.arn
  input     = jsonencode({ "action" = "pc_reconcile" })
}

resource "aws_lambda_permission" "pc_reconcile" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.deploy_hook.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.pc_reconcile.arn
}

resource "aws_cloudwatch_metric_alarm" "pc_reconcile_anomalies" {
  alarm_name          = "${var.project_name}-pc-reconcile-anomalies"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "PcReconcileAnomalies"
  namespace           = "CloudAccessBot/Deploy"
  period              = 86400
  statistic           = "Maximum"
  threshold           = 0
  alarm_description   = "Provisioned Concurrency is on a version the live alias does not serve, or a function was unreadable"
  alarm_actions       = local.ops_alarm_actions
  # notBreaching, not missing: the sweep runs once a day, so most periods
  # have no datapoint and INSUFFICIENT_DATA would page on silence.
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "deploy_hook_errors" {
  alarm_name          = "${var.project_name}-deploy-hook-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "The deploy hook raised. A silently failing hook looks identical to every release being unhealthy."
  alarm_actions       = local.ops_alarm_actions
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.deploy_hook.function_name
  }
}
