# ---------------------------------------------------------------------------
# CodeDeploy deployment groups, alarms, and the hook's invoke grant.
# Release-engineering spec 4.2 ("CodeDeploy resources") and 4.3 ("Alarms").
#
# ONE MAP, ONE ENTRY PER CUT-OVER FUNCTION. Each phase-3 cutover task adds one
# entry here and nothing else in this file changes, so that task's terraform
# plan shows exactly the four or five new resources carrying that function's
# name -- auditable at a glance. Six hand-written blocks would make every
# cutover a diff nobody reads.
#
# The app itself and the hook Lambda are declared in deploy_hook.tf. This
# file only ADDS the deployment groups CodeDeploy needs to actually own
# traffic for a function, plus that function's alarms and the hook's grant
# to invoke it.
# ---------------------------------------------------------------------------

locals {
  release_functions = {
    # Task 5. Private worker: invoked by api_role only, from one MCP tool, on
    # an explicit user action. All-at-once -- there is no human waiting on a
    # gradual shift, and the readiness hook has already proven the version.
    "${var.project_name}-agent-vend" = {
      terraform_key  = "agent_vend"
      log_group      = aws_cloudwatch_log_group.agent_vend.name
      canary         = false
      alarm_duration = false
    }

    # Task 6. Private worker invoked synchronously by main and api on the
    # grant path. All-at-once: the caller is already inside a request and a
    # 5-minute canary would just make half of them slow.
    "${var.project_name}-grant-worker" = {
      terraform_key  = "grant_worker"
      log_group      = aws_cloudwatch_log_group.grant_worker.name
      canary         = false
      alarm_duration = false
    }

    # Task 7. Private worker. Its callers are EventBridge Scheduler (a
    # retrying service) and the SCIM deprovision path. All-at-once.
    "${var.project_name}-revoke" = {
      terraform_key  = "revoke"
      log_group      = aws_cloudwatch_log_group.revoke.name
      canary         = false
      alarm_duration = false
    }

    # Task 8. SLACK PATH (the boundary forwards web and MCP requests here).
    # Canary, and the only alarm class that a private worker does not get:
    # p95 duration, because a slow api is a slow console.
    # Allow more time for API requests than for the Slack acknowledgment path.
    "${var.project_name}-api" = {
      terraform_key         = "api"
      log_group             = aws_cloudwatch_log_group.api.name
      canary                = true
      alarm_duration        = true
      duration_threshold_ms = 5000
    }

    "${var.project_name}-slack-boundary" = {
      terraform_key         = "slack_boundary"
      log_group             = aws_cloudwatch_log_group.slack_boundary.name
      canary                = true
      alarm_duration        = true
      duration_threshold_ms = 12000
    }

    (var.main_lambda_function_name) = {
      terraform_key         = "main"
      log_group             = aws_cloudwatch_log_group.main.name
      canary                = true
      alarm_duration        = true
      duration_threshold_ms = 6000
    }
  }

  slack_path_functions = {
    for name, cfg in local.release_functions : name => cfg if cfg.alarm_duration
  }
}

resource "aws_cloudwatch_metric_alarm" "release_errors" {
  for_each = local.release_functions

  alarm_name          = "${each.key}-live-errors"
  alarm_description   = "Any error on ${each.key}:live. CodeDeploy rolls a deployment back on this."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  period              = 60
  threshold           = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  statistic           = "Sum"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.ops_alarm_actions

  # BOTH dimensions. FunctionName alone would also count the deploy hook's
  # direct version invokes, which are not customer traffic; Resource pins it
  # to the alias every real caller uses (spec 4.3, lesson 3). Every alias in
  # this configuration is literally named "live" (see lambda.tf, api_v1.tf,
  # trusted_authority.tf), so the qualifier is hardcoded rather than looked
  # up through a second map.
  dimensions = {
    FunctionName = each.key
    Resource     = "${each.key}:live"
  }
}

resource "aws_cloudwatch_metric_alarm" "release_duration" {
  for_each = local.slack_path_functions

  alarm_name = "${each.key}-live-duration-p95"
  # P3-R25 (Task 10): per-entry override, default 2500 ms when the entry
  # carries no duration_threshold_ms. See local.release_functions' own
  # comment for why api/slack_boundary/main do not share one number.
  alarm_description   = "p95 duration over ${try(each.value.duration_threshold_ms, 2500)} ms on ${each.key}:live for two minutes."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  period              = 60
  threshold           = try(each.value.duration_threshold_ms, 2500)
  extended_statistic  = "p95"
  metric_name         = "Duration"
  namespace           = "AWS/Lambda"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.ops_alarm_actions

  dimensions = {
    FunctionName = each.key
    Resource     = "${each.key}:live"
  }
}

resource "aws_cloudwatch_log_metric_filter" "release_init_failure" {
  for_each = local.release_functions

  name           = "${each.key}-init-failure"
  log_group_name = each.value.log_group

  # OR of the two strings Lambda actually emits. `?` is CloudWatch Logs filter
  # syntax for "any of these terms", and quoted terms match literally.
  pattern = "?\"Runtime.ImportModuleError\" ?\"FUNCTION_ERROR_INIT_FAILURE\""

  metric_transformation {
    name          = "${each.key}-init-failure"
    namespace     = "CloudAccessBot/Release"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "release_init_failure" {
  for_each = local.release_functions

  alarm_name          = "${each.key}-init-failure"
  alarm_description   = "${each.key} failed at import/init. This is Consequence A's signature."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  period              = 60
  threshold           = 1
  metric_name         = aws_cloudwatch_log_metric_filter.release_init_failure[each.key].metric_transformation[0].name
  namespace           = "CloudAccessBot/Release"
  statistic           = "Sum"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.ops_alarm_actions
}

resource "aws_codedeploy_deployment_group" "this" {
  for_each = local.release_functions

  app_name              = aws_codedeploy_app.releases.name
  deployment_group_name = each.key
  service_role_arn      = aws_iam_role.codedeploy_service.arn
  deployment_config_name = (
    each.value.canary
    ? "CodeDeployDefault.LambdaCanary10Percent5Minutes"
    : "CodeDeployDefault.LambdaAllAtOnce"
  )

  deployment_style {
    deployment_type   = "BLUE_GREEN"
    deployment_option = "WITH_TRAFFIC_CONTROL"
  }

  auto_rollback_configuration {
    enabled = true
    events  = ["DEPLOYMENT_FAILURE", "DEPLOYMENT_STOP_ON_ALARM"]
  }

  # Canary traffic is probabilistic and these alarms may sit in
  # INSUFFICIENT_DATA for the whole window, which CodeDeploy reads as "not
  # firing". That is accepted (spec 4.3): the BeforeAllowTraffic readiness
  # hook is the gate; these are the backstop for what only real traffic shows.
  # Do not respond to a quiet canary by lengthening the window -- add the
  # failure class to readiness instead.
  # ignore_poll_alarm_failure stays FALSE -- if CloudWatch cannot be polled we
  # want the deployment to stop, not to proceed blind.
  alarm_configuration {
    enabled = true
    alarms = compact([
      aws_cloudwatch_metric_alarm.release_errors[each.key].alarm_name,
      aws_cloudwatch_metric_alarm.release_init_failure[each.key].alarm_name,
      # A plain index into release_duration would fail to evaluate for a
      # private worker (its for_each is the FILTERED slack_path_functions
      # map, so the key is simply absent from that resource's instances).
      # each.value.alarm_duration selects which branch is KEPT, guarding the
      # lookup with the same fact (alarm_duration) that determines whether
      # the key exists in release_duration's for_each -- both branches are
      # still evaluated by HCL (conditional expressions are not
      # short-circuiting), but the missing-index branch is only ever taken
      # for a key that is genuinely present, so it never actually performs
      # a lookup that would fail.
      each.value.alarm_duration ? aws_cloudwatch_metric_alarm.release_duration[each.key].alarm_name : "",
    ])
    ignore_poll_alarm_failure = false
  }
}

# The Oracle lane's deployment group (oci_lane.tf). Its OWN resource and deliberately NOT a local.release_functions
# entry: that map feeds deploy_hook_invoke_release_functions below and the hook's probe table, and the hook must not
# be able to invoke the lane (only grant_worker and revoke may; CI reads its readiness). All-at-once, like every
# private worker: the callers are retrying processes, not people holding a Slack deadline. A lane deployment rolls
# back on its own Errors and Throttles alarms; the init-failure filter is not part of this group.
resource "aws_codedeploy_deployment_group" "oci_lane" {
  count = var.provision_oci_lane ? 1 : 0

  app_name               = aws_codedeploy_app.releases.name
  deployment_group_name  = aws_lambda_function.oci_lane[0].function_name
  service_role_arn       = aws_iam_role.codedeploy_service.arn
  deployment_config_name = "CodeDeployDefault.LambdaAllAtOnce"

  deployment_style {
    deployment_type   = "BLUE_GREEN"
    deployment_option = "WITH_TRAFFIC_CONTROL"
  }

  auto_rollback_configuration {
    enabled = true
    events  = ["DEPLOYMENT_FAILURE", "DEPLOYMENT_STOP_ON_ALARM"]
  }

  alarm_configuration {
    enabled = true
    alarms = [
      aws_cloudwatch_metric_alarm.oci_lane_errors[0].alarm_name,
      aws_cloudwatch_metric_alarm.oci_lane_throttles[0].alarm_name,
    ]
    ignore_poll_alarm_failure = false
  }
}

# The Google lane's deployment group (gcp_lane.tf). Its OWN resource and deliberately NOT a local.release_functions
# entry: that map feeds deploy_hook_invoke_release_functions below and the hook's probe table, and the hook must not
# be able to invoke the lane (only grant_worker and revoke may; CI reads its readiness). All-at-once, like every
# private worker: the callers are retrying processes, not people holding a Slack deadline. A lane deployment rolls
# back on its own Errors and Throttles alarms; the init-failure filter is not part of this group.
resource "aws_codedeploy_deployment_group" "gcp_lane" {
  count = var.provision_gcp_lane ? 1 : 0

  app_name               = aws_codedeploy_app.releases.name
  deployment_group_name  = aws_lambda_function.gcp_lane[0].function_name
  service_role_arn       = aws_iam_role.codedeploy_service.arn
  deployment_config_name = "CodeDeployDefault.LambdaAllAtOnce"

  deployment_style {
    deployment_type   = "BLUE_GREEN"
    deployment_option = "WITH_TRAFFIC_CONTROL"
  }

  auto_rollback_configuration {
    enabled = true
    events  = ["DEPLOYMENT_FAILURE", "DEPLOYMENT_STOP_ON_ALARM"]
  }

  alarm_configuration {
    enabled = true
    alarms = [
      aws_cloudwatch_metric_alarm.gcp_lane_errors[0].alarm_name,
      aws_cloudwatch_metric_alarm.gcp_lane_throttles[0].alarm_name,
    ]
    ignore_poll_alarm_failure = false
  }
}

resource "aws_codedeploy_deployment_group" "azure_lane" {
  count = var.provision_azure_lane ? 1 : 0

  app_name               = aws_codedeploy_app.releases.name
  deployment_group_name  = aws_lambda_function.azure_lane[0].function_name
  service_role_arn       = aws_iam_role.codedeploy_service.arn
  deployment_config_name = "CodeDeployDefault.LambdaAllAtOnce"

  deployment_style {
    deployment_type   = "BLUE_GREEN"
    deployment_option = "WITH_TRAFFIC_CONTROL"
  }

  auto_rollback_configuration {
    enabled = true
    events  = ["DEPLOYMENT_FAILURE", "DEPLOYMENT_STOP_ON_ALARM"]
  }

  alarm_configuration {
    enabled = true
    alarms = [
      aws_cloudwatch_metric_alarm.azure_lane_errors[0].alarm_name,
      aws_cloudwatch_metric_alarm.azure_lane_throttles[0].alarm_name,
    ]
    ignore_poll_alarm_failure = false
  }
}

# The hook invokes `<function>:<TargetVersion>` on BeforeAllowTraffic and
# `<function>:live` on AfterAllowTraffic, so the grant must cover the bare
# function AND every qualifier. `count`-guarded rather than an unconditional
# resource: an IAM policy with an empty `Resource` list is invalid to AWS,
# and `local.release_functions` is empty at this task.
#
# NOTE (Task 4 review): deploy_hook.tf's existing "ProbeReadiness" statement
# on aws_iam_role_policy.deploy_hook_exec already grants lambda:InvokeFunction
# (bare + `:*`) on all six shared-image functions by name. Once Tasks 5-10
# populate local.release_functions with those same six function names, this
# policy becomes fully redundant with ProbeReadiness. That collapse is a
# follow-up, not this task: this policy exists now because the brief that
# shaped this file's contract expects it, and collapsing the two grants
# mid-cutover (while some functions are migrated and some are not) would be
# its own reviewed change.
resource "aws_iam_role_policy" "deploy_hook_invoke_release_functions" {
  count = length(local.release_functions) > 0 ? 1 : 0

  name = "${var.project_name}-deploy-hook-invoke"
  role = aws_iam_role.deploy_hook_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "lambda:InvokeFunction"
      Resource = flatten([
        for name, _cfg in local.release_functions : [
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${name}",
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${name}:*",
        ]
      ])
    }]
  })
}

# CodeDeploy's own service role. Separate from the hook's role: CodeDeploy
# assumes this to move the alias and read alarms; the hook assumes its own
# (aws_iam_role.deploy_hook_exec, deploy_hook.tf) to invoke functions and
# report lifecycle status. Unlike the hook's role, this one is not tagged
# out-of-band by anything, so no ignore_changes is needed.
resource "aws_iam_role" "codedeploy_service" {
  name = "${var.project_name}-codedeploy-service"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "codedeploy.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "codedeploy_service_lambda" {
  role       = aws_iam_role.codedeploy_service.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSCodeDeployRoleForLambda"
}

# Fix round 1, B1 (blocking): AWSCodeDeployRoleForLambda's own
# lambda:InvokeFunction statement is scoped to `function:CodeDeployHook_*`
# (that managed policy's own JSON), and this hook is deliberately NOT named
# with that prefix -- renaming it would break the pc_reconcile EventBridge
# target/permission wiring in deploy_hook.tf, which is out of this task's
# scope. CodeDeploy invokes the AppSpec's lifecycle hook AS the service
# role, not through a Lambda resource policy, so without this grant every
# deployment fails at BeforeAllowTraffic with AccessDenied and auto-rolls-
# back forever -- and the hook's own logs stay empty (it was never
# invoked), which misdirects diagnosis at the hook rather than this role.
#
# Scoped to exactly the hook's bare and qualified ARNs (CodeDeploy invokes
# `<hook>:<version-or-alias>`), nothing broader -- a "*" Resource here would
# defeat the purpose of a narrow, named grant.
resource "aws_iam_role_policy" "codedeploy_service_invoke_hook" {
  name = "${var.project_name}-codedeploy-invoke-hook"
  role = aws_iam_role.codedeploy_service.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = [aws_lambda_function.deploy_hook.arn, "${aws_lambda_function.deploy_hook.arn}:*"]
    }]
  })
}
