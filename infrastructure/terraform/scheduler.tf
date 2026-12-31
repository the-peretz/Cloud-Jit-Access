# Static schedule group only. Per-request schedules are created/deleted at runtime by Lambda via boto3.
# They will never appear in terraform plan or terraform state — this is expected and intentional.
resource "aws_scheduler_schedule_group" "main" {
  name = var.project_name
}

resource "aws_scheduler_schedule" "account_sync" {
  name       = "${var.project_name}-account-sync"
  group_name = aws_scheduler_schedule_group.main.name

  # Every 6 hours at 02/08/14/20 UTC (keeps the original 02:00 UTC anchor).
  schedule_expression          = "cron(0 2/6 * * ? *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    # Plan 3 Task 7: the ALIAS. Static schedules like this one are re-created
    # by every apply (unlike the per-grant one-shot schedules created at
    # runtime by boto3), so there is no in-flight-schedule concern here --
    # this target simply moves to the alias the same apply that creates it.
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "sync_accounts" })
  }
}

# AWS sandbox convergence pass: the revoke Lambda's `sandbox_idle_check`
# action. Runs every 15 minutes on the live alias, same group and role as
# account_sync. The action is inert only while sandbox_pool_root_ou_id is
# unset AND no catalog row is marked sandbox_pool; with the key unset but
# marked rows present it still converges those rows.
resource "aws_scheduler_schedule" "sandbox_idle_check" {
  name       = "${var.project_name}-sandbox-idle-check"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(15 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "sandbox_idle_check" })
  }
}

# Grant-invariant sweep: the revoke Lambda's `sweep_grant_invariants` action, every 15 minutes on the live
# alias. Always scheduled; the function's flags decide what a run does. With revoke.expiry_sweep off (the
# default) or killed it returns "disabled" without reading any request.
resource "aws_scheduler_schedule" "sweep_grant_invariants" {
  name       = "${var.project_name}-sweep-grant-invariants"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(15 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "sweep_grant_invariants" })
  }
}

# Keep-warm: ping the main Lambda every 5 minutes so it never goes Inactive
# (cold reactivation is ~21s, which exceeds Slack's 3s timeout). Targets the
# :live alias so the aliased/provisioned version stays warm.
resource "aws_scheduler_schedule" "keep_warm_main" {
  name       = "${var.project_name}-keep-warm-main"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "cron(*/5 * * * ? *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.main_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "keep_warm" })
  }
}

# Recover durable Slack submission outboxes after Lambda async retries are
# exhausted, including rows left pending by a process crash.
resource "aws_scheduler_schedule" "redrive_submissions" {
  name       = "${var.project_name}-redrive-submissions"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression = "rate(5 minutes)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.main_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "redrive_submissions" })
  }
}

# Recover grant reconciliations after async invocation retries are exhausted or
# after a worker crashes while holding its short reconciliation claim.
resource "aws_scheduler_schedule" "redrive_grants" {
  name       = "${var.project_name}-redrive-grants"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression = "rate(5 minutes)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.main_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "redrive_grants" })
  }
}

# Oracle Cloud lane drift report (the revoke function's `lane_drift_report` action; src/services/lane_drift.py). One
# schedule per lane, and it EXISTS ONLY WHILE the lane's flag is on: the flag-flip release creates it, turning the flag
# off removes it. The payload names the lane, so the runner and its persisted state are lane-keyed. Alert-only: the
# report never writes to the cloud. Every 10 minutes, one 25 s deadline per run.
resource "aws_scheduler_schedule" "oci_drift_report" {
  count = var.flag_provider_oci ? 1 : 0

  name       = "${var.project_name}-oci-drift-report"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(10 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "lane_drift_report", provider = "oci" })
  }
}

# Google Cloud lane drift report: the same `lane_drift_report` action as Oracle's, with its own schedule and persisted
# state (src/services/gcp_drift.py). It EXISTS ONLY WHILE flag_provider_gcp is on. Alert-only: it never writes to Google.
# Every 10 minutes, one 25 s deadline per run.
resource "aws_scheduler_schedule" "gcp_drift_report" {
  count = var.flag_provider_gcp ? 1 : 0

  name       = "${var.project_name}-gcp-drift-report"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(10 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "lane_drift_report", provider = "gcp" })
  }
}

resource "aws_scheduler_schedule" "azure_primary_drift_report" {
  count = var.flag_provider_azure_primary ? 1 : 0

  name       = "${var.project_name}-azure-primary-drift-report"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(10 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "lane_drift_report", provider = "azure-primary" })
  }
}

resource "aws_scheduler_schedule" "azure_dev_drift_report" {
  count = var.flag_provider_azure_dev ? 1 : 0

  name       = "${var.project_name}-azure-dev-drift-report"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(10 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "lane_drift_report", provider = "azure-dev" })
  }
}

resource "aws_scheduler_schedule" "azure_research_drift_report" {
  count = var.flag_provider_azure_research ? 1 : 0

  name       = "${var.project_name}-azure-research-drift-report"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "rate(10 minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "lane_drift_report", provider = "azure-research" })
  }
}

# LIFE-11: weekly report of access renewed back to back for more than 7 days (src/core/continuous_hold.py). Read-only.
# STAGED: the handler ships first; arm the schedule by a reviewed terraform.tfvars PR one release later.
resource "aws_scheduler_schedule" "continuous_hold_report" {
  count = var.continuous_hold_report_schedule ? 1 : 0

  name       = "${var.project_name}-continuous-hold-report"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "cron(0 7 ? * MON *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.revoke_live.arn
    role_arn = aws_iam_role.scheduler_role.arn
    input    = jsonencode({ action = "continuous_hold_report" })
  }
}
