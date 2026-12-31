
locals {
  aws_partition_grant_ssm_parameter_arns = [
    "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/aws-gov/access-key-id",
    "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/aws-gov/secret-access-key",
  ]
  # Shared allowlists so the grant-worker and revoke policies below cannot
  # drift from each other -- both reference these, never a hand-typed
  # duplicate list.
  provider_ssm_parameter_arns = [
    for name in [
      "tencent-secret-id",
      "tencent-secret-key",
      "tencent-zone-id",
      "alicloud-access-key-id",
      "alicloud-access-key-secret",
      "alicloud-directory-id",
    ] : "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/${name}"
  ]
  # Consumed by the slack_boundary policy in trusted_authority.tf; the
  # dedicated worker roles below receive only the secrets they consume.
  slack_ssm_parameter_arns = [
    for name in [
      "slack-bot-token",
      "slack-signing-secret",
    ] : "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/${name}"
  ]
}

resource "aws_iam_role_policy" "grant_worker_aws_partitions" {
  name = "${var.project_name}-grant-worker-aws-partitions-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.aws_partition_grant_ssm_parameter_arns
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameters"]
        Resource = local.aws_partition_grant_ssm_parameter_arns
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.aws_gov_users.arn]
      },
    ]
  })
}

# AWS sandbox lease table (Plan 2). Read-only: the sandbox gate does consistent GetItem reads of the
# account pointer and the lease it names. A STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). Nothing here may write the table.
resource "aws_iam_role_policy" "grant_worker_sandbox_leases" {
  name = "${var.project_name}-grant-worker-sandbox-leases-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem"]
        Resource = [
          aws_dynamodb_table.sandbox_leases.arn,
          "${aws_dynamodb_table.sandbox_leases.arn}/index/*",
        ]
      },
    ]
  })
}

# --- Grant worker Lambda + its own execution role ---------------------------
#
# Deliberately its OWN role (grant_worker_exec), not lambda_exec and not
# api_role: this is the private worker both the Slack bot's approve path and
# the API's approve path invoke synchronously (src/services/
# grant_execution.py), and it must be a narrower principal than either caller
# -- least privilege derived from exactly what src/app_grant_worker.py
# touches (get_access_request, is_grant_tombstoned, get_provider).
resource "aws_iam_role" "grant_worker_exec" {
  name = "${var.project_name}-grant-worker-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Recheck the current Azure access rule and directory membership on every add,
# including delayed retries. The worker cannot modify rules or directory data.
resource "aws_iam_role_policy" "grant_worker_azure_recheck" {
  count = var.provision_azure_lane ? 1 : 0

  name = "${var.project_name}-grant-worker-azure-recheck"
  role = aws_iam_role.grant_worker_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = aws_dynamodb_table.policy_authority.arn
        Condition = {
          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["ruleset"] }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = "${aws_dynamodb_table.scim_users.arn}/index/email-index"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = aws_dynamodb_table.scim_groups.arn
      }
    ]
  })
}

resource "aws_iam_role_policy" "grant_worker_exec" {
  name = "${var.project_name}-grant-worker-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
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
        # get_access_request (the reload) and the pre-assign tombstone check
        # (src/services/tombstones.is_grant_tombstoned). GetItem ONLY on the
        # tombstone table -- this role must never be able to WRITE a
        # tombstone (see the dedicated deny-only test below): the worker is a
        # consumer of revocation state, never an author of it, same posture
        # as agent_vend_exec (agent_vending.tf:171-188).
        Effect = "Allow"
        Action = ["dynamodb:GetItem"]
        Resource = [
          aws_dynamodb_table.access_requests.arn,
          aws_dynamodb_table.grant_tombstones.arn,
        ]
      },
      {
        # The sandbox gate (src/core/sandbox_gate.py) reads the account row,
        # consistently, to refuse an AWS sandbox pool account before
        # provider.assign_role. GetItem only: the worker never writes the
        # catalog. A SEPARATE statement on purpose: the release plan policy
        # (scripts/plan_policy.py) compares whole statements, so widening the
        # access_requests/tombstones statement above would count as removing
        # it and refuse the deploy.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.accounts.arn]
      },
      {
        # Every provider resolves the requester to its own identity store's
        # principal ID before assigning a role (dynamo.get_user_id) -- the
        # worker now makes that call directly instead of main/api doing it
        # upstream. Read-only: only the revoke Lambda's daily sync writes
        # these tables.
        Effect = "Allow"
        Action = ["dynamodb:GetItem"]
        Resource = [
          aws_dynamodb_table.aws_users.arn,
          aws_dynamodb_table.tencent_users.arn,
          aws_dynamodb_table.alicloud_users.arn,
        ]
      },
      {
        # tencent.py:95 / alicloud.py:58 read role_config_ids /
        # alicloud_access_config_ids from config before assigning.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = aws_dynamodb_table.config.arn
      },
      {
        # Provider secrets only -- deliberately NOT the Slack token. All
        # Slack rendering and operator alerts stay in main/api, and
        # providers/base.py:47's admin-DM path is best-effort inside a
        # try/except. Leaving it out is the stronger posture; if a live
        # canary shows the DM path is load-bearing, add it in a separate
        # reviewed change with a comment saying why.
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.provider_ssm_parameter_arns
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]
        Resource = aws_ecr_repository.app.arn
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      }
    ]
  })
}

# sts:AssumeRole on the org role, in its OWN count-guarded resource mirroring
# aws_iam_role_policy.assume_org_role (iam.tf:229-249) -- an unguarded
# statement would emit an empty ARN when the var is unset.
resource "aws_iam_role_policy" "grant_worker_assume_org_role" {
  count = var.aws_org_role_arn != "" ? 1 : 0
  name  = "grant-worker-assume-aws-org-role"
  # Its own resource, mirroring aws_iam_role_policy.assume_org_role
  # (iam.tf:253-263) rather than folded into a shared statement: this role
  # is NOT shared with any other Lambda, unlike lambda_exec.
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = var.aws_org_role_arn
    }]
  })
}

# Oracle Cloud de-provision marker (src/services/lane_request_store.py): ConditionCheckItem ONLY, so the grant worker can
# evaluate the marker inside its `-> granted` transaction but never read or write it. A STANDALONE policy resource
# with one statement, never a widened one (scripts/plan_policy.py counts widening as removal). Pinned by
# tests/terraform/test_oci_marker_terraform.py.
resource "aws_iam_role_policy" "grant_worker_deprovision_marker_check" {
  name = "${var.project_name}-grant-worker-deprovision-marker-check-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:ConditionCheckItem"]
        Resource = aws_dynamodb_table.deprovision_markers.arn
      },
    ]
  })
}
# The OCI add-window stamp and the fenced `-> granted` transactions update the request row from the grant worker
# (src/services/lane_request_store.py). UpdateItem on access_requests ONLY, in its own policy resource: the worker's
# existing GetItem statement is not widened (scripts/plan_policy.py counts widening as removal).
resource "aws_iam_role_policy" "grant_worker_oci_request_update" {
  name = "${var.project_name}-grant-worker-oci-request-update-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.access_requests.arn
      },
    ]
  })
}

# Before a first create, the worker asks whether another of the platform's requests accounts for an assignment that
# already exists (src/services/direct_assignment.py). Query on the status index only, in its own policy resource.
resource "aws_iam_role_policy" "grant_worker_request_status_query" {
  name = "${var.project_name}-grant-worker-request-status-query-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = "${aws_dynamodb_table.access_requests.arn}/index/by_status"
      },
    ]
  })
}

resource "aws_lambda_function" "grant_worker" {
  function_name = "${var.project_name}-grant-worker"
  role          = aws_iam_role.grant_worker_exec.arn
  package_type  = "Image"
  # TERRAFORM OWNS THE IMAGE (release-engineering spec 4.2), second cutover
  # (Plan 3 Task 6). See agent_vending.tf for the full precondition/publish
  # reasoning -- mirrored verbatim below.
  image_uri = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  # Synchronous callers wait for this worker.
  timeout = 30
  # More memory allocates CPU for initializing provider SDKs on cold starts.
  memory_size = 1024
  # 10 for its own work plus GCP (10) and Azure (5) lane bulkheads.
  reserved_concurrent_executions = 25

  image_config {
    command = ["src.app_grant_worker.lambda_handler"]
  }

  # FIX (code review): this block was missing entirely in the first cut of
  # this file. src/config.py's _get_ssm_secret falls through to a bare
  # os.environ[direct_env_var] -- a KeyError, not a default -- whenever the
  # matching SSM_* env var is unset, so every tencent/alicloud assign/check/
  # verify call this worker makes (get_provider -> TencentProvider/
  # AlicloudProvider, both reached from src/app_grant_worker.py) would have
  # returned provider_error the moment code on this branch starts invoking
  # it. Six SSM_* vars mirror the revoke function's block above verbatim.
  #
  # Table vars mirror what this worker's role (grant_worker_exec) is
  # actually granted GetItem on: access_requests (get_access_request),
  # grant_tombstones (is_grant_tombstoned), config (tencent.py:95/
  # alicloud.py:58 read role_config_ids/alicloud_access_config_ids), and
  # aws_users/tencent_users/alicloud_users (every provider's get_user_id
  # principal-ID resolution). ACCOUNTS_TABLE is included for the same
  # explicit-over-implicit reason api_v1.tf gives for API_KEYS_TABLE: without
  # it, src/config.py's TABLE_DEFAULTS fallback happens to resolve the same
  # name today, but wiring it explicitly ties the reference to the terraform
  # resource rather than a hardcoded default. No SSM_SLACK_BOT_TOKEN and no
  # Slack signing secret: this role's own ssm:GetParameter grant (above)
  # deliberately excludes the Slack token, and nothing here verifies an
  # inbound Slack request.
  environment {
    variables = merge(
      {
        # AWS sandbox lease table (src/services/sandbox_lease_store.py). Declared here
        # and in this entrypoint's MANIFEST; its IAM is a standalone policy resource
        # (see the sandbox_leases policy for this role), never a widened statement.
        SANDBOX_LEASES_TABLE = aws_dynamodb_table.sandbox_leases.name
        # Oracle Cloud de-provision markers (src/services/lane_request_store.py).
        DEPROVISION_MARKERS_TABLE = aws_dynamodb_table.deprovision_markers.name
        # Google Cloud access-list baselines (src/services/lane_baseline.py).
        LANE_BASELINES_TABLE = aws_dynamodb_table.lane_baselines.name
        # Keep aliases available for cleanup after disabling new requests.
        OCI_LANE_FUNCTION_NAME   = var.provision_oci_lane ? aws_lambda_alias.oci_lane_live[0].arn : ""
        GCP_LANE_FUNCTION_NAME   = var.provision_gcp_lane ? aws_lambda_alias.gcp_lane_live[0].arn : ""
        AZURE_LANE_FUNCTION_NAME = var.provision_azure_lane ? aws_lambda_alias.azure_lane_live[0].arn : ""

        SCHEDULE_GROUP                 = var.project_name
        JIT_PROVIDERS                  = join(",", sort(tolist(var.jit_providers)))
        FLAG_PROVIDER_AWS_GOV          = tostring(var.flag_provider_aws_gov)
        FLAG_PROVIDER_OCI              = tostring(var.flag_provider_oci)
        FLAG_PROVIDER_GCP              = tostring(var.flag_provider_gcp)
        AZURE_TENANT_IDS               = local.azure_tenant_ids
        AZURE_SOURCE_DOMAINS           = join(",", sort(tolist(var.azure_source_domains)))
        FLAG_PROVIDER_AZURE_PRIMARY    = tostring(var.flag_provider_azure_primary)
        FLAG_PROVIDER_AZURE_DEV        = tostring(var.flag_provider_azure_dev)
        FLAG_PROVIDER_AZURE_RESEARCH   = tostring(var.flag_provider_azure_research)
        SSM_TENCENT_SECRET_ID          = "/cloud-access-bot/tencent-secret-id"
        SSM_TENCENT_SECRET_KEY         = "/cloud-access-bot/tencent-secret-key"
        SSM_TENCENT_ZONE_ID            = "/cloud-access-bot/tencent-zone-id"
        SSM_ALICLOUD_ACCESS_KEY_ID     = "/cloud-access-bot/alicloud-access-key-id"
        SSM_ALICLOUD_ACCESS_KEY_SECRET = "/cloud-access-bot/alicloud-access-key-secret"
        SSM_ALICLOUD_DIRECTORY_ID      = "/cloud-access-bot/alicloud-directory-id"
        ACCOUNTS_TABLE                 = aws_dynamodb_table.accounts.name
        ACCESS_REQUESTS_TABLE          = aws_dynamodb_table.access_requests.name
        SCIM_USERS_TABLE               = aws_dynamodb_table.scim_users.name
        SCIM_GROUPS_TABLE              = aws_dynamodb_table.scim_groups.name
        POLICY_AUTHORITY_TABLE         = aws_dynamodb_table.policy_authority.name
        CONFIG_TABLE                   = aws_dynamodb_table.config.name
        AWS_USERS_TABLE                = aws_dynamodb_table.aws_users.name
        AWS_GOV_USERS_TABLE            = aws_dynamodb_table.aws_gov_users.name
        SSM_AWS_GOV_ACCESS_KEY_ID      = "/cloud-access-bot/aws-gov/access-key-id"
        SSM_AWS_GOV_SECRET_ACCESS_KEY  = "/cloud-access-bot/aws-gov/secret-access-key"
        TENCENT_USERS_TABLE            = aws_dynamodb_table.tencent_users.name
        ALICLOUD_USERS_TABLE           = aws_dynamodb_table.alicloud_users.name
        GRANT_TOMBSTONES_TABLE         = aws_dynamodb_table.grant_tombstones.name
        KILL_SWITCHES_TABLE            = aws_dynamodb_table.kill_switches.name
      },
      # Spec 8's deliberate-failure drill. The key EXISTS only while
      # var.readiness_drill_wrong_sha is true, so the normal state has no such
      # variable at all and src/core/readiness.py's exact-match on "true"
      # never sees anything. See variables.tf for why this is a terraform
      # variable (a reviewed PR) and why it reaches grant-worker only.
      var.readiness_drill_wrong_sha ? { READINESS_DRILL_WRONG_SHA = "true" } : {},
    )
  }

  # TERRAFORM OWNS THE IMAGE (release-engineering spec 4.2). See
  # agent_vending.tf for the full reasoning; the Makefile path that made
  # ignore_changes necessary is deleted in phase 4.
  publish = true

  lifecycle {
    precondition {
      # Same guard as agent_vend's (agent_vending.tf): once ANY
      # release_functions entry exists (this one), a null var.image_digest
      # means the operator ran `terraform apply` without
      # `-var image_digest=...` -- fail loudly rather than publish a
      # version whose image_uri is "<repo>@" (an invalid URI).
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...) once any release_functions entry exists; grant-worker has no out-of-band image path left."
    }
  }
}

# CodeDeploy shifts traffic on an alias, so every released function has one --
# including the private workers (spec 4.2). ignore_changes on BOTH
# attributes: function_version because CodeDeploy moves it; routing_config
# because CodeDeploy writes weights into it during a canary and a concurrent
# apply would clear them mid-shift. (grant-worker itself is LambdaAllAtOnce --
# no canary window -- but the alias resource is shared HCL shape across every
# cut-over function, matching agent_vend_live's identical comment.)
resource "aws_lambda_alias" "grant_worker_live" {
  name             = "live"
  description      = "Traffic alias; version owned by CodeDeploy"
  function_name    = aws_lambda_function.grant_worker.function_name
  function_version = aws_lambda_function.grant_worker.version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

# NOTHING PUBLIC MAY INVOKE grant_worker. No aws_lambda_permission
# resource-based policy exists for it (unlike aws_lambda_permission.apigw /
# allow_scheduler in lambda.tf) -- only lambda_exec (the Slack bot/revoke
# role) and api_role reach it, purely via their own IAM identity-based policy
# grants (iam.tf), the same authorization model EventBridge Scheduler already
# uses for invoking main's :live alias and agent_vend_exec's callers use for
# agent_vend.

# --- Revoke Lambda's own dedicated execution role ---------------------------
#
# Spec section 3, decision 1: the revoke Lambda keeps its name, handler and
# Scheduler permission (lambda.tf), but gets its OWN role instead of sharing
# lambda_exec with main. The union of what src/app_revoke.py actually needs:
# lambda_exec_policy's DynamoDB, scheduler, PassRole, ECR and tombstone
# statements verbatim, plus provider secrets AND the Slack bot token
# (app_revoke.py DMs the requester on expiry via _get_slack_client), plus its
# own count-guarded sts:AssumeRole, plus lambda:InvokeFunction on main/
# main_live (its MAIN_LAMBDA_ALIAS_ARN reconciliation re-enqueue). Per spec
# 3.1 it loses nothing it needs -- this task is additive-only, so nothing is
# removed from lambda_exec_policy either; iam.tf's own statements are
# untouched. The Slack SIGNING secret is the one thing left out: the revoke
# worker never verifies an inbound Slack request.
resource "aws_iam_role" "revoke_exec" {
  name = "${var.project_name}-revoke-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "revoke_exec" {
  name = "${var.project_name}-revoke-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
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
        # Copied verbatim from lambda_exec_policy's broad DynamoDB statement
        # (iam.tf) -- the revoke Lambda's daily sync + scheduled expiry path
        # read/write all of these.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
          "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan",
        "dynamodb:BatchWriteItem"]
        Resource = [
          aws_dynamodb_table.accounts.arn,
          "${aws_dynamodb_table.accounts.arn}/index/*",
          aws_dynamodb_table.access_requests.arn,
          "${aws_dynamodb_table.access_requests.arn}/index/*",
          aws_dynamodb_table.config.arn,
          aws_dynamodb_table.tencent_users.arn,
          aws_dynamodb_table.alicloud_users.arn,
          aws_dynamodb_table.aws_users.arn,
          aws_dynamodb_table.audit_log.arn,
        ]
      },
      {
        # F3 picker projection: the publisher's ConsistentRead BatchGetItem of
        # the Accounts table (dynamo.batch_get_accounts_consistent). Table ARN
        # only; the index is not read by the publisher.
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = [aws_dynamodb_table.accounts.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:BatchWriteItem"]
        Resource = aws_dynamodb_table.slack_users.arn
      },
      {
        # SCIM directory + role policies, READ-ONLY. Copied verbatim from
        # lambda_exec_policy's identical statement (iam.tf) --
        # process_scim_deprovision runs under this role.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = [
          aws_dynamodb_table.scim_users.arn,
          "${aws_dynamodb_table.scim_users.arn}/index/*",
          aws_dynamodb_table.scim_groups.arn,
          aws_dynamodb_table.role_policies.arn,
        ]
      },
      {
        # Workflows Scan, copied verbatim from lambda_exec_policy. Not
        # currently reached by app_revoke.py, but this task changes only the
        # execution role, not the role's contents relative to lambda_exec --
        # see the file-level comment's "loses nothing it needs".
        Effect   = "Allow"
        Action   = ["dynamodb:Scan"]
        Resource = aws_dynamodb_table.workflows.arn
      },
      {
        # oauth_tokens: the SCIM de-provision worker revokes a departed
        # user's OAuth tokens. Copied verbatim from lambda_exec_policy.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.oauth_tokens.arn
      },
      {
        # Both tombstone tables, PutItem only -- copied verbatim from
        # lambda_exec_policy's identical deny-only statement (iam.tf): the
        # SCIM de-provision sweep and core.grants.revoke's agent_session
        # branch both run under this role and only ever ADD a tombstone,
        # never read or reverse one.
        Effect = "Allow"
        Action = ["dynamodb:PutItem"]
        Resource = [
          aws_dynamodb_table.grant_tombstones.arn,
          aws_dynamodb_table.token_family_tombstones.arn,
        ]
      },
      {
        # Provider secrets AND the Slack bot token -- app_revoke.py DMs the
        # requester on expiry via _get_slack_client. NOT the Slack signing
        # secret: the revoke worker never verifies an inbound Slack request.
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.provider_ssm_parameter_arns
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/slack-bot-token"
      },
      {
        Effect   = "Allow"
        Action   = ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule"]
        Resource = "arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"
      },
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = aws_iam_role.scheduler_role.arn
      },
      {
        # MAIN_LAMBDA_ALIAS_ARN reconciliation re-enqueue (lambda.tf's
        # comment on the revoke function's environment block).
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.main.arn,
          aws_lambda_alias.main_live.arn,
        ]
      },
      {
        # revoke's ONLY route to Slack, and a LIVE GAP until Task 12 fix
        # round 1: this role had no boundary grant at all, so every Slack
        # call revoke makes was AccessDenied in production.
        #
        # The chain: lambda.tf sets SLACK_GATEWAY_FUNCTION_NAME on this
        # function; src/app_revoke.py calls _get_slack_client(); and
        # src/services/slack_client.py's get_slack_client returns the gateway
        # adapter UNCONDITIONALLY under the Lambda runtime -- there is no
        # token fallback, by design, because falling back is how the boundary
        # would get quietly bypassed. So the expiry DM to the requester and
        # the SCIM de-provision notifications both invoke the boundary. No
        # aws_lambda_permission on the boundary names a Lambda principal
        # (all four are apigateway.amazonaws.com, trusted_authority.tf), so
        # no resource-based policy covered this either.
        #
        # BOTH ARNs, EXPAND NOT REPLACE, matching lambda_exec_policy and
        # api_policy (iam.tf): the adapter invokes through the `live` alias
        # (SLACK_GATEWAY_INVOKE_QUALIFIER), and a qualified invoke against a
        # bare-ARN-only grant is AccessDenied.
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.slack_boundary.arn,
          "${aws_lambda_function.slack_boundary.arn}:*",
        ]
      },
      {
        # GITHUB JIT TASK 18: DEPARTURE CLEANUP, AND NOTHING MORE.
        #
        # process_scim_deprovision runs under this role and must tear down a
        # departing employee's GitHub JIT leases. It does NOT write the
        # entitlement table to do it -- a principal reachable from a PUBLICLY
        # TRIGGERABLE SCIM event that could write entitlements could uncancel
        # access. Instead it ASKS: one message per live lease onto the revoke
        # queue, which the github-revoke WORKER (which already holds that
        # write, and already owns the restore-vs-delete decision) acts on.
        #
        # SendMessage ONLY -- never Receive/Delete. This role produces work
        # for that queue and must never consume from it.
        #
        # CONSTRUCTED rather than referenced: aws_sqs_queue.github_revoke is
        # count-gated on var.flag_github_jit_workers_enabled while this policy is
        # not, so a [0] reference is invalid when the flag is false.
        # test_the_scim_deprovision_path_can_enqueue_github_cleanup_but_nothing_more
        # is the companion pin that ties this string to the real queue.
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-revoke"]
      },
      {
        # A leaver's temporary team memberships are ended by the team revoke
        # worker, which alone writes their rows.
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-team-revoke"]
      },
      {
        # Team grants, READ ONLY: one person's rows by index, then each by key.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [local.github_team_entitlements_table_arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = ["${local.github_team_entitlements_table_arn}/index/subject-index"]
      },
      {
        # READ-ONLY, and that is the whole safety argument for this grant.
        # There is no user->entitlement index (the table's only GSI is
        # due-index), so "every lease this person holds" is DERIVED: the
        # identity snapshot maps their corporate email to an immutable GitHub
        # user id, the catalog snapshot enumerates the repositories, and the
        # entitlement key is built from exactly those ids. A bounded fan-out
        # of point reads rather than a Scan, which would read every other
        # user's rows to find one user's.
        #
        # Via locals, not direct references: github_jit.tf owns every
        # aws_dynamodb_table.github_* reference so its set-equality writer
        # test can see the whole grant surface in one file.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [
          local.github_entitlements_table_arn,
          local.github_catalog_table_arn,
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]
        Resource = aws_ecr_repository.app.arn
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "revoke_aws_partitions" {
  name = "${var.project_name}-revoke-aws-partitions-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.aws_partition_grant_ssm_parameter_arns
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameters"]
        Resource = local.aws_partition_grant_ssm_parameter_arns
      },
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
          "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan",
        "dynamodb:BatchWriteItem"]
        Resource = [aws_dynamodb_table.aws_gov_users.arn]
      },
    ]
  })
}

# AWS sandbox lease table (Plan 2). Read-write: this role runs the lease lifecycle through
# src/services/sandbox_lease_store.py. Query is authorised against the index ARN, hence /index/*.
# A STANDALONE policy resource with one statement, on purpose: widening an existing statement
# counts as removing it to scripts/plan_policy.py and blocks a deploy that moves image_digest.
# No dynamodb:Scan, here or anywhere on this table (tests/terraform/test_sandbox_leases_iam_matrix.py).
resource "aws_iam_role_policy" "revoke_sandbox_leases" {
  name = "${var.project_name}-revoke-sandbox-leases-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"]
        Resource = [
          aws_dynamodb_table.sandbox_leases.arn,
          "${aws_dynamodb_table.sandbox_leases.arn}/index/*",
        ]
      },
    ]
  })
}

# Re-capping a reused revocation schedule at a sandbox lease end (src/services/scheduler.py
# update_revocation_schedule) replaces the live schedule in place, so there is never a moment without one.
# UpdateSchedule is a NEW permission for the revoke function's role: a STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). The iam:PassRole on the scheduler role that
# UpdateSchedule needs is the one the create statement already beside it carries.
resource "aws_iam_role_policy" "revoke_scheduler_update" {
  name = "${var.project_name}-revoke-scheduler-update-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["scheduler:UpdateSchedule"]
        Resource = "arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"
      },
    ]
  })
}

# Its own count-guarded sts:AssumeRole, mirroring assume_org_role (iam.tf)
# and grant_worker_assume_org_role above -- an unguarded statement would
# emit an empty ARN when the var is unset.
resource "aws_iam_role_policy" "revoke_assume_org_role" {
  count = var.aws_org_role_arn != "" ? 1 : 0
  name  = "revoke-assume-aws-org-role"
  role  = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = var.aws_org_role_arn
    }]
  })
}

# Oracle Cloud de-provision marker writer (src/services/lane_request_store.py put_deprovision_marker): PutItem ONLY,
# for the function that runs process_scim_deprovision. A STANDALONE policy resource with one statement.
resource "aws_iam_role_policy" "revoke_deprovision_marker_put" {
  name = "${var.project_name}-revoke-deprovision-marker-put-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = aws_dynamodb_table.deprovision_markers.arn
      },
    ]
  })
}

# Google Cloud access-list baseline (src/services/lane_baseline.py): the grant worker reads and writes it once, before the
# first add of an elevated grant. GetItem + PutItem ONLY, in a STANDALONE policy resource with one statement, never a
# widened one (scripts/plan_policy.py counts widening as removal). Pinned by tests/terraform/test_lane_baselines_terraform.py.
resource "aws_iam_role_policy" "grant_worker_lane_baselines" {
  name = "${var.project_name}-grant-worker-lane-baselines-policy"
  role = aws_iam_role.grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = aws_dynamodb_table.lane_baselines.arn
      },
    ]
  })
}

# The revoke function revokes agent sessions on de-provisioning and reports when the credentials already issued for
# one expire (src/services/dynamo.py latest_agent_credential_expiry). Query only, on the issuance ledger.
resource "aws_iam_role_policy" "revoke_agent_issuances_read" {
  name = "${var.project_name}-revoke-agent-issuances-read-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = aws_dynamodb_table.agent_issuances.arn
      },
    ]
  })
}

# The same table from the revoke function (src/services/gcp_end.py): GetItem to compare, DeleteItem once the comparison
# was delivered. A STANDALONE policy resource with one statement.
resource "aws_iam_role_policy" "revoke_lane_baselines" {
  name = "${var.project_name}-revoke-lane-baselines-policy"
  role = aws_iam_role.revoke_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:DeleteItem"]
        Resource = aws_dynamodb_table.lane_baselines.arn
      },
    ]
  })
}
