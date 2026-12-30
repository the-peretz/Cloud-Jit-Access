locals {
  # Use actual SAM role name if provided, otherwise default to project convention
  lambda_role_name = var.lambda_role_name != "" ? var.lambda_role_name : "${var.project_name}-lambda-role"
}

resource "aws_iam_role" "lambda_exec" {
  name = local.lambda_role_name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  lifecycle {
    ignore_changes = [name] # Prevent rename after import
  }
}

resource "aws_iam_role_policy" "lambda_exec_policy" {
  name = "${var.project_name}-lambda-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Kill-switch store, READ ONLY. Spec 4.4: "Lambda roles get
        # dynamodb:Scan only." DescribeTable rides along because boto3's
        # resource-level Table() lazily describes on some code paths; neither
        # action can change a row. Deliberately its own statement rather than
        # a table appended to the read/write list below -- a subtract-only
        # operational store that a compromised function could write is not
        # subtract-only.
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
          # The bot and revoke functions both emit audit events (src/core/audit.py);
          # revoke emits grant.expired from the scheduled expiry path.
          aws_dynamodb_table.audit_log.arn,
        ]
      },
      {
        # Phase 6: the SCIM directory and the role policies, READ-ONLY.
        #
        # Its own statement rather than folded into the block above, which
        # carries PutItem/UpdateItem/DeleteItem/BatchWriteItem. Neither Lambda
        # under this role mutates SCIM or policy state: SCIM writes belong to
        # the API Lambda (src/api/scim/) and policy writes to the admin routes,
        # both under api_role. Adding these three ARNs to the broad statement
        # would silently hand the bot and the worker write access to the
        # directory that decides who may request what.
        #
        # This role is SHARED by the main and revoke Lambdas (lambda.tf sets
        # role = aws_iam_role.lambda_exec.arn on both), so one grant covers two
        # readers, and both genuinely read all three:
        #
        #   revoke  -- process_scim_deprovision (services/scim_deprovision.py)
        #     GetItems the SCIM user row to recover the email, then for a
        #     group-removal sweep re-evaluates every grant through
        #     core.policies.is_eligible: GetItem on role_policies, and
        #     core.policy_store.get_scim_group_ids scans scim_groups to drop
        #     stale allowed_groups entries.
        #   main    -- enforces eligibility at submit
        #     (submission_delivery._resolve_submission_snapshot), reaching the
        #     same core.policies path.
        #
        # Scan is required and is confined to these tables plus the ones the
        # broad statement already covers: get_scim_group_ids scans scim_groups
        # (one row per IdP group). Query is required for the email-index GSI --
        # its ARN is a SEPARATE resource from the table's, so omitting it makes
        # every eligibility lookup an AccessDenied.
        #
        # Failing to grant these does NOT fail loudly. core.policies catches a
        # read error and DENIES (fail-closed by design), so a missing ARN here
        # surfaces as "every policied request is refused" with no error the
        # requester can act on.
        #
        # scim_tokens is deliberately absent: token verification happens only
        # on the API Lambda, and neither of these functions authenticates a
        # SCIM caller.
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
        # The main Lambda evaluates the approval ladder at submit
        # (services/submission_delivery._resolve_submission_snapshot ->
        # core.workflows.evaluate), which reads every enabled rule. Scan
        # because ordering is by the `priority` attribute and there is no GSI.
        #
        # READ ONLY, and the omission is the point: the Slack bot APPLIES
        # rules and must never author one. Authoring is the API Lambda's
        # api_role, gated behind an admin actor allowlist.
        #
        # This role is SHARED by the main and revoke Lambdas (lambda.tf sets
        # role = aws_iam_role.lambda_exec.arn on both), so the grant reaches
        # revoke too even though only main evaluates the ladder.
        #
        # Failing to grant this does NOT fail loudly: core.workflows catches a
        # read error and returns NO decision (fail-open to the next ladder
        # rung, which is the shipped behavior), so a missing grant surfaces as
        # "every workflow is silently ignored" with nothing in the requester's
        # face and nothing an admin would think to look for.
        Effect   = "Allow"
        Action   = ["dynamodb:Scan"]
        Resource = aws_dynamodb_table.workflows.arn
      },
      {
        # Task 9: the SCIM de-provision worker revokes a departed user's OAuth
        # tokens. GetItem/Scan to find them, UpdateItem to flip `revoked`.
        # No PutItem -- the worker never issues a token.
        #
        # This role is shared with the main Slack Lambda (see the comment on
        # aws_iam_role.lambda_exec above), so the grant unavoidably widens
        # main's permissions too, even though only revoke's de-provision sweep
        # uses it.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.oauth_tokens.arn
      },
      {
        # FORWARD-PROVISIONED (review follow-up 2, Task 14 addendum; widened
        # in the Task 16 review round): this role -- lambda_exec, shared by
        # main and revoke (see the comment on aws_iam_role.lambda_exec above)
        # -- now needs PutItem on BOTH tombstone tables, for two independent
        # reasons landing on the same statement:
        #
        # 1. TOKEN-FAMILY tombstones: Task 18 has not shipped yet, but this
        #    grant must already exist the moment it does.
        #    process_scim_deprovision (the SCIM de-provision sweep) runs
        #    under THIS role, and Task 18 will make that sweep tombstone a
        #    departed employee's agent access by writing a row to the
        #    TOKEN-FAMILY tombstone table. Without this grant landing now,
        #    the first de-provision after Task 18 ships would AccessDeny
        #    silently (the sweep's failure mode is already "swallowed,
        #    nothing surfaces it" per the comment on lambda_exec's SCIM
        #    statement above), and a departed employee's connector would
        #    keep re-vending credentials through its still-live token
        #    family.
        #
        # 2. GRANT tombstones: as of Task 16, core.grants.revoke's
        #    agent_session branch tombstones the individual grant (writes to
        #    the GRANT tombstone table) immediately after the status
        #    transition succeeds. src/services/scim_deprovision.py imports
        #    and calls that SAME revoke() function, and that sweep runs
        #    inside the revoke Lambda -- i.e. under lambda_exec, not
        #    api_policy. list_active_grants() excludes agent_session rows
        #    today, so the sweep does not yet reach this branch in practice,
        #    but the grant must be forward-provisioned now for the same
        #    reason as (1): the moment that exclusion is lifted (expiry
        #    sweep covering agent_session grants), a missing grant here
        #    would AccessDeny silently on the exact path an operator is
        #    relying on to shut off a departed employee's access.
        #
        # PutItem ONLY on both, matching api_policy's identical deny-only
        # shape in this same file (see the Phase 2 agent access statement on
        # api_policy below): no GetItem/UpdateItem/DeleteItem/Scan -- both
        # paths only ever ADD a tombstone, never read or reverse one. This is
        # the same "public/forward-tier can only ever tombstone, never
        # un-tombstone" deny-only authority api_policy is held to -- lambda_exec
        # gets it here for the same two write paths (SCIM sweep, agent_session
        # revoke), not a wider one.
        Effect = "Allow"
        Action = ["dynamodb:PutItem"]
        Resource = [
          aws_dynamodb_table.grant_tombstones.arn,
          aws_dynamodb_table.token_family_tombstones.arn,
        ]
      },
      {
        # Plan 3 Task 0 (release-engineering cutover): main's own MANIFEST
        # (src/app.py) has always required SLACK_USERS_TABLE --
        # core/requests.py's create_request calls
        # core/slack_identity.py's resolve_slack_user_id on every modal
        # submit, which does a single-key GetItem cache lookup and, on a
        # miss, a PutItem to cache the result. Its own statement, NOT folded
        # into the broad CRUD statement above (which also carries
        # DeleteItem/BatchWriteItem/Scan): api_policy's identical grant on
        # this same table (below in this file) is deliberately GetItem+
        # PutItem only, denying Scan/BatchWriteItem to everything except
        # revoke's scheduled sync_slack_users() -- widening main's grant to the
        # broad statement's full CRUD set would silently hand it Scan/
        # BatchWrite/Delete on the same cache api_policy is explicitly
        # denied those actions on. Before this grant landed, every read
        # AccessDenied, was caught by resolve_slack_user_id's own
        # try/except, and silently degraded to a live Slack
        # users.lookupByEmail call on every submit -- functionally correct,
        # but the cache was dead weight on this Lambda.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = aws_dynamodb_table.slack_users.arn
      },
      {
        # GITHUB JIT TASK 6 (design section 4 point 1): the Slack SSM grant
        # that used to be here is GONE. This role runs the general handlers,
        # and the two credentials it held enable two different forgeries --
        # the signing secret forges the EVIDENCE of an approval, the bot
        # token forges its DISPLAY (a chat.update rewrites what the approver
        # reads while the bound digest is untouched). Both now live only in
        # the boundary role in trusted_authority.tf.
        #
        # What replaces them: permission to VERIFY the boundary's assertion,
        # and to invoke the boundary for Slack calls. kms:Verify WITHOUT
        # kms:Sign is the whole design -- a symmetric key or HMAC could not
        # express it, because verifying and signing would be one capability,
        # and this role could then mint an assertion for a request Slack
        # never sent. It can always self-invoke (Bolt implements lazy
        # listeners that way), so that forgery has to be impossible rather
        # than merely disallowed.
        Effect   = "Allow"
        Action   = ["kms:Verify"]
        Resource = [aws_kms_key.slack_assertion.arn]
      },
      {
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.slack_boundary.arn,
          "${aws_lambda_function.slack_boundary.arn}:*",
        ]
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
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.main.arn,
          aws_lambda_alias.main_live.arn,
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

resource "aws_iam_role_policy" "lambda_exec_aws_partitions" {
  name = "${var.project_name}-lambda-aws-partitions-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
        "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan",
      "dynamodb:BatchWriteItem"]
      Resource = [aws_dynamodb_table.aws_gov_users.arn]
    }]
  })
}

# AWS sandbox lease table (Plan 2). Read-only: the sandbox gate does consistent GetItem reads of the
# account pointer and the lease it names. A STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). Nothing here may write the table.
resource "aws_iam_role_policy" "lambda_exec_sandbox_leases" {
  name = "${var.project_name}-lambda-sandbox-leases-policy"
  role = aws_iam_role.lambda_exec.id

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

# Re-capping a reused revocation schedule at a sandbox lease end (src/services/scheduler.py
# update_revocation_schedule) replaces the live schedule in place, so there is never a moment without one.
# UpdateSchedule is a NEW permission for the main function's role: a STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). The iam:PassRole on the scheduler role that
# UpdateSchedule needs is the one the create statement already beside it carries.
resource "aws_iam_role_policy" "lambda_exec_scheduler_update" {
  name = "${var.project_name}-lambda-exec-scheduler-update-policy"
  role = aws_iam_role.lambda_exec.id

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

resource "aws_iam_role_policy" "lambda_exec_workflow_read" {
  name = "${var.project_name}-lambda-exec-workflow-read-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = aws_dynamodb_table.workflows.arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "lambda_exec_worker_invoke" {
  name = "${var.project_name}-lambda-worker-invoke-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.revoke.arn,
          "${aws_lambda_function.revoke.arn}:*",
          aws_lambda_function.grant_worker.arn,
          "${aws_lambda_function.grant_worker.arn}:*",
        ]
      }
    ]
  })
}



resource "aws_iam_role" "scheduler_role" {
  name = "${var.project_name}-scheduler-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "scheduler_policy" {
  name = "${var.project_name}-scheduler-policy"
  role = aws_iam_role.scheduler_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["lambda:InvokeFunction"]
      Resource = [
        aws_lambda_function.revoke.arn,
        # PLAN 3 TASK 7: the ALIAS, added (not substituted) so schedules
        # created from now on -- and the static account_sync schedule above,
        # which this apply repoints -- can invoke it. EventBridge Scheduler
        # authorizes purely via this identity policy (no resource policy is
        # needed for a Scheduler target, unlike EventBridge Rules), so both
        # ARN forms must be present for the expand/contract window.
        aws_lambda_alias.revoke_live.arn,
        aws_lambda_alias.main_live.arn,
      ]
    }]
  })
}

resource "aws_iam_role" "api_role" {
  name = "${var.project_name}-api-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "api_policy" {
  # Stage 0: attach the equivalent legacy write policy before removing those
  # actions from this policy. Stage 1 removes the transitional attachment.
  depends_on = [aws_iam_role_policy.legacy_api_key_writes]
  name       = "${var.project_name}-api-policy"
  role       = aws_iam_role.api_role.id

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
        # Read-only across every table the endpoints query. The "/index/*" ARNs
        # are SEPARATE resources from the table ARN: without them every GSI
        # Query (status-index, by_status, cloud_provider-index) is denied.
        # No Scan: every reader is a keyed Query by construction.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [
          aws_dynamodb_table.access_requests.arn,
          "${aws_dynamodb_table.access_requests.arn}/index/*",
          aws_dynamodb_table.accounts.arn,
          "${aws_dynamodb_table.accounts.arn}/index/*",
          aws_dynamodb_table.config.arn,
          aws_dynamodb_table.audit_log.arn,
          # Phase 4: EVERY provider resolves the requester to its own identity
          # store's principal ID before it can assign a role, and each does so
          # with a GetItem against its own user table
          # (dynamo.get_user_id, dynamo.py:2271). The approve path reaches all
          # three: approvals.py:904 _prepare_provider_snapshot calls
          # prepare_role_assignment unconditionally whenever the request has no
          # provider snapshot yet, and revoke_role falls back to the same
          # preparation when the snapshot is absent (tencent.py:256).
          #
          #   aws_users      -> providers/aws.py:116
          #   tencent_users  -> providers/tencent.py:59 _get_user_id
          #   alicloud_users -> providers/alicloud.py:63 _lookup_user_id
          #
          # All three are READ-only here; only the revoke Lambda's scheduled
          # sync writes them (dynamo.sync_users, under revoke_exec).
          #
          # Omitting the tencent/alicloud ARNs is NOT a safe default: the
          # missing env var does not mask it, because get_table_name falls back
          # to TABLE_DEFAULTS (config.py:82), so the real table name resolves
          # and AWS answers AccessDenied. approvals.py:905-912 then swallows
          # that in a broad `except Exception`, sets prepared=False and returns
          # via _record_provider_failure -- silent under NULL_PRESENTER. Tencent
          # is the live provider, so this would have failed the first real API
          # approve with no grant and nothing surfaced.
          aws_dynamodb_table.aws_users.arn,
          aws_dynamodb_table.tencent_users.arn,
          aws_dynamodb_table.alicloud_users.arn,
        ]
      },
      {
        # Phase 4 writes. Enumerated per-table rather than granted across the
        # read set above, so accounts and config stay read-only: approve reads
        # both to validate the role policy and must never edit either.
        #
        # No DeleteItem: revocation clears attributes with an UpdateItem REMOVE
        # (revoke_request_for_actor), never a row deletion.
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = [
          # begin_submission PutItems the provisional row;
          # persist_processing_grant_safety (approve) and
          # revoke_request_for_actor (revoke) UpdateItem it.
          aws_dynamodb_table.access_requests.arn,
          # Audit emission — the one write that predates phase 4.
          aws_dynamodb_table.audit_log.arn,
        ]
      },
      # BLOCKER 1 (WRITE SIDE): THE config PutItem STATEMENT WAS REMOVED FROM
      # THIS POLICY and now lives in aws_iam_role_policy
      # .api_legacy_admin_writes (admin_write_cutover.tf), gated on
      # var.admin_write_cutover_stage < 2.
      #
      # WHY IT MOVED RATHER THAN BEING DELETED. PUT /v1/config/auto-approve
      # is one of the two surfaces whose authoring migrates to the trusted
      # boundary in this slice: the toggle removes the human approval rung,
      # and the GitHub authority reads it from PROTECTED storage, so an admin
      # flip that landed only here returned 200 over a change GitHub never
      # saw. Deleting the grant outright in the same apply that granted the
      # boundary would open a window in which neither role can write it --
      # the ordering hazard the staged scheme exists to remove.
      #
      # AT STAGE 2 THIS ROLE HOLDS NO config PutItem AT ALL, so every other
      # writer of this table reachable from the API Lambda would 500. That set
      # was enumerated rather than assumed: `grep -rn "set_config_value(" src/`
      # returns core.config.set_auto_approve_enabled (the surface migrating
      # here) and services/sync.py's aws_permission_set_ids write, and
      # services/sync.py is NOT reachable from the API Lambda. The
      # policy-default endpoint referenced by older comments in this file no
      # longer exists -- the firewall ruleset migration deleted it. So
      # auto_approve is the ONLY config write this role performs, and stage 2
      # costs nothing else.
      {
        # The resolve_slack_user_id cache (core/slack_identity.py): GetItem on
        # the hit path, PutItem to memoize a fresh users_lookupByEmail. No Scan
        # and no BatchWriteItem — the full refresh (dynamo.sync_users) runs
        # only in the revoke Lambda's scheduled sync (scheduler.tf's
        # account_sync, every 6h), under revoke_exec (grant_worker.tf), not
        # lambda_exec.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = aws_dynamodb_table.slack_users.arn
      },
      {
        # Phase 5 (MCP + scoped API keys, src/api/key_store.py -> src/core/
        # api_keys.py -> src/services/dynamo.py). Deliberately its own
        # statement rather than folded into the read-only block above: that
        # block's comment says "No Scan: every reader is a keyed Query by
        # construction," and list_api_keys() scans. Scan is confined to just
        # this table -- authenticate() is still a single keyed GetItem, never
        # a Scan, and this table is expected to stay small (tens of rows).
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.api_keys.arn
      },
      # GITHUB JIT TASK 7: the MCP OAuth statement is GONE from this role.
      #
      # It granted PutItem/UpdateItem on oauth_tokens and oauth_flows, which
      # is a complete identity forgery: a process that can write the token
      # table can write a session row naming anyone and then authenticate
      # against it, and no check running inside that process can prevent a
      # compromised version of it from doing so. The flow moved to the
      # boundary (trusted_authority.tf), and the grant moved with it.
      #
      # The general API no longer reads these tables either -- it does not
      # authenticate a human at all now, it verifies a signed assertion.
      {
        # Phase 6, SCIM directory (src/api/scim/routers/ -> src/api/scim/store.py
        # -> src/core/scim_store.py -> src/services/dynamo.py). The IdP is the
        # writer of record here, so unlike every other table in this policy the
        # API genuinely creates, mutates AND deletes rows:
        #
        #   scim_users   PutItem     create_user (POST /scim/v2/Users)
        #                GetItem     get_user, and the group-membership index
        #                Query       get_user_by_email, on the email-index GSI
        #                Scan        list_users (SCIM list routes page over it)
        #                UpdateItem  replace_user, set_user_active,
        #                            set_user_group_ids (the derived index)
        #                DeleteItem  delete_user (DELETE /scim/v2/Users/{id})
        #   scim_groups  PutItem     create_group
        #                GetItem     get_group
        #                Scan        list_groups
        #                UpdateItem  replace_group_attributes,
        #                            add/remove/replace_group_member(s)
        #                DeleteItem  delete_group
        #
        # DeleteItem is the first legitimate one in this policy and is confined
        # to these two tables (see the STILL DENIED note above): SCIM DELETE is
        # a real row deletion, not the UpdateItem REMOVE that request revocation
        # uses. Scan likewise widens past phase 5's api_keys-only exception --
        # the SCIM list routes are unavoidably scans, and the directory is
        # tens-to-hundreds of rows.
        #
        # Split reads from writes for ONE reason: the email-index ARN. A GSI is
        # a separate resource that must be named for Query to work -- without it
        # get_user_by_email is AccessDenied, and because core.policies is
        # fail-closed that surfaces as "every policied request is refused"
        # rather than an error the requester can act on. But DynamoDB never
        # authorizes a WRITE against an index ARN, so folding both into one
        # statement would list Put/Update/DeleteItem over an index: inert, yet
        # reading as an unearned grant in a policy whose every entry is
        # supposed to be justified.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = [
          aws_dynamodb_table.scim_users.arn,
          "${aws_dynamodb_table.scim_users.arn}/index/*",
          aws_dynamodb_table.scim_groups.arn,
        ]
      },
      {
        # The write half of the SCIM directory grant above -- the table ARNs
        # only, no index (writes are never authorized against a GSI).
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"]
        Resource = [
          aws_dynamodb_table.scim_users.arn,
          aws_dynamodb_table.scim_groups.arn,
        ]
      },
      {
        # Phase 6, SCIM bearer tokens (src/api/scim/tokens.py ->
        # src/core/scim_tokens.py). READ-ONLY, and a keyed GetItem at that:
        # authenticate_scim_token (reached from src/api/auth.py:502 on every
        # SCIM request) parses the credential, then _get_token GetItems the one
        # row by token_id.
        #
        # TASK 15 WIDENED THIS DELIBERATELY, exactly as the note below
        # anticipated. src/api/routers/scim_admin.py now routes token
        # administration, so all three previously-unrouted functions are
        # reachable:
        #
        #   PutItem     create_scim_token  (POST /v1/scim-tokens)
        #   UpdateItem  revoke_scim_token  (DELETE /v1/scim-tokens/{token_id})
        #   Scan        list_scim_tokens   (GET /v1/scim-tokens, and the
        #               has_active_token field of GET /v1/scim/health)
        #
        # Still NO DeleteItem: revocation flips a `revoked` flag rather than
        # removing the row, so the credential's existence and its revocation
        # both stay auditable. The table holds a handful of rows, so the Scan
        # is bounded by construction.
        #
        # The original note this replaces: "No Scan and no write ... Whoever
        # routes token administration adds Put/Update/Scan here and widens the
        # allowlist tests deliberately, exactly as this statement was." Done --
        # see tests/test_terraform_security.py, whose three set-equality
        # allowlists were widened in the same commit and remain set-equalities.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.scim_tokens.arn
      },
      {
        # Phase 6, role policies. TASK 15 WIDENED THIS FROM READ-ONLY, exactly
        # as the note it replaces anticipated ("Task 15 widens this statement
        # and the allowlist tests together").
        #
        # The eligibility path is unchanged and is still the hot one:
        # core.policies.resolve_policy does at most two keyed GetItems
        # (per-account, then global), reached from the API twice --
        # eligible_permissions filters the picker (src/api/routers/accounts.py,
        # src/api/mcp_tools.py) and check_eligibility enforces at submit.
        #
        # BLOCKER 1 (WRITE SIDE) NARROWED THIS BACK TO READ-ONLY, and it is
        # the LAST of the owner's three steps, in that order deliberately:
        # "Don't remove IAM permissions first and break the admin endpoints.
        # Route authorized admin changes through the trusted boundary, update
        # protected documents and any required public projections, then remove
        # general-handler write access."
        #
        # Steps 1 and 2 landed first (src/security/admin_authoring.py, and the
        # boundary's PutItem on this table in trusted_authority.tf), so by the
        # time this grant goes away the console's PUT is already served
        # somewhere that can satisfy it. Revoking it earlier would have 500'd
        # every admin save while closing nothing further -- GitHub had already
        # stopped reading this table.
        #
        # WHY THE WRITE HALF HAD TO GO. The ordered ruleset is the document the
        # GitHub authority evaluates. While this role could write it, an
        # attacker with the general API could rewrite the rules that decide
        # every grant -- and, less dramatically but more likely, an admin edit
        # here would land in a table GitHub no longer reads, returning 200 over
        # a change that never took effect.
        #
        # PutItem and DeleteItem REMOVED. GetItem and Scan REMAIN, and that is
        # not leftover: the console still READS the ruleset from this Lambda
        # (GET /v1/rules -> get_ruleset, and the eligibility path's keyed reads
        # for AWS/Tencent/Alicloud, which serve production today and read the
        # public projection the boundary now maintains).
        #
        # The dead admin write path in src/api/routers/rules.py was deleted in
        # the same slice, so nothing in this Lambda calls a writer for this
        # table any more -- pinned structurally by
        # test_this_router_no_longer_IMPORTS_the_public_ruleset_writer.
        #
        # STILL WRITABLE BY THIS ROLE, AND NAMED RATHER THAN LEFT SILENT:
        # workflows and config. Only the RULESET's authoring moved in this
        # slice; those two keep their public writers until theirs does. The
        # set-equality allowlists in tests/test_terraform_security.py are
        # updated in this same commit and remain set-equalities.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.role_policies.arn
      },
      {
        # src/api/routers/workflows.py, WHICH IS NOW READ-ONLY:
        #
        #   Scan        list_workflows   (GET /v1/workflows)
        #
        # BLOCKER 1 (WRITE SIDE) EMPTIED THE REST OF THIS LIST. put_workflow,
        # delete_workflow and reorder_workflows are no longer imported by that
        # router at all -- the four write routes refuse with a named 409 and
        # authoring happens in src/security/admin_workflows.py, which writes
        # the PROTECTED document and then projects this public copy.
        # test_this_router_no_longer_IMPORTS_the_public_workflow_writers pins
        # the absence structurally.
        #
        # GetItem is kept alongside Scan: the AWS/Tencent/Alicloud submission
        # path reaches core.workflows.get_workflow through
        # services.submission_delivery for a persisted "workflow:<id>" mode.
        #
        # NO UpdateItem, deliberately, and for a sharper reason than the
        # role_policies statement above: put_workflow rewrites a whole
        # VALIDATED row, which is what keeps the ">=1 condition" guard
        # unbypassable. A partial UpdateItem could REMOVE the last condition
        # from a targeted rule, turning it into one that auto-approves every
        # request in the organization, without any validation running.
        #
        # The Scan is bounded by construction: this table holds tens of rows
        # and has no GSI (see dynamodb.tf's comment on why).
        # BLOCKER 1 (WRITE SIDE) MOVED THE WRITE HALF OUT OF THIS STATEMENT.
        # PutItem and DeleteItem now live in aws_iam_role_policy
        # .api_legacy_admin_writes (admin_write_cutover.tf), which exists only
        # while var.admin_write_cutover_stage < 2. At stage 2 that resource is
        # destroyed and this role can no longer write the workflow rows the
        # GitHub authority evaluates -- the boundary
        # (src/security/admin_workflows.py) authors them into the protected
        # document and projects the public copy.
        #
        # GetItem and Scan REMAIN and are load-bearing: the console still
        # LISTS workflows from this Lambda, and the AWS/Tencent/Alicloud
        # submission path reads the public rows through
        # services.submission_delivery._resolve_submission_snapshot.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.workflows.arn
      },
      {
        # The API Lambda's THREE async enqueues. All are fire-and-forget, all
        # are wrapped in a try/except that swallows everything by design, and
        # all are therefore invisible when denied -- which is exactly why this
        # statement is pinned by tests rather than trusted to review.
        #
        # 1. CROSS-function -> revoke (Phase 6).
        #    services/scim_deprovision.enqueue_scim_deprovision fires the async
        #    de-provisioning sweep when the IdP de-activates or deletes a user,
        #    or removes one from a group (src/api/scim/routers/users.py:187,
        #    groups.py:198). Denied, the IdP still gets its 200/204 and the
        #    revocation silently never runs -- a departed employee keeps cloud
        #    access.
        #
        # 2. SELF-invoke -> this same API function (PRE-EXISTING PHASE 4 BUG,
        #    fixed in Task 15b).
        #    services/grant_reconciliation.enqueue_grant_reconciliation invokes
        #    AWS_LAMBDA_FUNCTION_NAME, and core/approvals.py reaches it (~725,
        #    ~1053) from the API approve path via src/api/routers/
        #    admin_actions.py and src/api/mcp_tools.py. The grant was never
        #    written, so this has been AccessDenied in production since Phase 4
        #    -- the same silent-failure shape as the SCIM case above, and it
        #    went unnoticed only because the API approve path is newer than the
        #    convention. Confirmed by test_terraform_security.py's own note,
        #    which already reasoned out that the API has TWO legitimate invoke
        #    targets and deliberately avoided a {"revoke"} set-equality so
        #    writing this grant would not deadlock against a shipped test.
        #
        # 3. SELF-invoke -> this same API function.
        #    services/submission_delivery.enqueue_submission_delivery invokes
        #    AWS_LAMBDA_FUNCTION_NAME, reached from the deliver_submission
        #    action in src/api/handler.py:119. Same self-invoke shape as #2.
        #
        # BOTH ARN FORMS ARE REQUIRED FOR EACH FUNCTION, and the unqualified one
        # alone is NOT enough. All three enqueues pass Qualifier (SELF_INVOKE_
        # QUALIFIER, set to "$LATEST" in api_v1.tf), and Lambda authorizes
        # Invoke by comparing the policy's Resource against BOTH FunctionName
        # and Qualifier: a policy naming only the unqualified ARN DENIES a
        # call that carries a qualifier. The ":*" form covers the qualified
        # call and is still confined to that one function -- it is not a
        # wildcard over functions.
        #
        # UPDATED (aws_lambda_alias.api_live + Provisioned Concurrency added
        # below api_v1.tf's aws_lambda_function.api): the qualifier is still
        # "$LATEST" for all three enqueues, even though api now has a `live`
        # alias -- see the long comment on SELF_INVOKE_QUALIFIER in api_v1.tf
        # for why (short version: revoke, the OTHER target this same env var
        # governs, still has no alias, and that is the binding constraint).
        # The ":*" wildcard-within-this-function form already covers "$LATEST"
        # and any future qualifier equally, so this grant needs no change for
        # that alias to exist -- only the comment's premise was stale.
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.revoke.arn,
          "${aws_lambda_function.revoke.arn}:*",
          aws_lambda_function.api.arn,
          "${aws_lambda_function.api.arn}:*",
        ]
      },
      {
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:GetItem"]
        Resource = [
          aws_dynamodb_table.grant_tombstones.arn,
          aws_dynamodb_table.token_family_tombstones.arn,
        ]
      },
      # GITHUB JIT TASK 6 removed the Slack parameters from this role, and
      # TASK 7 removed the LAST one: the JumpCloud broker client secret. This
      # role now holds no ssm:GetParameter statement at all for identity
      # material, because the OAuth flow no longer runs here -- a process
      # that can complete a login can be any human, and no in-process check
      # can prevent a compromised process from using that.
      {
        # Verify a boundary assertion; never mint one. Both families: Slack
        # (Task 6) and web (Task 7). kms:Sign is deliberately absent from
        # this role, which is what makes an assertion worth anything -- a
        # forgery needs a permission AWS refuses this role.
        Effect = "Allow"
        Action = ["kms:Verify"]
        Resource = [
          aws_kms_key.slack_assertion.arn,
          aws_kms_key.web_assertion.arn,
        ]
      },
      {
        # The API's only route to Slack: every write path calls
        # get_slack_client(), which in Lambda is the gateway adapter --
        # invoking the boundary through its `live` alias
        # (SLACK_GATEWAY_INVOKE_QUALIFIER, src/services/slack_client.py).
        # BOTH ARNs, EXPAND NOT REPLACE: see lambda_exec_policy's identical
        # statement. A qualified invoke against a bare-ARN-only grant is
        # AccessDenied.
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.slack_boundary.arn,
          "${aws_lambda_function.slack_boundary.arn}:*",
        ]
      },
      {
        # Approving a time-limited role arms the revocation timer
        # (services/revocation.maybe_schedule_revocation); revoking tears it
        # down (cancel_revocation_schedule). GetSchedule is not decoration: the
        # ConflictException branch in create_revocation_schedule re-reads the
        # existing schedule to recover idempotently.
        Effect   = "Allow"
        Action   = ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule"]
        Resource = "arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"
      },
      {
        # create_schedule passes Target.RoleArn, which requires PassRole on
        # that exact role and nothing else.
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = aws_iam_role.scheduler_role.arn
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

resource "aws_iam_role_policy" "api_aws_partitions" {
  name = "${var.project_name}-api-aws-partitions-policy"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem"]
      Resource = [aws_dynamodb_table.aws_gov_users.arn]
    }]
  })
}

# AWS sandbox lease table (Plan 2). Read-write: this role runs the lease lifecycle through
# src/services/sandbox_lease_store.py. Query is authorised against the index ARN, hence /index/*.
# A STANDALONE policy resource with one statement, on purpose: widening an existing statement
# counts as removing it to scripts/plan_policy.py and blocks a deploy that moves image_digest.
# No dynamodb:Scan, here or anywhere on this table (tests/terraform/test_sandbox_leases_iam_matrix.py).
resource "aws_iam_role_policy" "api_sandbox_leases" {
  name = "${var.project_name}-api-sandbox-leases-policy"
  role = aws_iam_role.api_role.id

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
# UpdateSchedule is a NEW permission for the api function's role: a STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). The iam:PassRole on the scheduler role that
# UpdateSchedule needs is the one the create statement already beside it carries.
resource "aws_iam_role_policy" "api_scheduler_update" {
  name = "${var.project_name}-api-scheduler-update-policy"
  role = aws_iam_role.api_role.id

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

# The owner-confirmation slot (src/services/dynamo.py release_agent_dm_slot): the api function claims it on create
# and releases it when a create fails, a status read times the confirmation out, or a stale holder is repaired.
# DeleteItem on those slot rows ONLY, never on a request row: LeadingKeys confines it to the slot key prefix, and
# the Null test refuses a request carrying no key, which ForAllValues would otherwise pass. A STANDALONE policy
# resource, never a widened statement (scripts/plan_policy.py counts widening as removal).
resource "aws_iam_role_policy" "api_agent_slot_release" {
  name = "${var.project_name}-api-agent-slot-release-policy"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:DeleteItem"]
        Resource = aws_dynamodb_table.access_requests.arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["agent-slot#*"] }
          "Null"                    = { "dynamodb:LeadingKeys" = "false" }
        }
      },
    ]
  })
}

# Revoking an agent session reports when the credentials already issued for it expire
# (src/services/dynamo.py latest_agent_credential_expiry). Query only, on the issuance ledger.
resource "aws_iam_role_policy" "api_agent_issuances_read" {
  name = "${var.project_name}-api-agent-issuances-read-policy"
  role = aws_iam_role.api_role.id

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

resource "aws_iam_role_policy" "api_worker_invoke" {
  name = "${var.project_name}-api-worker-invoke-policy"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.agent_vend.arn,
          "${aws_lambda_function.agent_vend.arn}:*",
        ]
      },
      {
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.grant_worker.arn,
          "${aws_lambda_function.grant_worker.arn}:*",
        ]
      }
    ]
  })
}

# Oracle Cloud de-provision marker (src/services/lane_request_store.py): ConditionCheckItem ONLY, so the main function can
# evaluate the marker inside its `-> granted` transaction but never read or write it. A STANDALONE policy resource
# with one statement, never a widened one (scripts/plan_policy.py counts widening as removal). Pinned by
# tests/terraform/test_oci_marker_terraform.py.
resource "aws_iam_role_policy" "lambda_exec_deprovision_marker_check" {
  name = "${var.project_name}-lambda-exec-deprovision-marker-check-policy"
  role = aws_iam_role.lambda_exec.id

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

# Oracle Cloud de-provision marker (src/services/lane_request_store.py): ConditionCheckItem ONLY, so the api function can
# evaluate the marker inside its `-> granted` transaction but never read or write it. A STANDALONE policy resource
# with one statement, never a widened one (scripts/plan_policy.py counts widening as removal). Pinned by
# tests/terraform/test_oci_marker_terraform.py.
resource "aws_iam_role_policy" "api_deprovision_marker_check" {
  name = "${var.project_name}-api-deprovision-marker-check-policy"
  role = aws_iam_role.api_role.id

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
