# These parameters are names only. Access requires SSM permissions, so the IAM grant is the control.
resource "aws_lambda_function" "main" {
  function_name = var.main_lambda_function_name
  role          = aws_iam_role.lambda_exec.arn
  package_type  = "Image"
  # PLAN 3 TASK 10: the terraform-owned digest, not `:latest`. Same shape as
  # agent_vend/grant_worker/revoke/api/slack_boundary -- see the null-digest
  # precondition below.
  image_uri = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout   = 30
  # 1769 MB = 1 full vCPU; container-image cold init at 256 MB took ~8.5s, blowing Slack's 3s ack deadline
  memory_size = 1769
  # >= the published version's provisioned concurrency (var.main_provisioned_concurrency). Function-level setting -- does not publish a version or touch the live alias (Task 10 verifies in the plan output).
  reserved_concurrent_executions = 50

  image_config {
    command = ["src.app.lambda_handler"]
  }

  environment {
    variables = merge({
      # AWS sandbox lease table (src/services/sandbox_lease_store.py). Declared here
      # and in this entrypoint's MANIFEST; its IAM is a standalone policy resource
      # (see the sandbox_leases policy for this role), never a widened statement.
      SANDBOX_LEASES_TABLE = aws_dynamodb_table.sandbox_leases.name
      # Oracle Cloud de-provision markers (src/services/lane_request_store.py).
      DEPROVISION_MARKERS_TABLE = aws_dynamodb_table.deprovision_markers.name
      # Oracle Cloud identity-domain users cache (src/services/oci_identity.py).
      OCI_USERS_TABLE = aws_dynamodb_table.oci_users.name
      # AWS sandbox work queue (src/core/sandbox/work.py; sandbox_work_queue.tf). This
      # function enqueues sandbox work. The switch stays false until the SECOND release
      # flips var.sandbox_work_queue_enabled; while false every producer runs inline.
      SANDBOX_WORK_QUEUE_URL     = aws_sqs_queue.sandbox_work.url
      SANDBOX_WORK_QUEUE_ENABLED = tostring(var.sandbox_work_queue_enabled)

      SLACK_GATEWAY_FUNCTION_NAME    = "${var.project_name}-slack-boundary"
      SLACK_ASSERTION_KEY_ID         = "alias/${var.project_name}-slack-assertion"
      SSM_TENCENT_SECRET_ID          = "/cloud-access-bot/tencent-secret-id"
      SSM_TENCENT_SECRET_KEY         = "/cloud-access-bot/tencent-secret-key"
      SSM_TENCENT_ZONE_ID            = "/cloud-access-bot/tencent-zone-id"
      SSM_ALICLOUD_ACCESS_KEY_ID     = "/cloud-access-bot/alicloud-access-key-id"
      SSM_ALICLOUD_ACCESS_KEY_SECRET = "/cloud-access-bot/alicloud-access-key-secret"
      SSM_ALICLOUD_DIRECTORY_ID      = "/cloud-access-bot/alicloud-directory-id"
      ACCOUNTS_TABLE                 = aws_dynamodb_table.accounts.name
      ACCESS_REQUESTS_TABLE          = aws_dynamodb_table.access_requests.name
      CONFIG_TABLE                   = aws_dynamodb_table.config.name
      AWS_USERS_TABLE                = aws_dynamodb_table.aws_users.name
      AWS_GOV_USERS_TABLE            = "CloudAccess-AwsGovUsers"
      # Plan 3 Task 0 (release-engineering cutover): this Lambda's own
      # manifest (src/app.py's MANIFEST) has always required this --
      # core/requests.py's create_request calls core/slack_identity.py's
      # resolve_slack_user_id on every modal submit, which reads this table.
      # Formerly recorded in tests/terraform/test_entrypoint_manifests.py's
      # CONSEQUENCE_A_BACKLOG because Plan 2 could not touch this function's
      # environment without risking the PC-pinned-alias apply hazard; this
      # cutover apply changes the environment anyway (readiness must be true
      # before CodeDeploy allows traffic), so the gap closes here. Without
      # this grant, resolve_slack_user_id's cache read AccessDenies, is
      # caught, and silently degrades to a live Slack users.lookupByEmail
      # call on every submit -- functionally correct today, but the cache is
      # dead weight on this Lambda until this lands.
      SLACK_USERS_TABLE  = aws_dynamodb_table.slack_users.name
      REVOKE_LAMBDA_ARN  = aws_lambda_alias.revoke_live.arn
      SCHEDULE_GROUP     = var.project_name
      SCHEDULER_ROLE_ARN = aws_iam_role.scheduler_role.arn
      # Grant reconciliation generations >= 2 are delayed via a one-shot
      # EventBridge Scheduler schedule that re-invokes THIS function (not
      # revoke) with action=reconcile_grant (src/services/grant_reconciliation.py
      # enqueue_grant_reconciliation -> src/services/scheduler.py
      # create_one_shot_schedule). The scheduler role's own policy
      # (aws_iam_role_policy.scheduler_policy in iam.tf) already grants
      # lambda:InvokeFunction on this exact alias ARN -- EventBridge Scheduler
      # authorizes purely via the target's assumed IAM role, so no additional
      # aws_lambda_permission resource-based policy is needed here (unlike
      # EventBridge Rules). Built from plain variables (region/account/
      # function name) rather than referencing aws_lambda_function.main.arn or
      # aws_lambda_alias.main_live.arn: this same var is also needed on the
      # REVOKE function's environment below (its scheduled-expiry path enqueues
      # reconciliation too), and revoke's block referencing aws_lambda_function
      # .main.arn while main's block already references aws_lambda_function
      # .revoke.arn (REVOKE_LAMBDA_ARN above) is a genuine Terraform dependency
      # cycle between the two resources -- a deterministic ARN string sidesteps
      # it entirely. Always the :live alias, same as the static keep_warm_main/
      # redrive_submissions/redrive_grants schedules in scheduler.tf, so it
      # always resolves to whatever the last deploy repointed live to.
      MAIN_LAMBDA_ALIAS_ARN      = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:live"
      GRANT_WORKER_FUNCTION_NAME = var.flag_provider_grant_via_worker ? "${aws_lambda_alias.grant_worker_live.function_name}:live" : ""
      # Same spec/task: the revoke worker's function name for
      # src/services/grant_execution.py's revoke seam (_invoke_revoke_worker).
      # This is the SAME variable api_v1.tf already sets for
      # scim_deprovision's unrelated enqueue -- deliberately reused rather
      # than a second name for the same function (see that file's own "single
      # most failure-prone variable" comment).
      #
      # PLAN 3 TASK 7: the ALIAS's function_name (byte-identical to the bare
      # function's, since an alias never renames its function -- this is a
      # resource reference, not a suffix). src/services/scim_deprovision.py's
      # enqueue_scim_deprovision already invokes with
      # Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live"), so this
      # stays the bare NAME -- appending ":live" here would produce
      # "cloud-access-bot-revoke:live" + Qualifier="live", which Lambda
      # rejects. Referencing the alias resource (rather than
      # aws_lambda_function.revoke.function_name) is what ties this wire to
      # the alias a reviewer can see, and requires the alias to exist.
      REVOKE_LAMBDA_NAME                          = aws_lambda_alias.revoke_live.function_name
      FLAG_PROVIDER_REVOKE_VIA_WORKER             = tostring(var.flag_provider_revoke_via_worker)
      FLAG_PROVIDER_GRANT_VIA_WORKER              = tostring(var.flag_provider_grant_via_worker)
      JIT_PROVIDERS                               = join(",", sort(tolist(var.jit_providers)))
      FLAG_PROVIDER_AWS_GOV                       = tostring(var.flag_provider_aws_gov)
      OCI_DEFAULT_LABEL                           = var.oci_tenancy_labels.DEFAULT
      OCI_TEST_LABEL                              = var.oci_tenancy_labels.TEST
      FLAG_PROVIDER_OCI                           = tostring(var.flag_provider_oci)
      FLAG_PROVIDER_GCP                           = tostring(var.flag_provider_gcp)
      AZURE_TENANT_IDS                            = local.azure_tenant_ids
      AZURE_SOURCE_DOMAINS                        = join(",", sort(tolist(var.azure_source_domains)))
      FLAG_PROVIDER_AZURE_PRIMARY                 = tostring(var.flag_provider_azure_primary)
      FLAG_PROVIDER_AZURE_DEV                     = tostring(var.flag_provider_azure_dev)
      FLAG_PROVIDER_AZURE_RESEARCH                = tostring(var.flag_provider_azure_research)
      FLAG_REQUESTS_REPLACE_AUTOMATED_PENDING     = tostring(var.flag_requests_replace_automated_pending)
      FLAG_REQUESTS_REFUSE_RECENT_IDENTICAL_GRANT = tostring(var.flag_requests_refuse_recent_identical_grant)
      FLAG_REVOKE_TENCENT_ABSENT_CODES            = tostring(var.flag_revoke_tencent_absent_codes)
      FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES     = tostring(var.flag_revoke_alicloud_exact_absent_codes)
      FLAG_REVOKE_AWS_CONFIRM_DELETION            = tostring(var.flag_revoke_aws_confirm_deletion)
      FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE        = tostring(var.flag_grants_keep_schedule_on_decline)
      FLAG_GRANTS_CREATE_CONFLICT_RETRY           = tostring(var.flag_grants_create_conflict_retry)
      FLAG_GRANTS_REFUSE_PERMANENT_ROLES          = tostring(var.flag_grants_refuse_permanent_roles)
      FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER = tostring(var.flag_slack_account_scoped_permission_picker)
      FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION        = tostring(var.flag_slack_account_search_projection)
      # Phase 6 eligibility. This Lambda ENFORCES the policy at submit
      # (submission_delivery._resolve_submission_snapshot -> core.policies), so
      # it reads all three. Omitting them does not fail loudly:
      # config.get_table_name falls back to TABLE_DEFAULTS, the real table name
      # resolves, IAM answers AccessDenied, and core.policies is fail-closed --
      # so every policied Slack request would be silently REFUSED.
      #
      # No SCIM_TOKENS_TABLE: the bot never authenticates a SCIM caller.
      SCIM_USERS_TABLE    = aws_dynamodb_table.scim_users.name
      SCIM_GROUPS_TABLE   = aws_dynamodb_table.scim_groups.name
      ROLE_POLICIES_TABLE = aws_dynamodb_table.role_policies.name
      # Release-engineering spec 4.4: the kill-switch store, read (Scan) by
      # src/core/kill_switches.py at most once per 30s per warm sandbox. Every
      # function that runs this image carries it -- a function that cannot read
      # the table has permanently un-killable flags, and the cache's
      # fail-soft ("a read failure keeps the last cached value, never-read
      # means not killed") would hide that as normal operation.
      KILL_SWITCHES_TABLE = aws_dynamodb_table.kill_switches.name
      #
      # NO WORKFLOWS_TABLE, deliberately. `src/config.py::get_table_name`
      # falls back to TABLE_DEFAULTS["workflows"] == "CloudAccess-Workflows",
      # which is byte-identical to aws_dynamodb_table.workflows.name -- so the
      # variable would resolve the same table it already resolves, buying
      # nothing. What it WOULD buy is a problem: this function carries
      # `publish = true` and has Provisioned Concurrency pinned to its `live`
      # alias, so an env-var change forces a new version publish and puts
      # `main` in the terraform plan. Keeping it out means the workflows
      # apply is table + IAM only, with no lambda resource in the plan.
      #
      # ---------------------------------------------------------------------
      # TASK 22, AND WHY THIS FUNCTION CARRIES NO GITHUB_* VARIABLE AT ALL.
      #
      # The Slack GitHub repository JIT flow does not run here. This function
      # runs as `lambda_exec`, the internet-facing public handler role, and
      # design section 3 requires the authority and entitlement tables be
      # "separate from public-writable request/projection tables" -- public
      # handlers "cannot write authorization, baseline, expiry, lease,
      # revocation, or identity-mapping state". github_jit.tf pins the
      # authority table's writers to exactly two private roles, and this is
      # not one of them.
      #
      # So BOTH halves live in the trusted boundary
      # (trusted_authority.tf::slack_boundary), which already holds
      # aws_iam_role_policy.slack_boundary_authority:
      #   * CREATION -- src/security/slack_ingress.py classifies a github
      #     view_submission as authority-owned, so it is never forwarded here,
      #     and app_identity_boundary routes it to its own creator.
      #   * READS -- the repository picker and the entitlement preflight run
      #     there too. Granting this role even read on those tables would put
      #     the public handler in direct contact with protected storage for a
      #     presentation convenience, and a read grant is the first step
      #     toward someone later arguing a write is fine as well.
      #
      # An earlier revision of this file set GITHUB_CATALOG_TABLE and
      # GITHUB_ENTITLEMENTS_TABLE here. They are deliberately removed: the
      # names resolved real tables this role holds no grant on, so they
      # promised an access that would have failed with AccessDenied. Do not
      # re-add them; add the capability to the boundary instead.
      }, var.risk_approvals == null ? {} : {
      RISK_APPROVALS = jsonencode(var.risk_approvals)
    })
  }

  publish = true

  # TERRAFORM OWNS THE IMAGE (spec 4.2). No other path deploys the image;
  # nothing updates this function's code out of band any more.
  #
  # The env-var comments above stay exactly as they are. Their warning ("a
  # second env-var change on this PC-pinned function is a second full PC/alias
  # dance") described the OLD arrangement, where an env change forced an alias
  # move terraform had to perform. It no longer does: the alias below is
  # CodeDeploy's, terraform never moves it, and PC lives on versions. The
  # instruction not to tidy those variables away still holds for the
  # expand/contract reason (spec 4.2) -- removing a variable a retained
  # version still reads breaks the rollback path.
  lifecycle {
    precondition {
      # Same guard as agent_vend's/grant_worker's/revoke's/api's/
      # slack_boundary's: once ANY release_functions entry exists, a null
      # var.image_digest means the operator ran `terraform apply` without
      # `-var image_digest=...` -- fail loudly rather than publish a version
      # whose image_uri is "<repo>@" (an invalid URI).
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...) once any release_functions entry exists; main has no out-of-band image path left."
    }
  }
}

resource "aws_lambda_alias" "main_live" {
  name             = "live"
  function_name    = aws_lambda_function.main.function_name
  function_version = aws_lambda_function.main.version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

resource "aws_lambda_provisioned_concurrency_config" "main_version" {
  function_name                     = aws_lambda_function.main.function_name
  qualifier                         = aws_lambda_function.main.version
  provisioned_concurrent_executions = var.main_provisioned_concurrency
  skip_destroy                      = true
}

resource "aws_lambda_function" "revoke" {
  function_name = "${var.project_name}-revoke"
  role          = aws_iam_role.revoke_exec.arn
  package_type  = "Image"
  # TERRAFORM OWNS THE IMAGE (release-engineering spec 4.2), third cutover
  # (Plan 3 Task 7). See agent_vending.tf for the full precondition/publish
  # reasoning -- mirrored verbatim below.
  image_uri   = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout     = 300
  memory_size = 256
  # The guarantee that matters: revocation can never be starved by public traffic (edge spec 2.3).
  # 10 for its own work plus GCP (10) and Azure (5) lane bulkheads.
  reserved_concurrent_executions = 25

  image_config {
    command = ["src.app_revoke.lambda_handler"]
  }

  # AUDIT_LOG_TABLE: revoke emits grant.expired / grant.revoked audit events
  # from the scheduled expiry path (src/core/audit.py).
  #
  # SLACK_USERS_TABLE: the "sync_accounts" action calls sync_slack_users()
  # (src/app_revoke.py:126 -> src/services/sync.py -> refresh_slack_user_cache),
  # which scans and batch-writes this table. This is the only Lambda that runs
  # the daily refresh -- main's own read/write traffic against this table
  # (resolve_slack_user_id's single-key cache lookup on every modal submit,
  # via core.requests.create_request) is a keyed GetItem/PutItem, not the
  # Scan/BatchWriteItem this comment used to (incorrectly) claim main never
  # does at all. CORRECTED Plan 3 Task 0: main DOES call create_request and
  # DOES get its own SLACK_USERS_TABLE var (see the main function's block
  # above) -- the prior wording here was stale the moment Task 6 shipped
  # core.requests.create_request's Slack-identity resolution.
  environment {
    variables = {
      GITHUB_TEAM_ORGANIZATION_ID    = var.github_team_organization_id
      GITHUB_BLOCKED_TEAM_IDS        = join(",", sort(tolist(var.github_blocked_team_ids)))
      GITHUB_BLOCKED_TEAM_NAME_RULES = local.github_blocked_team_name_rules
      # AWS sandbox lease table (src/services/sandbox_lease_store.py). Declared here
      # and in this entrypoint's MANIFEST; its IAM is a standalone policy resource
      # (see the sandbox_leases policy for this role), never a widened statement.
      SANDBOX_LEASES_TABLE = aws_dynamodb_table.sandbox_leases.name
      # Oracle Cloud de-provision markers (src/services/lane_request_store.py).
      DEPROVISION_MARKERS_TABLE = aws_dynamodb_table.deprovision_markers.name
      # Google Cloud access-list baselines (src/services/gcp_end.py).
      LANE_BASELINES_TABLE = aws_dynamodb_table.lane_baselines.name
      # Oracle Cloud identity-domain users cache (src/services/oci_identity.py).
      OCI_USERS_TABLE = aws_dynamodb_table.oci_users.name
      # Keep aliases available for cleanup after disabling new requests.
      OCI_LANE_FUNCTION_NAME   = var.provision_oci_lane ? aws_lambda_alias.oci_lane_live[0].arn : ""
      GCP_LANE_FUNCTION_NAME   = var.provision_gcp_lane ? aws_lambda_alias.gcp_lane_live[0].arn : ""
      AZURE_LANE_FUNCTION_NAME = var.provision_azure_lane ? aws_lambda_alias.azure_lane_live[0].arn : ""
      # AWS sandbox work queue (src/core/sandbox/work.py; sandbox_work_queue.tf). This
      # function enqueues sandbox work. The switch stays false until the SECOND release
      # flips var.sandbox_work_queue_enabled; while false every producer runs inline.
      SANDBOX_WORK_QUEUE_URL     = aws_sqs_queue.sandbox_work.url
      SANDBOX_WORK_QUEUE_ENABLED = tostring(var.sandbox_work_queue_enabled)
      # The consumer (src/app_revoke.py) runs a record only when its eventSourceARN is this queue's.
      # An env line only: no IAM (the consume policy exists), and the event source mapping stays count-gated.
      SANDBOX_WORK_QUEUE_ARN = aws_sqs_queue.sandbox_work.arn
      # The ISB events consumer routes a record by its eventSourceARN. An env line only: the consume policy
      # exists, and the mapping stays count-gated (sandbox_events.tf).
      SANDBOX_EVENTS_QUEUE_ARN = aws_sqs_queue.sandbox_events.arn

      JIT_PROVIDERS                           = join(",", sort(tolist(var.jit_providers)))
      FLAG_PROVIDER_AWS_GOV                   = tostring(var.flag_provider_aws_gov)
      OCI_DEFAULT_LABEL                       = var.oci_tenancy_labels.DEFAULT
      OCI_TEST_LABEL                          = var.oci_tenancy_labels.TEST
      FLAG_PROVIDER_OCI                       = tostring(var.flag_provider_oci)
      FLAG_PROVIDER_GCP                       = tostring(var.flag_provider_gcp)
      AZURE_TENANT_IDS                        = local.azure_tenant_ids
      AZURE_SOURCE_DOMAINS                    = join(",", sort(tolist(var.azure_source_domains)))
      FLAG_PROVIDER_AZURE_PRIMARY             = tostring(var.flag_provider_azure_primary)
      FLAG_PROVIDER_AZURE_DEV                 = tostring(var.flag_provider_azure_dev)
      FLAG_PROVIDER_AZURE_RESEARCH            = tostring(var.flag_provider_azure_research)
      FLAG_REVOKE_EXPIRY_SWEEP                = tostring(var.flag_revoke_expiry_sweep)
      FLAG_REVOKE_EXPIRY_SWEEP_AUTO_REVOKE    = tostring(var.flag_revoke_expiry_sweep_auto_revoke)
      FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS   = tostring(var.flag_revoke_coverage_truncation_holds)
      FLAG_AGENT_SESSIONS_CLOSE_EXPIRED       = tostring(var.flag_agent_sessions_close_expired)
      FLAG_REVOKE_EXPIRY_VERIFY_CLOSE         = tostring(var.flag_revoke_expiry_verify_close)
      FLAG_REVOKE_EXPIRY_RETRY                = tostring(var.flag_revoke_expiry_retry)
      FLAG_REVOKE_TENCENT_ABSENT_CODES        = tostring(var.flag_revoke_tencent_absent_codes)
      FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES = tostring(var.flag_revoke_alicloud_exact_absent_codes)
      FLAG_REVOKE_AWS_CONFIRM_DELETION        = tostring(var.flag_revoke_aws_confirm_deletion)
      FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION    = tostring(var.flag_slack_account_search_projection)
      FLAG_SYNC_PROVIDER_ROLE_CATALOGS        = tostring(var.flag_sync_provider_role_catalogs)
      # Task 6: was SSM_SLACK_BOT_TOKEN. This function DMs the requester on
      # expiry via get_slack_client(), which in the Lambda runtime now
      # returns the gateway adapter -- so it needs the boundary's name and no
      # bot token at all.
      SLACK_GATEWAY_FUNCTION_NAME    = aws_lambda_function.slack_boundary.function_name
      SSM_TENCENT_SECRET_ID          = "/cloud-access-bot/tencent-secret-id"
      SSM_TENCENT_SECRET_KEY         = "/cloud-access-bot/tencent-secret-key"
      SSM_TENCENT_ZONE_ID            = "/cloud-access-bot/tencent-zone-id"
      SSM_ALICLOUD_ACCESS_KEY_ID     = "/cloud-access-bot/alicloud-access-key-id"
      SSM_ALICLOUD_ACCESS_KEY_SECRET = "/cloud-access-bot/alicloud-access-key-secret"
      SSM_ALICLOUD_DIRECTORY_ID      = "/cloud-access-bot/alicloud-directory-id"
      ACCOUNTS_TABLE                 = aws_dynamodb_table.accounts.name
      ACCESS_REQUESTS_TABLE          = aws_dynamodb_table.access_requests.name
      CONFIG_TABLE                   = aws_dynamodb_table.config.name
      AWS_USERS_TABLE                = aws_dynamodb_table.aws_users.name
      AWS_GOV_USERS_TABLE            = aws_dynamodb_table.aws_gov_users.name
      SSM_AWS_GOV_ACCESS_KEY_ID      = "/cloud-access-bot/aws-gov/access-key-id"
      SSM_AWS_GOV_SECRET_ACCESS_KEY  = "/cloud-access-bot/aws-gov/secret-access-key"
      SSM_ISB_EXTERNAL_ID            = local.isb_external_id_path
      AUDIT_LOG_TABLE                = aws_dynamodb_table.audit_log.name
      SLACK_USERS_TABLE              = aws_dynamodb_table.slack_users.name
      # Plan 3 Task 0: src/app_revoke.py's MANIFEST has always required
      # these three -- process_provider_revoke -> get_provider(...).
      # revoke_role reads TENCENT_USERS_TABLE/ALICLOUD_USERS_TABLE (each
      # provider's own principal-ID users table, revoke_exec already holds
      # GetItem/PutItem/... on both per grant_worker.tf's broad statement),
      # and process_scim_deprovision's _tombstone_token_families_for_email
      # calls services/tombstones.py's tombstone_token_family (a PutItem
      # only -- revoke_exec's existing deny-only tombstone grant already
      # covers it). Formerly recorded in
      # tests/terraform/test_entrypoint_manifests.py's CONSEQUENCE_A_BACKLOG
      # (Plan 2 could not touch this function's environment); this cutover
      # apply closes the gap. No IAM change required for any of the three --
      # only the env var was missing.
      TENCENT_USERS_TABLE           = aws_dynamodb_table.tencent_users.name
      ALICLOUD_USERS_TABLE          = aws_dynamodb_table.alicloud_users.name
      AGENT_ISSUANCES_TABLE         = aws_dynamodb_table.agent_issuances.name
      TOKEN_FAMILY_TOMBSTONES_TABLE = aws_dynamodb_table.token_family_tombstones.name
      # The scheduled-expiry path (app_revoke.py:288) re-queues grant
      # reconciliation for a request that was still grant_pending when its
      # revocation schedule fired, and that can legitimately be at
      # reconciliation_generation >= 1. Without these two vars,
      # enqueue_grant_reconciliation's misconfigured-env branch falls back to
      # _invoke_reconciliation_lambda, which invokes THIS function
      # ($AWS_LAMBDA_FUNCTION_NAME) with Qualifier="live" -- but revoke has no
      # such alias, and lambda_exec's IAM only allows invoking main/main_live,
      # so that fallback would itself fail. Same deterministic-ARN
      # construction as the main Lambda's own grant above (not a resource
      # reference: revoke referencing aws_lambda_function.main.arn while main
      # already references aws_lambda_function.revoke.arn for REVOKE_LAMBDA_ARN
      # would be a genuine Terraform dependency cycle between the two).
      MAIN_LAMBDA_ALIAS_ARN = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:live"
      SCHEDULE_GROUP        = var.project_name
      SCHEDULER_ROLE_ARN    = aws_iam_role.scheduler_role.arn

      # GITHUB JIT TASK 18: DEPARTURE CLEANUP. process_scim_deprovision runs
      # here and tears down a departing employee's GitHub JIT leases by
      # enqueuing one denial-only message per live lease.
      #
      # enqueue_github_jit_cleanup RAISES when the queue URL is unset, and
      # every caller wraps the sweep in try/except -- so an unset variable
      # means offboarding silently never touches GitHub. That is exactly the
      # failure REVOKE_LAMBDA_NAME's own comment records having already
      # happened twice in this codebase, which is why all three are pinned by
      # tests/terraform/test_github_jit.py rather than trusted.
      #
      # The two table names are read via get_table_name, which does NOT raise
      # when unset -- it silently falls back to a default name that in a
      # non-default deployment does not exist.
      #
      # Via locals for the same reason trusted_authority.tf uses them: every
      # aws_dynamodb_table.github_* reference lives in github_jit.tf so its
      # set-equality writer test can see the whole grant surface at once.
      GITHUB_REVOKE_QUEUE_URL   = local.github_revoke_queue_url
      GITHUB_ENTITLEMENTS_TABLE = local.github_entitlements_table_nm
      GITHUB_CATALOG_TABLE      = local.github_catalog_table_nm
      # Team requests: the sweep also reads a leaver's temporary team grants and
      # asks the team revoke worker to end them. It raises when the URL is unset.
      GITHUB_TEAM_ENTITLEMENTS_TABLE = local.github_team_entitlements_table_nm
      GITHUB_TEAM_REVOKE_QUEUE_URL   = local.github_team_revoke_queue_url
      # THE CONFIGURED ORGANIZATIONS: the SCIM sweep enumerates leases in each
      # one (a person has a separate GitHub identity per organization).
      GITHUB_ORGANIZATIONS = local.github_organizations_env
      # NO REVOKE_LAMBDA_NAME HERE: terraform forbids a resource referring to
      # itself (aws_lambda_function.revoke.function_name from within
      # aws_lambda_function.revoke's own config is a self-reference error),
      # and nothing running on this Lambda reads it anyway -- the only
      # reader, enqueue_scim_deprovision (src/services/scim_deprovision.py:252),
      # is called from the api tier only. main/api keep their own entry.
      #
      # NO FLAG_PROVIDER_REVOKE_VIA_WORKER HERE (fix-wave finding, CRITICAL):
      # this function IS the provider-authority tier -- unlike main/api, it
      # has no legitimate consumer for the seam flag. revoke_worker_enabled()
      # in src/services/grant_execution.py does not check "am I the revoke
      # function"; it only checks the two env vars. With the flag set here,
      # scim_deprovision's core.grants.revoke path (running ON this Lambda,
      # via src/app_revoke.py's scim_deprovision branch) would need to
      # self-invoke -- but revoke_exec's lambda:InvokeFunction grant
      # (grant_worker.tf's revoke_exec policy) only covers main/main_live,
      # not itself, so every SCIM deprovision revoke would AccessDenied the
      # moment an operator flips this variable to true, expecting it to arm
      # main/api only. Do not add a self-invoke grant instead: this function
      # carries reserved_concurrent_executions = 25 as its floor guarantee
      # (see above, "revocation can never be starved by public traffic") --
      # a synchronous self-invoke competing for that same reserved pool is a
      # reserved-concurrency deadlock hazard, not a fix.
      # Phase 6: the de-provisioning sweep RUNS HERE. The API Lambda answers the
      # IdP and then cross-invokes this function with action="scim_deprovision"
      # (src/app_revoke.py branches on it), so this is where
      # process_scim_deprovision reads the SCIM user row, resolves each grant's
      # policy, and intersects allowed_groups against groups that still exist.
      #
      # No SCIM_TOKENS_TABLE: the worker is invoked by IAM, never by a bearer
      # token, so it has no business reading token material.
      SCIM_USERS_TABLE    = aws_dynamodb_table.scim_users.name
      SCIM_GROUPS_TABLE   = aws_dynamodb_table.scim_groups.name
      ROLE_POLICIES_TABLE = aws_dynamodb_table.role_policies.name
      KILL_SWITCHES_TABLE = aws_dynamodb_table.kill_switches.name
      # NO WORKFLOWS_TABLE -- omitted for the redundancy half of the reasoning
      # above: `src/config.py`'s default already resolves this exact table
      # name, so the variable would add a plan entry for nothing. Unlike
      # `main`, this function has no `publish = true` and no Provisioned
      # Concurrency, so the alias hazard does not apply here -- keeping the
      # two blocks symmetrical is the point, not a second PC risk.
    }
  }

  # TERRAFORM OWNS THE IMAGE (release-engineering spec 4.2). See
  # agent_vending.tf for the full reasoning; the Makefile path that made
  # ignore_changes necessary is deleted in phase 4.
  publish = true

  lifecycle {
    precondition {
      # Same guard as agent_vend's/grant_worker's: once ANY release_functions
      # entry exists (this one), a null var.image_digest means the operator
      # ran `terraform apply` without `-var image_digest=...` -- fail loudly
      # rather than publish a version whose image_uri is "<repo>@" (an
      # invalid URI).
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...) once any release_functions entry exists; revoke has no out-of-band image path left."
    }
  }
}

# CodeDeploy shifts traffic on an alias, so every released function has one --
# see agent_vending.tf for the full ignore_changes reasoning (mirrored here).
resource "aws_lambda_alias" "revoke_live" {
  name             = "live"
  description      = "Traffic alias; version owned by CodeDeploy"
  function_name    = aws_lambda_function.revoke.function_name
  function_version = aws_lambda_function.revoke.version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

resource "aws_lambda_permission" "allow_scheduler" {
  statement_id  = "AllowEventBridgeScheduler"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.revoke.function_name
  principal     = "scheduler.amazonaws.com"
  source_arn    = "arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"
}

# This one authorizes the ALIAS, for every schedule created from now on.
resource "aws_lambda_permission" "allow_scheduler_alias" {
  statement_id  = "AllowEventBridgeSchedulerAlias"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.revoke.function_name
  qualifier     = aws_lambda_alias.revoke_live.name
  principal     = "scheduler.amazonaws.com"
  source_arn    = "arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"
}

# Allow API Gateway to invoke the main Lambda
resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.main.function_name
  qualifier     = aws_lambda_alias.main_live.name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.main.execution_arn}/*/*"
}
