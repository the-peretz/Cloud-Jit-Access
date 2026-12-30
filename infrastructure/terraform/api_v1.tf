# Read-only v1 API: a NEW API Gateway HTTP API (v2), deliberately separate from
# the existing REST API that serves POST /slack/events. Nothing in
# this file touches the Slack wiring.
#
# The Lambda runs the SAME ECR image as the bot with a different entrypoint,
# mirroring the revoke function (see lambda.tf image_config.command). One build,
# one push, one digest for three functions; a second Dockerfile target would
# double build time and let the bot and the API drift apart.

resource "aws_lambda_function" "api" {
  function_name = "${var.project_name}-api"
  role          = aws_iam_role.api_role.arn
  package_type  = "Image"
  # PLAN 3 TASK 8: the terraform-owned digest, not `:latest`. Same shape as
  # agent_vend/grant_worker/revoke -- see the null-digest precondition below.
  image_uri   = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout     = 29 # API Gateway HTTP API caps integration timeout at 30s
  memory_size = 1024
  # Leave room for cold starts and overlapping versions during a traffic
  # shift. Provisioned concurrency comes out of this reservation.
  reserved_concurrent_executions = 60

  image_config {
    command = ["src.api.handler.lambda_handler"]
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

      ACCESS_REQUESTS_TABLE = aws_dynamodb_table.access_requests.name
      ACCOUNTS_TABLE        = aws_dynamodb_table.accounts.name
      CONFIG_TABLE          = aws_dynamodb_table.config.name
      AUDIT_LOG_TABLE       = aws_dynamodb_table.audit_log.name
      SLACK_USERS_TABLE     = aws_dynamodb_table.slack_users.name
      AWS_USERS_TABLE       = aws_dynamodb_table.aws_users.name
      AWS_GOV_USERS_TABLE   = "CloudAccess-AwsGovUsers"
      API_KEYS_TABLE        = aws_dynamodb_table.api_keys.name
      AGENT_ISSUANCES_TABLE = aws_dynamodb_table.agent_issuances.name
      # Plan 3 Task 0: src/api/handler.py's MANIFEST has always required
      # both -- mcp_agent_tools.get_agent_session_credentials calls
      # is_token_family_tombstoned; admin_actions.py's revoke action calls
      # core/grants.py's revoke() (tombstone_grant), and mcp_agent_tools.py's
      # request_agent_access calls core/agent_grants.py's
      # create_agent_request (is_grant_tombstoned). api_role already grants
      # PutItem+GetItem on both tables (this file's iam.tf statement, Phase 2
      # agent access) -- only the env var was missing, formerly recorded in
      # tests/terraform/test_entrypoint_manifests.py's CONSEQUENCE_A_BACKLOG.
      GRANT_TOMBSTONES_TABLE         = aws_dynamodb_table.grant_tombstones.name
      TOKEN_FAMILY_TOMBSTONES_TABLE  = aws_dynamodb_table.token_family_tombstones.name
      SLACK_GATEWAY_FUNCTION_NAME    = aws_lambda_function.slack_boundary.function_name
      SSM_TENCENT_SECRET_ID          = "/cloud-access-bot/tencent-secret-id"
      SSM_TENCENT_SECRET_KEY         = "/cloud-access-bot/tencent-secret-key"
      SSM_TENCENT_ZONE_ID            = "/cloud-access-bot/tencent-zone-id"
      SSM_ALICLOUD_ACCESS_KEY_ID     = "/cloud-access-bot/alicloud-access-key-id"
      SSM_ALICLOUD_ACCESS_KEY_SECRET = "/cloud-access-bot/alicloud-access-key-secret"
      SSM_ALICLOUD_DIRECTORY_ID      = "/cloud-access-bot/alicloud-directory-id"

      WEB_ASSERTION_KEY_ID = aws_kms_key.web_assertion.key_id

      # PLAN 3 TASK 7: THE ALIAS ARN, same reasoning as lambda.tf's `main`
      # block -- this is a scheduler TARGET (src/services/revocation.py and
      # src/core/agent_grants.py both build a one-shot EventBridge schedule
      # from it), so an unqualified ARN here means every future revocation
      # scheduled from this Lambda fires against $LATEST.
      REVOKE_LAMBDA_ARN  = aws_lambda_alias.revoke_live.arn
      SCHEDULE_GROUP     = var.project_name
      SCHEDULER_ROLE_ARN = aws_iam_role.scheduler_role.arn

      MAIN_LAMBDA_ALIAS_ARN = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:live"

      # --- Phase 6 -------------------------------------------------------
      #
      # This Lambda serves /scim/* (tokens, users, groups) and reads policies
      # for eligibility and picker filtering, so it binds all four tables.
      SCIM_TOKENS_TABLE   = aws_dynamodb_table.scim_tokens.name
      SCIM_USERS_TABLE    = aws_dynamodb_table.scim_users.name
      SCIM_GROUPS_TABLE   = aws_dynamodb_table.scim_groups.name
      ROLE_POLICIES_TABLE = aws_dynamodb_table.role_policies.name
      WORKFLOWS_TABLE     = aws_dynamodb_table.workflows.name
      KILL_SWITCHES_TABLE = aws_dynamodb_table.kill_switches.name

      # REVOKE_LAMBDA_NAME is the single most failure-prone variable in this
      # phase, because nothing anywhere reports it missing.
      #
      # src/services/scim_deprovision.enqueue_scim_deprovision reads it with a
      # bare os.environ.get and raises RuntimeError when it is unset. Unlike
      # AWS_LAMBDA_FUNCTION_NAME (which Lambda provides) and
      # SELF_INVOKE_QUALIFIER (which defaults to "live" in code), it has NO
      # runtime default. Every SCIM router wraps the enqueue in try/except BY
      # DESIGN -- the SCIM response must never wait on, or fail because of, a
      # revocation sweep -- so an unset var produces: IdP gets its 200/204,
      # nothing is logged as an error to the caller, and OFFBOARDING SILENTLY
      # NEVER RUNS. A departed employee keeps cloud access, which is the exact
      # failure this phase exists to close.
      #
      # The NAME, not the ARN: it is passed as boto3's FunctionName alongside a
      # separate Qualifier=, and a qualified ARN plus a Qualifier is rejected.
      # (REVOKE_LAMBDA_ARN above is a different variable for a different
      # consumer -- services/revocation.py builds an EventBridge Scheduler
      # target from it, which does want the ARN.)
      #
      # PLAN 3 TASK 7: the ALIAS's function_name (identical string to the
      # bare function's -- an alias never renames its function). Referencing
      # aws_lambda_alias.revoke_live rather than aws_lambda_function.revoke
      # ties this wire to the alias resource a reviewer can see and matches
      # lambda.tf's identical assignment on `main`; the Qualifier this
      # caller already sends ("live", see enqueue_scim_deprovision) is what
      # actually routes the invoke to the alias -- this value only had to
      # keep being the bare name.
      REVOKE_LAMBDA_NAME = aws_lambda_alias.revoke_live.function_name

      # Task 18 (agent-access spec 3.7): the private vending worker's
      # function name, read by src.api.mcp_agent_tools.get_agent_session_
      # credentials for its synchronous lambda.invoke. Wired explicitly here
      # per this file's own convention (REVOKE_LAMBDA_NAME immediately
      # above) rather than left to that module's own literal fallback
      # ("cloud-access-bot-agent-vend") -- the fallback exists for local/test
      # runs with no Terraform-provisioned environment, not as a substitute
      # for wiring the real value in the deployed Lambda.
      #
      # PLAN 3 TASK 5: switched from aws_lambda_function.agent_vend to
      # aws_lambda_alias.agent_vend_live. The MCP tool appends ":live" to
      # whatever name it reads (see that module's own comment on why the
      # suffix lives in one place rather than being split between the
      # env var and the default) -- referencing the alias here, rather
      # than the bare function, is what ties this wire to the resource a
      # reviewer can see, and matches every other invoker in this file
      # that already targets an alias (REVOKE_LAMBDA_NAME still names the
      # bare function; revoke has no alias yet -- see
      # tests/terraform/test_release_contracts.py's
      # test_every_lambda_invoker_names_an_alias, which remains
      # xfail(strict=True) until Task 7).
      AGENT_VEND_FUNCTION_NAME = aws_lambda_alias.agent_vend_live.function_name

      GRANT_WORKER_FUNCTION_NAME = var.flag_provider_grant_via_worker ? "${aws_lambda_alias.grant_worker_live.function_name}:live" : ""

      ORIGIN_VERIFY_SECRET = random_password.origin_verify.result
      ORIGIN_VERIFY_MODE   = var.api_edge_origin_verify_mode

      FLAG_PROVIDER_REVOKE_VIA_WORKER             = tostring(var.flag_provider_revoke_via_worker)
      FLAG_PROVIDER_GRANT_VIA_WORKER              = tostring(var.flag_provider_grant_via_worker)
      JIT_PROVIDERS                               = join(",", sort(tolist(var.jit_providers)))
      FLAG_PROVIDER_AWS_GOV                       = tostring(var.flag_provider_aws_gov)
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
      FLAG_SANDBOX_LEASES                         = tostring(var.flag_sandbox_leases)

      SELF_INVOKE_QUALIFIER = "live"

      SPA_ORIGIN = "https://${var.site_domain}"

      AGENT_OAUTH_CLIENT_IDS = var.agent_oauth_client_ids
      }, var.risk_approvals == null ? {} : {
      RISK_APPROVALS = jsonencode(var.risk_approvals)
    })
  }

  publish = true

  lifecycle {
    precondition {
      # Same guard as agent_vend's/grant_worker's/revoke's: once ANY
      # release_functions entry exists, a null var.image_digest means the
      # operator ran `terraform apply` without `-var image_digest=...` --
      # fail loudly rather than publish a version whose image_uri is
      # "<repo>@" (an invalid URI).
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...) once any release_functions entry exists; api has no out-of-band image path left."
    }
  }
}

resource "aws_lambda_alias" "api_live" {
  name             = "live"
  function_name    = aws_lambda_function.api.function_name
  function_version = aws_lambda_function.api.version

  # Mirrors aws_lambda_alias.main_live in lambda.tf exactly: make deploy
  # (scripts/deploy_repoint_alias.py) publishes versions and repoints this
  # alias out-of-band on every code deploy; terraform owns the alias's
  # existence, the deploy pipeline owns which version it points at. Without
  # this, any terraform apply after a deploy would move `live` back to a
  # stale version terraform still has recorded, hitting the same
  # PC-pinned-alias InvalidParameterValueException documented for main in
  # MEMORY.md.
  #
  # PLAN 3 TASK 8: BOTH attributes. function_version because CodeDeploy
  # moves it; routing_config because CodeDeploy writes weights into it
  # during a canary, and an apply landing mid-shift would clear them --
  # completing the shift instantly and skipping the canary entirely.
  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

resource "aws_lambda_provisioned_concurrency_config" "api_version" {
  function_name = aws_lambda_function.api.function_name
  qualifier     = aws_lambda_function.api.version
  # During a release the reservation must cover two provisioned versions.
  provisioned_concurrent_executions = var.api_provisioned_concurrency
  skip_destroy                      = true
}

resource "aws_apigatewayv2_api" "api_v1" {
  name          = "${var.project_name}-api-v1"
  protocol_type = "HTTP"
  description   = "Read-only cloud access tracking API (FastAPI + Mangum)"

  disable_execute_api_endpoint = var.api_disable_default_endpoint

  cors_configuration {
    allow_origins = ["https://${var.site_domain}"]
    allow_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]
    allow_headers = ["authorization", "content-type", "x-request-id", "idempotency-key"]
    max_age       = 300
  }
}

resource "aws_apigatewayv2_integration" "api_v1" {
  api_id                 = aws_apigatewayv2_api.api_v1.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_alias.slack_boundary_live.arn
  payload_format_version = "2.0"
  timeout_milliseconds   = 29000
}

resource "aws_lambda_permission" "api_recovery_oauth_invoke" {
  statement_id  = "recovery-apigw-oauth-invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api_v1.execution_arn}/*/*"
}

resource "aws_apigatewayv2_route" "api_v1_proxy" {
  api_id    = aws_apigatewayv2_api.api_v1.id
  route_key = "ANY /{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.api_v1.id}"
}

resource "aws_apigatewayv2_route" "api_v1_v1" {
  api_id    = aws_apigatewayv2_api.api_v1.id
  route_key = "ANY /v1/{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.api_v1.id}"
}

resource "aws_apigatewayv2_route" "api_v1_mcp" {
  api_id    = aws_apigatewayv2_api.api_v1.id
  route_key = "POST /mcp"
  target    = "integrations/${aws_apigatewayv2_integration.api_v1.id}"
}

resource "aws_apigatewayv2_route" "api_v1_oauth" {
  api_id    = aws_apigatewayv2_api.api_v1.id
  route_key = "ANY /oauth/{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.api_v1.id}"
}

resource "aws_apigatewayv2_route" "api_v1_scim" {
  api_id    = aws_apigatewayv2_api.api_v1.id
  route_key = "ANY /scim/v2/{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.api_v1.id}"
}

# $default stage: no stage-name path prefix, so Mangum needs no base-path config
# and the routers' literal "/v1/..." paths are the real URLs.
resource "aws_apigatewayv2_stage" "api_v1_default" {
  api_id      = aws_apigatewayv2_api.api_v1.id
  name        = "$default"
  auto_deploy = true

  # Rate limiting. Account-level HTTP API defaults are 10000 rps / 5000 burst;
  # a few hundred users reading a dashboard need far less, and a low ceiling is
  # the cheapest protection against a runaway SPA poll loop.
  #
  # burst >= rate is deliberate: these are token-bucket parameters, where burst
  # is the bucket CAPACITY and rate is the refill rate. A capacity below the
  # per-second refill can never hold one second's worth of tokens, which makes
  # the burst value the effective ceiling and the rate value dead config. AWS's
  # own defaults keep the same ordering.
  default_route_settings {
    throttling_burst_limit = 200
    throttling_rate_limit  = 100
  }

  # The anonymous OAuth surface: register/token/revoke are also app-side
  # rate-limited, and authorize/callback gained per-IP buckets (audit G3) --
  # this is the gateway-level backstop above them.
  #
  # STAGE-GLOBAL, not per-IP/per-caller: this throttle is shared across every
  # caller hitting /oauth/*, not a bucket per source IP the way the app-level
  # limiters are. For multi-user bursts the GATEWAY is the tighter constraint
  # than the app's per-IP buckets -- e.g. more than ~10 simultaneous logins
  # (a deploy, an incident, a demo) can 429 EVERY one of them at the gateway
  # even though each individual IP is well within its own app-side budget.
  # Numbers are deliberate for an internal tool with a small user base;
  # resize here if a legitimate burst ever trips them.
  route_settings {
    route_key              = "ANY /oauth/{proxy+}"
    throttling_burst_limit = 10
    throttling_rate_limit  = 5
  }

  # Bulk IdP sync headroom, but bounded. There is no per-token limit, so this
  # throttle is the only one on SCIM.
  #
  # Also STAGE-GLOBAL: shared across every SCIM caller, not per-token. A
  # single IdP's bulk sync is the intended traffic shape this was sized for;
  # if a second IdP or a re-sync ever overlaps with one already in flight,
  # this is the shared ceiling both compete under.
  route_settings {
    route_key              = "ANY /scim/v2/{proxy+}"
    throttling_burst_limit = 50
    throttling_rate_limit  = 25
  }

  # Unknown paths, /.well-known discovery, and disabled /docs only. MCP
  # clients fetch discovery once per login; 2 rps is ample.
  #
  # Also STAGE-GLOBAL, and the tightest of the three: several MCP clients
  # bootstrapping discovery (/.well-known/oauth-authorization-server etc.) at
  # once can 429 on this route for ALL of them, since the ceiling is shared
  # across every caller of this route on this stage, not per client/IP.
  # Numbers are deliberate for an internal tool; resize here if a legitimate
  # burst ever trips them.
  route_settings {
    route_key              = "ANY /{proxy+}"
    throttling_burst_limit = 4
    throttling_rate_limit  = 2
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format = jsonencode({
      requestId      = "$context.requestId"
      httpMethod     = "$context.httpMethod"
      path           = "$context.path"
      status         = "$context.status"
      responseLength = "$context.responseLength"
      integrationErr = "$context.integrationErrorMessage"
      requestTime    = "$context.requestTime"
    })
  }
}

resource "aws_lambda_permission" "api_v1_invoke" {
  statement_id  = "AllowHttpApiV1Invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  # Qualified to the `live` alias, mirroring aws_lambda_permission.apigw in
  # lambda.tf for main. The integration above now invokes the alias, not
  # $LATEST, so the resource policy must authorize that exact
  # FunctionName+Qualifier pair -- Lambda checks both, and a policy naming
  # only the unqualified function denies a qualified call (same rule the
  # api_policy IAM statement below already relies on for its own qualified
  # self-invoke/cross-invoke grants). No separate $LATEST permission is kept:
  # nothing outside this Lambda's own terraform (grep confirms only
  # api_v1.tf's integration, iam.tf's self-invoke grant, and outputs.tf's ARN
  # output reference aws_lambda_function.api) ever calls the bare function
  # through API Gateway.
  qualifier  = aws_lambda_alias.api_live.name
  principal  = "apigateway.amazonaws.com"
  source_arn = "${aws_apigatewayv2_api.api_v1.execution_arn}/*/*"
}
