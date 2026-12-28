variable "aws_region" {
  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "This stack shares the CloudFront certificate with the regional API in us-east-1."
  }
  type    = string
  default = "us-east-1"
}

variable "aws_profile" {
  type    = string
  default = null
}

variable "project_name" {
  type    = string
  default = "cloud-access-bot"
}

variable "aws_account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "Supply the 12-digit AWS deployment account ID."
  }
}

variable "lambda_role_name" {
  type        = string
  description = "IAM role name for the main handler"
  default     = "cloud-access-bot-main-role"
}

variable "main_lambda_function_name" {
  type        = string
  description = "Lambda function name for the main handler"
  default     = "cloud-access-bot-main"
}

variable "aws_org_role_arn" {
  description = "IAM role in the AWS Organizations management account assumed by the bot for Identity Center operations"
  type        = string
  default     = ""
}

variable "isb_m2m_role_arn" {
  description = "ISB (Innovation Sandbox on AWS) M2M role in the ISB hub account that the revoke function assumes, with the ExternalId in SSM /cloud-access-bot/isb-external-id, to call the leases API. Empty creates no AssumeRole grant. Must equal the isb_m2m_role_arn key in CloudAccess-Config."
  type        = string
  default     = ""
  validation {
    condition     = can(regex("^$|^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.isb_m2m_role_arn))
    error_message = "isb_m2m_role_arn must be empty or an arn:aws:iam role ARN."
  }
}

variable "aws_gov_agent_vend_hub_role_arn" {
  description = "GovCloud vend hub role (cab-agent-vend-hub) that the agent-vending Lambda assumes with the GovCloud vend access key; empty disables GovCloud vending. Never grant this role through an IAM role policy."
  type        = string
  default     = ""
  validation {
    condition     = can(regex("^$|^arn:aws-us-gov:iam::[0-9]{12}:role/cab-agent-vend-hub$", var.aws_gov_agent_vend_hub_role_arn))
    error_message = "aws_gov_agent_vend_hub_role_arn must be empty or the GovCloud vend hub role ARN."
  }
}

variable "spa_bucket_name" {
  description = "S3 bucket holding the built SPA. Must be globally unique."
  type        = string
}

variable "spa_price_class" {
  description = "CloudFront price class. 100 = North America + Europe, sufficient for internal use."
  type        = string
  default     = "PriceClass_100"
}


variable "site_domain" {
  description = "Public hostname of the web console (CloudFront alias)"
  type        = string
}

variable "api_domain" {
  description = "Public hostname of the v1/SCIM/MCP/OAuth API (API Gateway custom domain)"
  type        = string
}


variable "agent_vendor_external_id" {
  description = "External identifier for the optional cross-account agent role StackSet. Leave empty to disable."
  type        = string
  default     = ""
  sensitive   = true
}

variable "agent_stackset_call_as" {
  description = "StackSet execution mode, SELF or DELEGATED_ADMIN."
  type        = string
  default     = "SELF"

  validation {
    condition     = contains(["SELF", "DELEGATED_ADMIN"], var.agent_stackset_call_as)
    error_message = "agent_stackset_call_as must be \"SELF\" or \"DELEGATED_ADMIN\"."
  }
}

variable "agent_canary_ou_id" {
  description = "Optional pilot OU for the agent role StackSet."
  type        = string
  default     = ""
}

variable "agent_oauth_client_ids" {
  description = "Comma-separated client IDs for agent authentication."
  type        = string
  default     = ""
}

variable "flag_provider_revoke_via_worker" {
  description = "Enable provider revoke via worker."
  type        = bool
  default     = false
}

variable "api_disable_default_endpoint" {
  description = "Disable the default API Gateway endpoint after verifying custom DNS."
  type        = bool
  default     = false
}

variable "api_edge_origin_verify_mode" {
  description = "Origin header verification mode. Use off, log or enforce."
  type        = string
  default     = "off"
}

variable "flag_provider_grant_via_worker" {
  description = "Enable provider grant via worker."
  type        = bool
  default     = false
}

variable "flag_provider_aws_gov" {
  description = "Enable provider aws gov."
  type        = bool
  default     = false
}

variable "provision_oci_lane" {
  description = "Provision the OCI executor and its release resources. Keep enabled until all grants have been revoked."
  type        = bool
  default     = false
  nullable    = false
}

variable "flag_provider_oci" {
  description = "Enable provider oci."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = !var.flag_provider_oci || var.provision_oci_lane
    error_message = "Set provision_oci_lane = true before enabling flag_provider_oci."
  }
}

variable "provision_gcp_lane" {
  description = "Provision the GCP executor and its release resources. Keep enabled until all grants have been revoked."
  type        = bool
  default     = false
  nullable    = false
}

variable "flag_provider_gcp" {
  description = "Enable provider gcp."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = !var.flag_provider_gcp || var.provision_gcp_lane
    error_message = "Set provision_gcp_lane = true before enabling flag_provider_gcp."
  }
}

variable "gcp_organization_id" {
  description = "Numeric id of the Google Cloud organization the lane lists projects under (GCP_ORGANIZATION_ID)."
  type        = string
  default     = ""
}

variable "gcp_wif_audience" {
  description = <<-EOT
    Workload Identity Federation audience the Google lane presents to Google STS (GCP_WIF_AUDIENCE). Empty until the
    runbook creates the pool: the lane's readiness reports not ok while it is empty, which is intended while dark.
  EOT
  type        = string
  default     = ""
}

variable "gcp_service_account_email" {
  description = <<-EOT
    Service account the Google lane impersonates (GCP_SERVICE_ACCOUNT_EMAIL). Empty until the runbook creates it: the
    lane's readiness reports not ok while it is empty, which is intended while dark.
  EOT
  type        = string
  default     = ""
}

variable "gcp_allowed_member_domains" {
  description = "Email domains the Google lane will grant to (GCP_ALLOWED_MEMBER_DOMAINS, joined with commas)."
  type        = list(string)
  default     = []
}

variable "gcp_expiry_ceiling_hours" {
  description = "Longest expiry, in hours, the Google lane will put on a binding (GCP_EXPIRY_CEILING_HOURS)."
  type        = number
  default     = 24
}

variable "flag_slack_account_scoped_permission_picker" {
  description = "Enable slack account scoped permission picker."
  type        = bool
  default     = false
}

variable "flag_requests_replace_automated_pending" {
  description = "Enable requests replace automated pending."
  type        = bool
  default     = false
}

variable "flag_requests_refuse_recent_identical_grant" {
  description = "Enable requests refuse recent identical grant."
  type        = bool
  default     = false
}

variable "flag_revoke_expiry_verify_close" {
  description = "Enable revoke expiry verify close."
  type        = bool
  default     = false
}

variable "flag_revoke_expiry_retry" {
  description = "ROLLOUT FLAG. Registered as revoke.expiry_retry and projected onto the revoke Lambda."
  type        = bool
  default     = false
}

variable "flag_revoke_tencent_absent_codes" {
  description = "Enable revoke tencent absent codes."
  type        = bool
  default     = false
}

variable "flag_revoke_alicloud_exact_absent_codes" {
  description = "Enable revoke alicloud exact absent codes."
  type        = bool
  default     = false
}

variable "flag_grants_keep_schedule_on_decline" {
  description = "Enable grants keep schedule on decline."
  type        = bool
  default     = false
}

variable "flag_console_roles" {
  description = "Enable console roles."
  type        = bool
  default     = false
}

variable "flag_grants_create_conflict_retry" {
  description = "Enable grants create conflict retry."
  type        = bool
  default     = false
}

variable "flag_grants_refuse_permanent_roles" {
  description = "Enable grants refuse permanent roles."
  type        = bool
  default     = false
}

variable "flag_sandbox_leases" {
  description = "Enable sandbox leases."
  type        = bool
  default     = false
}

variable "flag_slack_account_search_projection" {
  description = "Enable slack account search projection."
  type        = bool
  default     = false
}

variable "flag_sync_provider_role_catalogs" {
  description = "Enable sync provider role catalogs."
  type        = bool
  default     = false
}

variable "picker_projection_heartbeat_alarm" {
  description = "STAGED-ACTIVATION SWITCH. This is NOT a rollout flag. Enable after account picker projection is active."
  type        = bool
  default     = false
}

variable "api_key_authority_cutover_stage" {
  description = "0 preserves legacy API key issuance during additive setup; 1 removes general-handler key writes after boundary routing is verified."
  type        = number
  default     = 0
  validation {
    condition     = contains([0, 1], var.api_key_authority_cutover_stage)
    error_message = "api_key_authority_cutover_stage must be 0 (setup) or 1 (boundary-only issuance)."
  }
}

variable "flag_github_jit_workers_enabled" {
  description = "Enable github jit workers enabled."
  type        = bool
  default     = false

  validation {
    # THE GUARD FROM github_jit_config_guard.tf, now expressible directly.
    # Inert (this flag false) is always valid -- it is the state the branch
    # ships in. Enabling this lane requires the full five-value
    # configuration, because all three lanes reach GitHub through the same
    # broker and the same organization scope.
    #
    # Repeated on all three gating variables rather than written once: a
    # validation block can only fail its OWN variable, so a single copy
    # would let an operator enable a DIFFERENT lane with the same
    # configuration missing.
    condition = (
      !var.flag_github_jit_workers_enabled
      ) || (
      var.github_app_id != ""
      && var.github_organization_id != ""
      && var.github_organization_login != ""
      && var.github_app_private_key_secret_arn != ""
      && var.image_digest != null
    )
    error_message = <<-EOT
      flag_github_jit_workers_enabled is true but the GitHub JIT deployment
      configuration is incomplete. ALL FIVE of these must be set in
      infrastructure/terraform/terraform.tfvars first:

        github_app_id                      the App's numeric App ID
        github_organization_id             the organization's NUMERIC database id
        github_organization_login          the same organization's login
        github_app_private_key_secret_arn  ARN of the secret holding the App
                                           private key -- the ARN only; the
                                           PEM is stored out of band and
                                           never appears in Terraform
        image_digest                       sha256:<64 hex>, from `make github-digest`
                                           (set via CI `-var image_digest=...`,
                                           never in terraform.tfvars)

      See docs/github-jit-operations.md ("Deployment configuration values")
      for how to obtain each one. Set the flag back to false to apply the
      inert configuration.
    EOT
  }
}

variable "slack_workspace_id" {
  description = "Workspace ID accepted by the identity boundary."
  type        = string

  validation {
    condition     = can(regex("^T[A-Z0-9]{7,}$", var.slack_workspace_id))
    error_message = "slack_workspace_id must be a real Slack team id (e.g. T01ABCDEFGH); set it in terraform.tfvars before applying."
  }
}

variable "github_app_private_key_secret_arn" {
  description = "Secrets Manager ARN of the GitHub App key. Supply only its ARN."
  type        = string
  default     = ""

  validation {
    condition     = var.github_app_private_key_secret_arn == "" || can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+$", var.github_app_private_key_secret_arn))
    error_message = "github_app_private_key_secret_arn must be an ARN of a secret (arn:aws:secretsmanager:<region>:<account>:secret:<name>), or \"\" before the App exists. It is a REFERENCE -- never paste the PEM here."
  }
}

variable "github_app_id" {
  description = "Numeric GitHub App ID."
  type        = string
  default     = ""

  validation {
    condition     = var.github_app_id == "" || can(regex("^[0-9]+$", var.github_app_id))
    error_message = "github_app_id must be the App's numeric App ID (digits only), or \"\" while the App does not exist yet."
  }
}

variable "github_organization_id" {
  description = "Numeric ID of the authorized GitHub organization."
  type        = string
  default     = ""

  validation {
    condition     = var.github_organization_id == "" || can(regex("^[0-9]+$", var.github_organization_id))
    error_message = "github_organization_id must be the organization's NUMERIC database id (digits only, e.g. 12345678 from `gh api orgs/<login> --jq .id`), not its login and not the O_-prefixed GraphQL node id."
  }
}

variable "github_organization_login" {
  description = "Login of the GitHub organization allowed to receive access."
  type        = string
  default     = ""

  validation {
    condition     = var.github_organization_login == "" || can(regex("^[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}$", var.github_organization_login))
    error_message = "github_organization_login must be a GitHub organization login (alphanumerics and single inner hyphens, <= 39 chars), not a numeric id and not a URL."
  }
}

# ---------------------------------------------------------------------------
# GitHub JIT ROLLOUT CONTROLS (Task 24)
# ---------------------------------------------------------------------------
#
# THREE FLAGS, NOT ONE, AND THE SEPARATION IS A SAFETY PROPERTY rather than a
# convenience. Design section 8: "Rollback disables new GitHub requests/grants
# while keeping credentials, queues, schedules, authority records, and
# revocation workers operational until all managed access is verified cleaned
# up."
#
# A single kill switch cannot express that. Flipping it during an incident
# would stop the revoke worker and the reconciliation sweep alongside intake,
# and every grant already outstanding would then sit at its deadline with
# nothing left to act on it -- access that never ends, which design section 7
# names as the worst outcome this whole feature exists to prevent. So:
#
#   flag_github_jit_workers_enabled   the MASTER switch. Creates the execution
#                                surface at all. Turning it off is a teardown,
#                                not a rollback, and must not be used as one
#                                while any lease is live.
#   flag_github_jit_accept_requests   INTAKE. Whether a new GitHub request may be
#                                created. Reaches the trusted boundary as an
#                                environment variable rather than a `count`,
#                                because intake is a decision made per
#                                request, not a resource that exists or does
#                                not.
#   flag_github_jit_grant_enabled     GRANTING. Whether the grant lane exists.
#
# WHAT IS GATED BY NEITHER OF THE LAST TWO, deliberately and pinned by
# tests/terraform/test_github_jit_deploy.py: the revoke worker, the revoke
# broker, the reconciliation sweep, both revoke queues, the expiry and
# reconciliation schedules and every alarm. Cleanup outlives intake.
#
# The authority function is also NOT gated by the intake flag. Its execution
# half authorizes work that was ALREADY accepted and approved; stopping it
# with an intake switch would leave approved intents that can neither execute
# nor expire.

variable "flag_github_jit_accept_requests" {
  validation {
    condition     = !var.flag_github_jit_accept_requests || var.flag_github_jit_workers_enabled
    error_message = "Enable GitHub JIT workers before enabling requests or grants."
  }

  description = "Enable github jit accept requests. Workers must be enabled first."
  type        = bool
  default     = false

  validation {
    # THE GUARD FROM github_jit_config_guard.tf, now expressible directly.
    # Inert (this flag false) is always valid -- it is the state the branch
    # ships in. Enabling this lane requires the full five-value
    # configuration, because all three lanes reach GitHub through the same
    # broker and the same organization scope.
    #
    # Repeated on all three gating variables rather than written once: a
    # validation block can only fail its OWN variable, so a single copy
    # would let an operator enable a DIFFERENT lane with the same
    # configuration missing.
    condition = (
      !var.flag_github_jit_accept_requests
      ) || (
      var.github_app_id != ""
      && var.github_organization_id != ""
      && var.github_organization_login != ""
      && var.github_app_private_key_secret_arn != ""
      && var.image_digest != null
    )
    error_message = <<-EOT
      flag_github_jit_accept_requests is true but the GitHub JIT deployment
      configuration is incomplete. ALL FIVE of these must be set in
      infrastructure/terraform/terraform.tfvars first:

        github_app_id                      the App's numeric App ID
        github_organization_id             the organization's NUMERIC database id
        github_organization_login          the same organization's login
        github_app_private_key_secret_arn  ARN of the secret holding the App
                                           private key -- the ARN only; the
                                           PEM is stored out of band and
                                           never appears in Terraform
        image_digest                       sha256:<64 hex>, from `make github-digest`
                                           (set via CI `-var image_digest=...`,
                                           never in terraform.tfvars)

      See docs/github-jit-operations.md ("Deployment configuration values")
      for how to obtain each one. Set the flag back to false to apply the
      inert configuration.
    EOT
  }
}

variable "flag_github_jit_grant_enabled" {
  validation {
    condition     = !var.flag_github_jit_grant_enabled || var.flag_github_jit_workers_enabled
    error_message = "Enable GitHub JIT workers before enabling requests or grants."
  }

  description = "Enable github jit grant enabled. Workers must be enabled first."
  type        = bool
  default     = false

  validation {
    # THE GUARD FROM github_jit_config_guard.tf, now expressible directly.
    # Inert (this flag false) is always valid -- it is the state the branch
    # ships in. Enabling this lane requires the full five-value
    # configuration, because all three lanes reach GitHub through the same
    # broker and the same organization scope.
    #
    # Repeated on all three gating variables rather than written once: a
    # validation block can only fail its OWN variable, so a single copy
    # would let an operator enable a DIFFERENT lane with the same
    # configuration missing.
    condition = (
      !var.flag_github_jit_grant_enabled
      ) || (
      var.github_app_id != ""
      && var.github_organization_id != ""
      && var.github_organization_login != ""
      && var.github_app_private_key_secret_arn != ""
      && var.image_digest != null
    )
    error_message = <<-EOT
      flag_github_jit_grant_enabled is true but the GitHub JIT deployment
      configuration is incomplete. ALL FIVE of these must be set in
      infrastructure/terraform/terraform.tfvars first:

        github_app_id                      the App's numeric App ID
        github_organization_id             the organization's NUMERIC database id
        github_organization_login          the same organization's login
        github_app_private_key_secret_arn  ARN of the secret holding the App
                                           private key -- the ARN only; the
                                           PEM is stored out of band and
                                           never appears in Terraform
        image_digest                       sha256:<64 hex>, from `make github-digest`
                                           (set via CI `-var image_digest=...`,
                                           never in terraform.tfvars)

      See docs/github-jit-operations.md ("Deployment configuration values")
      for how to obtain each one. Set the flag back to false to apply the
      inert configuration.
    EOT
  }
}

# ---------------------------------------------------------------------------
# BLOCKER 1 (WRITE SIDE): the staged admin-write IAM cutover.
# ---------------------------------------------------------------------------

variable "admin_write_cutover_stage" {
  description = "Admin write permissions. Stage 0 prepares, 1 overlaps and 2 restricts to the boundary."
  type        = number
  default     = 0

  validation {
    condition     = contains([0, 1, 2], var.admin_write_cutover_stage)
    error_message = "admin_write_cutover_stage must be 0 (pre-cutover), 1 (boundary granted, overlap) or 2 (general API revoked)."
  }
}

# ---------------------------------------------------------------------------
# Release engineering (Plan 2 / Plan 3): the shared-image digest
# ---------------------------------------------------------------------------

variable "image_digest" {
  description = "Immutable ECR image digest used by Lambda functions. Use sha256 followed by 64 hexadecimal digits."
  type        = string
  default     = null

  validation {
    condition     = var.image_digest == null || can(regex("^sha256:[0-9a-f]{64}$", var.image_digest))
    error_message = "image_digest must be an immutable digest of the form sha256:<64 lowercase hex>, never a tag."
  }
}

variable "readiness_drill_wrong_sha" {
  description = "Deliberately fail readiness during an isolated recovery drill."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Ops alarms -> Slack via AWS Chatbot (ops_chatbot.tf)
# ---------------------------------------------------------------------------

variable "ops_chatbot_slack_team_id" {
  description = <<-EOT
    Slack workspace authorized in AWS Chatbot. Leave empty to disable.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.ops_chatbot_slack_team_id == "" || can(regex("^T[A-Z0-9]{8,}$", var.ops_chatbot_slack_team_id))
    error_message = "ops_chatbot_slack_team_id must be a Slack team id shaped like T followed by 8+ alphanumerics (e.g. T01ABCDEFGH), or \"\" before the workspace is authorized."
  }
}

variable "ops_chatbot_slack_channel_id" {
  description = <<-EOT
    Slack channel for alarm notifications. Required when Chatbot is enabled.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.ops_chatbot_slack_team_id == "" || can(regex("^[CG][A-Z0-9]{8,}$", var.ops_chatbot_slack_channel_id))
    error_message = "ops_chatbot_slack_channel_id must be a Slack channel id shaped like C or G followed by 8+ alphanumerics."
  }
}

variable "api_provisioned_concurrency" {
  description = "Provisioned concurrency on api's published version. 2x must stay <= api's reserved_concurrent_executions (35) during a release overlap."
  type        = number
  default     = 5

  validation {
    condition     = var.api_provisioned_concurrency >= 1 && var.api_provisioned_concurrency <= 17 && floor(var.api_provisioned_concurrency) == var.api_provisioned_concurrency
    error_message = "api_provisioned_concurrency must be an integer in 1..17 (2x < reserved 35 during a release overlap)."
  }
}

# A cancelled release can leave a third version holding PC (skip_destroy keeps
# it warm until the superseded config is deleted), so 2x stays strictly below
# reserved (50) and the rest is on-demand room during a canary overlap.
variable "main_provisioned_concurrency" {
  description = "Provisioned concurrency on main's published version. 2x must stay < main's reserved_concurrent_executions (50) during a release overlap."
  type        = number
  default     = 2

  validation {
    condition     = var.main_provisioned_concurrency >= 1 && var.main_provisioned_concurrency <= 24 && floor(var.main_provisioned_concurrency) == var.main_provisioned_concurrency
    error_message = "main_provisioned_concurrency must be an integer in 1..24 (2x < reserved 50 during a release overlap)."
  }
}

variable "ops_email" {
  description = "Email address for SNS alarm notifications. Confirm the subscription after deployment."
  type        = string
}

variable "github_actions" {
  description = "Optional GitHub Actions plan role. Protect the configured branch before enabling. Match the repository portion of the OIDC subject, including numeric ID suffixes when present."
  type = object({
    repository   = string
    branch       = string
    state_bucket = string
    lock_table   = string
  })
  default = null
  validation {
    condition = var.github_actions == null ? true : (
      can(regex("^[A-Za-z0-9-]+(@[0-9]+)?/[A-Za-z0-9_.-]+(@[0-9]+)?$", var.github_actions.repository)) &&
      can(regex("^[A-Za-z0-9_./-]+$", var.github_actions.branch)) &&
      can(regex("^[a-z0-9.-]{3,63}$", var.github_actions.state_bucket)) &&
      can(regex("^[a-zA-Z0-9_.-]{3,255}$", var.github_actions.lock_table))
    )
    error_message = "Supply an exact owner/repo, branch, S3 state bucket and DynamoDB lock table."
  }
}

variable "jit_providers" {
  description = "Base providers enabled for new access. GovCloud, GCP and OCI use their respective provider flags."
  type        = set(string)
  default     = []
  validation {
    condition     = length(setsubtract(var.jit_providers, ["aws", "tencent", "alicloud"])) == 0
    error_message = "Choose base providers from aws, tencent and alicloud."
  }
}

variable "oci_tenancy_labels" {
  description = "Account picker labels for the two OCI credential slots"
  type        = object({ DEFAULT = string, TEST = string })
  default     = { DEFAULT = "DEFAULT", TEST = "TEST" }
}

variable "risk_approvals" {
  description = "Manual approval guardrails. See docs/risk-approvals.md for supported patterns and exact account or repository IDs."
  # An object type would discard unknown keys and coerce numeric IDs to strings.
  type    = any
  default = null

  validation {
    condition = var.risk_approvals == null ? true : try(
      length(jsonencode(var.risk_approvals)) <= 384 &&
      length(keys(var.risk_approvals)) > 0 &&
      alltrue([
        for key, value in var.risk_approvals :
        key == "max_hours" ? can(regex("^[1-9][0-9]*$", jsonencode(value))) :
        contains(["permissions", "accounts"], key) &&
        startswith(jsonencode(value), "[") && length(value) > 0 &&
        alltrue([
          for entry in value :
          startswith(jsonencode(entry), "\"") &&
          can(regex(key == "accounts" ? "^[a-zA-Z0-9._:/@+=,-]+$" : "^[a-zA-Z0-9._:/@+=,*?-]+$", entry))
        ])
      ]), false
    )
    error_message = "Supply a nonempty object up to 384 JSON bytes with permissions (patterns), accounts (exact string IDs) or max_hours (positive integer). Omit unused fields."
  }
}
