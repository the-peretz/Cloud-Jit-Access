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

variable "flag_lanes_gcp_prune_expired_bindings" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as lanes.gcp_prune_expired_bindings and projected onto the Google lane alone.
    On lets an add refused at Google's 20-bindings-per-role-and-member limit first delete the bot's own
    bindings that expired more than 24 hours ago, then retry once. Default false refuses the add as today.
  EOT
  type        = bool
  default     = false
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

variable "flag_revoke_expiry_sweep" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as revoke.expiry_sweep and projected onto the revoke Lambda.
    Enables the alert-only sweep_grant_invariants action to detect expiry state inconsistencies.
    It ships alert-only; any automatic action is controlled by a separate flag. Default false keeps the action dark.
  EOT
  type        = bool
  default     = false
}

variable "flag_revoke_expiry_sweep_auto_revoke" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as revoke.expiry_sweep_auto_revoke and projected onto the revoke Lambda.
    With flag_revoke_expiry_sweep also on, the sweep re-drives the scheduled-expiry revoke for overdue approved
    grants (bounded per tick). Default false keeps the sweep alert-only.
  EOT
  type        = bool
  default     = false
}

variable "flag_revoke_coverage_truncation_holds" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as revoke.coverage_truncation_holds and projected onto the revoke Lambda.
    On makes a scheduled expiry whose coverage walk was truncated hold the delete (retry, then page)
    instead of deleting. Default false keeps today's delete.
  EOT
  type        = bool
  default     = false
}

variable "flag_agent_sessions_close_expired" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as agent_sessions.close_expired and projected onto the revoke Lambda.
    On makes the sync_accounts run move expired agent_session rows from approved to expired.
    Default false leaves them approved.
  EOT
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

variable "flag_revoke_aws_confirm_deletion" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as revoke.aws_confirm_deletion and projected onto revoke, main, and api.
    An AWS or AWS GovCloud revoke succeeds only after DescribeAccountAssignmentDeletionStatus confirms
    the deletion; OFF preserves today's accept-and-succeed behavior.
  EOT
  type        = bool
  default     = false
}

variable "flag_grants_keep_schedule_on_decline" {
  description = "Enable grants keep schedule on decline."
  type        = bool
  default     = false
}

variable "flag_api_keys_revoke_on_offboarding" {
  description = <<-EOT
    ROLLOUT FLAG. Registered as api_keys.revoke_on_offboarding and projected onto slack_boundary.
    On revokes the API keys of a SCIM user on a deactivate or delete edge (a JumpCloud group
    unbind/rebind therefore revokes members' keys; keys are never un-revoked). Off does nothing.
  EOT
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
  description = <<-EOT
    ROLLOUT FLAG. Registered as grants.refuse_permanent_roles and projected onto main and api.
    On refuses each permanent cloud role individually: it is left out of the account's catalog and picker and a request for it fails;
    the account's other roles stay usable, and an account whose roles are all permanent has none.
    Off preserves today's permanent-role validation behavior.
  EOT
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

variable "lane_picker_projection_heartbeat_alarm" {
  description = <<-EOT
    STAGED-ACTIVATION SWITCH for the gcp and oci picker projection heartbeat alarms in alarms.tf. NOT a
    rollout flag and NOT in the flag registry. Each lane needs its own successful publication before
    missing data can signal a failure. Keep flag_slack_account_search_projection and its flag_provider_*
    on. Enable it by a reviewed terraform.tfvars PR only AFTER a picker_projection_publish
    provider=<lane> outcome=written line has been observed for each enabled lane; before that, the alarm
    would page on a metric that has never had a datapoint.
  EOT
  type        = bool
  default     = false
}

variable "scim_liveness_alarm" {
  description = <<-EOT
    STAGED-ACTIVATION SWITCH for the "no authenticated SCIM request in 24 hours" alarm in alarms.tf.
    NOT a rollout flag and NOT in the flag registry. Set it true by a reviewed terraform.tfvars PR only
    AFTER the cloud_access.scim.request_authenticated line has been seen hourly for 48 h; the alarm treats
    missing data as breaching, so arming it before that would page on a metric with no history. A
    A kill switch does not silence it (it reads this variable): set it back to false in a tfvars PR.
  EOT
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
    # ships in. Enabling this lane requires a complete organization list
    # and an image digest, because all three lanes reach GitHub through the
    # same broker and the same organization scope.
    #
    # Repeated on all three gating variables rather than written once: a
    # validation block can only fail its OWN variable, so a single copy
    # would let an operator enable a DIFFERENT lane with the same
    # configuration missing.
    condition = (
      !var.flag_github_jit_workers_enabled
      ) || (
      length(var.github_organizations) > 0
      && alltrue([for o in var.github_organizations : o.organization_id != "" && o.installation_id != "" && o.login != "" && o.app_id != "" && o.private_key_secret_arn != ""])
      && var.image_digest != null
    )
    error_message = <<-EOT
      flag_github_jit_workers_enabled is true but the GitHub JIT deployment
      configuration is incomplete. BOTH of these must be set first:

        github_organizations               a non-empty list in
                                           infrastructure/terraform/terraform.tfvars;
                                           every entry needs installation_id,
                                           organization_id (the NUMERIC database
                                           id), login, app_id (the App's numeric
                                           App ID) and private_key_secret_arn
                                           (ARN of the secret holding the App
                                           private key -- the ARN only; the PEM
                                           is stored out of band and never
                                           appears in Terraform)
        image_digest                       sha256:<64 hex> of the published worker image
                                           (set via CI `-var image_digest=...`,
                                           never in terraform.tfvars)

      See docs/wiki/Providers.md for how to obtain each one. Set the flag back to false to apply the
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

variable "github_organizations" {
  description = <<-EOT
    The GitHub organizations this deployment may sync and grant against, in
    SYNC ORDER. The FIRST entry is the primary organization only for the sync
    order and the sync's top-level result; every organization has its own
    per-org keys and its own App.

    Each entry is one organization and the one GitHub App installed on it:

      installation_id          the reviewed numeric App installation ID
      organization_id          the organization's NUMERIC database id (digits
                               only, from `gh api orgs/<login> --jq .id`), not
                               its login and not the O_-prefixed GraphQL node
                               id. THIS IS AN AUTHORIZATION INPUT, not
                               plumbing: it is compared to the REST payload's
                               `owner.id` and the GraphQL
                               `organization.databaseId`, both numeric. A node
                               id would not error -- it would drop every
                               enumerated row as a foreign owner and return
                               complete-and-empty.
      login                    the same organization's login. Used only to
                               BUILD the enumeration path; every ownership
                               decision is made on the numeric id. A RENAMED
                               organization silently breaks enumeration until
                               this is updated.
      app_id                   the App's numeric App ID, the `iss` claim of the
                               short-lived App JWT the broker mints. Not a
                               secret: public metadata on the App's page.
      private_key_secret_arn   ARN of the Secrets Manager secret holding the
                               App private key.

    AN ARN, AND ONLY AN ARN. The key material is NEVER in Terraform: not in
    this variable's value, not in a tfvars file that would be committed, and
    not in state. Spec section 5: "Do not store keys or tokens in Terraform
    variables/state, logs, queue bodies, UI, or request records." There is
    deliberately NO Secrets Manager secret resource and no secret VERSION
    resource anywhere in this configuration -- an inline secret value in HCL
    is a secret in state, in every plan output, and in every operator's
    terminal scrollback. (Those type names are described rather than spelled
    out: tests/terraform/test_github_jit.py asserts the literal strings
    appear in no .tf file.) The secret is created and populated OUT OF BAND
    by an operator; its payload is JSON:

        {"current":  {"pem": "<the PEM-encoded App key>"},
         "retiring": {"pem": "...", "retire_after": "<iso8601>"}}

    `retiring` is optional and exists only for a BOUNDED rotation window:
    src/github_jit/broker.py falls back to it on a rejected authentication,
    and only while `now < retire_after`.

    Default [] so the configuration is valid before an organization is
    onboarded; the three rollout flags refuse to be enabled with an empty
    list, and an empty GITHUB_ORGANIZATIONS refuses at runtime rather than
    meaning "any organization". The per-field shape checks below are
    unconditional, and ids and logins must be unique (logins case-insensitively).
  EOT
  type = list(object({
    installation_id        = string
    organization_id        = string
    login                  = string
    app_id                 = string
    private_key_secret_arn = string
  }))
  default = []

  validation {
    condition     = alltrue([for o in var.github_organizations : can(regex("^[1-9][0-9]{0,18}$", o.installation_id))]) && length(distinct([for o in var.github_organizations : o.installation_id])) == length(var.github_organizations)
    error_message = "Use a distinct reviewed numeric installation ID for each organization."
  }

  validation {
    condition     = alltrue([for o in var.github_organizations : can(regex("^[1-9][0-9]{0,18}$", o.organization_id))])
    error_message = "github_organizations: every organization_id must be the organization's NUMERIC database id (digits only, e.g. 12345678 from `gh api orgs/<login> --jq .id`), not its login and not the O_-prefixed GraphQL node id."
  }

  validation {
    condition     = alltrue([for o in var.github_organizations : can(regex("^[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}$", o.login))])
    error_message = "github_organizations: every login must be a GitHub organization login (alphanumerics and single inner hyphens, <= 39 chars), not a numeric id and not a URL."
  }

  validation {
    condition     = alltrue([for o in var.github_organizations : can(regex("^[1-9][0-9]{0,18}$", o.app_id))])
    error_message = "github_organizations: every app_id must be the App's numeric App ID (digits only)."
  }

  validation {
    condition     = alltrue([for o in var.github_organizations : can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+$", o.private_key_secret_arn))])
    error_message = "github_organizations: every private_key_secret_arn must be an ARN of a secret (arn:aws:secretsmanager:<region>:<account>:secret:<name>). It is a REFERENCE -- never paste the PEM here."
  }

  validation {
    condition = (
      length(distinct([for o in var.github_organizations : o.organization_id])) == length(var.github_organizations)
      && length(distinct([for o in var.github_organizations : lower(o.login)])) == length(var.github_organizations)
    )
    error_message = "github_organizations: organization_id values must be unique, and login values must be unique ignoring case."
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
    # ships in. Enabling this lane requires a complete organization list
    # and an image digest, because all three lanes reach GitHub through the
    # same broker and the same organization scope.
    #
    # Repeated on all three gating variables rather than written once: a
    # validation block can only fail its OWN variable, so a single copy
    # would let an operator enable a DIFFERENT lane with the same
    # configuration missing.
    condition = (
      !var.flag_github_jit_accept_requests
      ) || (
      length(var.github_organizations) > 0
      && alltrue([for o in var.github_organizations : o.organization_id != "" && o.installation_id != "" && o.login != "" && o.app_id != "" && o.private_key_secret_arn != ""])
      && var.image_digest != null
    )
    error_message = <<-EOT
      flag_github_jit_accept_requests is true but the GitHub JIT deployment
      configuration is incomplete. BOTH of these must be set first:

        github_organizations               a non-empty list in
                                           infrastructure/terraform/terraform.tfvars;
                                           every entry needs installation_id,
                                           organization_id (the NUMERIC database
                                           id), login, app_id (the App's numeric
                                           App ID) and private_key_secret_arn
                                           (ARN of the secret holding the App
                                           private key -- the ARN only; the PEM
                                           is stored out of band and never
                                           appears in Terraform)
        image_digest                       sha256:<64 hex> of the published worker image
                                           (set via CI `-var image_digest=...`,
                                           never in terraform.tfvars)

      See docs/wiki/Providers.md for how to obtain each one. Set the flag back to false to apply the
      inert configuration.
    EOT
  }
}

variable "flag_github_jit_web_requests" {
  description = <<-EOT
    ROLLOUT FLAG. Registered in src/core/flags.py as
    "github_jit.web_requests" and projected as
    FLAG_GITHUB_JIT_WEB_REQUESTS onto the Slack boundary only.

    Whether the web console may create and list GitHub repository access requests. The intake flag (flag_github_jit_accept_requests) is checked
    first. No worker, revoke, expiry, reconciliation or sync path reads this
    flag, so turning it off leaves outstanding leases untouched.

    Default false.
  EOT
  type        = bool
  default     = false
}

variable "flag_github_jit_mcp_requests" {
  description = <<-EOT
    ROLLOUT FLAG. Registered in src/core/flags.py as
    "github_jit.mcp_requests" and projected as
    FLAG_GITHUB_JIT_MCP_REQUESTS onto the Slack boundary only.

    Whether MCP clients may use the GitHub request tools. The intake flag (flag_github_jit_accept_requests) is checked
    first. No worker, revoke, expiry, reconciliation or sync path reads this
    flag, so turning it off leaves outstanding leases untouched.

    Default false.
  EOT
  type        = bool
  default     = false
}

variable "flag_github_jit_team_requests" {
  description = <<-EOT
    ROLLOUT FLAG. Registered in src/core/flags.py as
    "github_jit.team_requests" and projected as
    FLAG_GITHUB_JIT_TEAM_REQUESTS onto the Slack boundary, the GitHub authority
    and the GitHub team grant worker.

    Whether the bot offers team requests and adds people to GitHub teams. Read
    before a new request and before an add, never by removal, expiry,
    verification or the brokers. It gates no resource.
  EOT
  type        = bool
  default     = false
}

variable "flag_github_jit_multi_org_picker" {
  description = <<-EOT
    ROLLOUT FLAG. Registered in src/core/flags.py as
    "github_jit.multi_org_picker" and projected as
    FLAG_GITHUB_JIT_MULTI_ORG_PICKER onto the Slack boundary, the GitHub
    authority and the GitHub grant worker.

    With several organizations in var.github_organizations, whether Slack
    shows the organization step. Off, the authority and the grant worker
    refuse every NON-PRIMARY organization (the first list entry); the primary
    organization behaves exactly as before.

    Revoke, expiry, reconciliation and the catalog sync never read this flag,
    so turning it off stops new non-primary access and leaves every
    outstanding lease on its way out.

    Default false.
  EOT
  type        = bool
  default     = false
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
    # ships in. Enabling this lane requires a complete organization list
    # and an image digest, because all three lanes reach GitHub through the
    # same broker and the same organization scope.
    #
    # Repeated on all three gating variables rather than written once: a
    # validation block can only fail its OWN variable, so a single copy
    # would let an operator enable a DIFFERENT lane with the same
    # configuration missing.
    condition = (
      !var.flag_github_jit_grant_enabled
      ) || (
      length(var.github_organizations) > 0
      && alltrue([for o in var.github_organizations : o.organization_id != "" && o.installation_id != "" && o.login != "" && o.app_id != "" && o.private_key_secret_arn != ""])
      && var.image_digest != null
    )
    error_message = <<-EOT
      flag_github_jit_grant_enabled is true but the GitHub JIT deployment
      configuration is incomplete. BOTH of these must be set first:

        github_organizations               a non-empty list in
                                           infrastructure/terraform/terraform.tfvars;
                                           every entry needs installation_id,
                                           organization_id (the NUMERIC database
                                           id), login, app_id (the App's numeric
                                           App ID) and private_key_secret_arn
                                           (ARN of the secret holding the App
                                           private key -- the ARN only; the PEM
                                           is stored out of band and never
                                           appears in Terraform)
        image_digest                       sha256:<64 hex> of the published worker image
                                           (set via CI `-var image_digest=...`,
                                           never in terraform.tfvars)

      See docs/wiki/Providers.md for how to obtain each one. Set the flag back to false to apply the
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

# Provisioned concurrency on each function's PUBLISHED version (never an alias).
# During a CodeDeploy shift the old and new versions both hold PC, and PC is
# allocated out of reserved_concurrent_executions, so 2 * value must fit the
# reservation: api 2*17=34 < 60, main 2*24=48 < 50.
variable "api_provisioned_concurrency" {
  description = "Provisioned concurrency on api's published version. 2x must stay <= api's reserved_concurrent_executions (60) during a release overlap."
  type        = number
  default     = 5

  validation {
    condition     = var.api_provisioned_concurrency >= 1 && var.api_provisioned_concurrency <= 17 && floor(var.api_provisioned_concurrency) == var.api_provisioned_concurrency
    error_message = "api_provisioned_concurrency must be an integer in 1..17 (2x < reserved 60 during a release overlap)."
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
    # An account holds one GitHub OIDC provider. Name an existing one here; empty creates it.
    oidc_provider_arn = optional(string, "")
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
  validation {
    condition = var.github_actions == null ? true : (
      var.github_actions.oidc_provider_arn == "" ||
      can(regex("^arn:aws:iam::${var.aws_account_id}:oidc-provider/token[.]actions[.]githubusercontent[.]com$", var.github_actions.oidc_provider_arn))
    )
    error_message = "oidc_provider_arn must be this account's token.actions.githubusercontent.com provider ARN."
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

  validation {
    condition = try(alltrue([for entry in var.risk_approvals.accounts :
      !startswith(entry, "R_") && !startswith(entry, "MDEwOlJlcG9zaXRvcnk")
    ]), true)
    error_message = "risk_approvals accounts take a GitHub repository's numeric ID, not its node ID (R_... or MDEwOlJlcG9zaXRvcnk...)."
  }
}

variable "ops_alert_team_email" {
  description = "Optional team mailbox subscribed to the ops email topic in addition to the personal address. Empty (the default) adds no subscription. The address must click AWS's confirmation email."
  type        = string
  default     = ""

  validation {
    condition     = var.ops_alert_team_email == "" || can(regex("^[^@\\s]+@[^@\\s]+$", var.ops_alert_team_email))
    error_message = "ops_alert_team_email must be empty or a single email address."
  }
}

variable "continuous_hold_report_schedule" {
  description = <<-EOT
    STAGED-ACTIVATION SWITCH for the weekly continuous-hold report schedule (scheduler.tf). NOT a rollout flag and
    NOT in the flag registry. The revoke handler for the `continuous_hold_report` action ships first; arm this by a
    reviewed terraform.tfvars PR one release later, so the schedule never fires at a Lambda version without the
    handler. Default false: no schedule exists.
  EOT
  type        = bool
  default     = false
}

variable "flag_provider_azure_primary" {
  description = "Offer Azure · Primary on request surfaces and allow new grants"
  type        = bool
  default     = false
}

variable "flag_provider_azure_dev" {
  description = "Offer Azure · Dev on request surfaces and allow new grants"
  type        = bool
  default     = false
}

variable "flag_provider_azure_research" {
  description = "Offer Azure · Research on request surfaces and allow new grants"
  type        = bool
  default     = false
}

variable "azure_tenants" {
  description = "Entra tenant, member domain and app registration per Azure provider"
  type = map(object({
    tenant_id   = string
    user_domain = string
    client_id   = string
  }))
  default = {}

  validation {
    condition     = alltrue([for key in keys(var.azure_tenants) : contains(["azure-primary", "azure-dev", "azure-research"], key)])
    error_message = "Each Azure tenant must use a registered Azure provider ID."
  }

  validation {
    condition = alltrue(flatten([
      for tenant in values(var.azure_tenants) : [
        for id in [tenant.tenant_id, tenant.client_id] :
        id != "00000000-0000-0000-0000-000000000000" && can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", id))
      ]
    ]))
    error_message = "Tenant IDs and client IDs must be lowercase GUIDs."
  }

  validation {
    condition     = length(distinct([for tenant in values(var.azure_tenants) : tenant.tenant_id])) == length(var.azure_tenants)
    error_message = "Each Azure provider must have a distinct tenant ID."
  }
}


variable "github_team_organization_id" {
  description = "Numeric ID of the configured organization allowed for team membership. Keep for removals."
  type        = string
  default     = ""
  validation {
    condition     = var.github_team_organization_id == "" ? !var.flag_github_jit_team_requests : contains([for o in var.github_organizations : o.organization_id], var.github_team_organization_id)
    error_message = "Team access must target a configured organization."
  }
}

variable "github_blocked_team_ids" {
  type    = set(string)
  default = []
  validation {
    condition = (
      (!var.flag_github_jit_team_requests || length(var.github_blocked_team_ids) > 0) &&
      alltrue([for id in var.github_blocked_team_ids : can(regex("^[1-9][0-9]{0,18}$", id))])
    )
    error_message = "Team requests require an explicit block list of positive numeric team IDs."
  }
}

# The name rules as one environment value, for every function that applies the team policy.
locals {
  github_blocked_team_name_rules = jsonencode({
    names    = sort(tolist(var.github_blocked_team_reserved_names))
    prefixes = sort(tolist(var.github_blocked_team_name_prefixes))
    slugs    = sort(tolist(var.github_blocked_team_slugs))
  })
}

variable "github_blocked_team_names" {
  description = "Optional display names for blocked team IDs used by catalog sync."
  type        = map(string)
  default     = {}
  validation {
    condition     = alltrue([for id, name in var.github_blocked_team_names : contains(var.github_blocked_team_ids, id) && trimspace(name) != ""])
    error_message = "Provide nonempty names only for blocked teams."
  }
}

variable "github_blocked_team_name_prefixes" {
  description = "Teams whose name or slug starts with one of these (ignoring case), and their child teams, cannot be requested. Empty blocks none."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for value in var.github_blocked_team_name_prefixes : trimspace(value) != ""]) && length(jsonencode(var.github_blocked_team_name_prefixes)) <= 128
    error_message = "Use nonempty prefixes, at most 128 bytes as JSON."
  }
  # Every function that applies the team policy carries all three rules, and
  # Lambda caps a function's whole environment at 4 KB.
  validation {
    condition = length(jsonencode({
      names    = var.github_blocked_team_reserved_names
      prefixes = var.github_blocked_team_name_prefixes
      slugs    = var.github_blocked_team_slugs
    })) <= 384
    error_message = "The team name prefixes, reserved names and slugs together must be at most 384 bytes as JSON."
  }
}

variable "github_blocked_team_reserved_names" {
  description = "Teams with one of these names (ignoring case), and their child teams, cannot be requested. Empty blocks none."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for value in var.github_blocked_team_reserved_names : trimspace(value) != ""]) && length(jsonencode(var.github_blocked_team_reserved_names)) <= 256
    error_message = "Use nonempty names, at most 256 bytes as JSON."
  }
}

variable "github_blocked_team_slugs" {
  description = "Teams with one of these slugs (ignoring case), and their child teams, cannot be requested. Empty blocks none."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for value in var.github_blocked_team_slugs : trimspace(value) != ""]) && length(jsonencode(var.github_blocked_team_slugs)) <= 256
    error_message = "Use nonempty slugs, at most 256 bytes as JSON."
  }
}

variable "provision_azure_lane" {
  description = "Create the shared Azure executor. Retain it and its tenant configuration until all leases are closed."
  type        = bool
  default     = false
  validation {
    condition = alltrue([for key, enabled in {
      azure-primary  = var.flag_provider_azure_primary
      azure-dev      = var.flag_provider_azure_dev
      azure-research = var.flag_provider_azure_research
      } : !enabled || (
      var.provision_azure_lane && contains(keys(var.azure_tenants), key) &&
      length(var.azure_source_domains) > 0 &&
      alltrue([for suffix in ["role_ids", "role_limits"] :
        try(length(keys(jsondecode(var.provider_settings["${replace(key, "-", "_")}_${suffix}"]))) > 0, false)
      ])
    )])
    error_message = "Before enabling Azure, provision the lane and configure the tenant, source domains, role IDs and limits."
  }
}

variable "azure_source_domains" {
  description = "Trusted source email domains for mapping users into Azure."
  type        = set(string)
  default     = []
  validation {
    condition = alltrue([for domain in concat(tolist(var.azure_source_domains), [for tenant in values(var.azure_tenants) : tenant.user_domain]) :
      length(domain) <= 253 && can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", domain))
    ])
    error_message = "Use lowercase DNS names for Azure source and member domains."
  }
}

locals {
  azure_tenant_ids = jsonencode({ for key, tenant in var.azure_tenants : key => tenant.tenant_id })
}

variable "provider_settings" {
  description = "Non-secret provider configuration as JSON strings. Use SSM for credentials."
  type        = map(string)
  default     = {}
  validation {
    condition = alltrue([for key, value in var.provider_settings :
      contains(["aws_identity_store_id", "aws_sso_instance_arn", "aws_region", "aws_gov_region",
        "aws_gov_identity_store_id", "aws_gov_sso_instance_arn", "aws_gov_org_role_arn",
        "azure_primary_role_ids", "azure_primary_role_limits", "azure_dev_role_ids", "azure_dev_role_limits",
        "azure_research_role_ids", "azure_research_role_limits",
        "gcp_role_ids", "gcp_role_limits", "gcp_excluded_folder_ids", "oci_group_ids", "sandbox_pool_root_ou_id",
        "sandbox_keep_permission_set_arns", "sandbox_pool_roles", "sandbox_idle_check_mode",
        "role_config_ids", "alicloud_access_config_ids", "aws_permission_set_ids", "aws_gov_permission_set_ids",
        "isb_hub_account_id", "isb_api_url", "isb_lease_template_id", "ops_channel"
      ], key) && can(jsondecode(value))
    ])
    error_message = "Use only documented provider setting names with valid JSON values."
  }
  validation {
    condition     = !var.flag_provider_gcp || contains(keys(var.provider_settings), "gcp_excluded_folder_ids")
    error_message = "flag_provider_gcp requires gcp_excluded_folder_ids in provider_settings. If the row already exists in the config table, import it before applying (see docs/setup.md)."
  }
  validation {
    condition = !contains(keys(var.provider_settings), "gcp_excluded_folder_ids") || try(
      length(jsondecode(var.provider_settings["gcp_excluded_folder_ids"])) > 0 &&
      alltrue([for folder in jsondecode(var.provider_settings["gcp_excluded_folder_ids"]) :
        can(regex("^(folders/)?[0-9]+$", folder))
    ]), false)
    error_message = "gcp_excluded_folder_ids must be a nonempty JSON list of folder ID strings."
  }
  validation {
    condition     = !var.flag_sandbox_leases || contains(keys(var.provider_settings), "sandbox_keep_permission_set_arns")
    error_message = "flag_sandbox_leases requires sandbox_keep_permission_set_arns in provider_settings. If the row already exists in the config table, import it before applying (see docs/setup.md)."
  }
  validation {
    condition = !contains(keys(var.provider_settings), "sandbox_keep_permission_set_arns") || try(
      length(jsondecode(var.provider_settings["sandbox_keep_permission_set_arns"])) > 0 &&
      alltrue([for entry in jsondecode(var.provider_settings["sandbox_keep_permission_set_arns"]) :
        can(regex("^arn:aws[a-z-]*:sso:::permissionSet/ssoins-[0-9a-f]+/ps-[0-9a-f]+$", entry)) || try(
          can(regex("^arn:aws[a-z-]*:sso:::permissionSet/ssoins-[0-9a-f]+/ps-[0-9a-f]+$", entry.permission_set_arn)) &&
          contains(["USER", "GROUP"], entry.principal_type) && length(entry.principal_id) > 0,
        false)
    ]), false)
    error_message = "sandbox_keep_permission_set_arns must be a nonempty JSON list of permission set ARNs, or objects with permission_set_arn, principal_type (USER or GROUP) and principal_id."
  }
  validation {
    condition = !contains(keys(var.provider_settings), "sandbox_pool_roles") || try(
      length(jsondecode(var.provider_settings["sandbox_pool_roles"])) > 0 &&
      alltrue([for role in jsondecode(var.provider_settings["sandbox_pool_roles"]) :
        can(regex("^[A-Za-z0-9_+=,.@-]{1,32}$", role))
    ]), false)
    error_message = "sandbox_pool_roles must be a nonempty JSON list of permission set names."
  }
  validation {
    condition = !contains(keys(var.provider_settings), "sandbox_idle_check_mode") || try(
      contains(["report", "enforce"], jsondecode(var.provider_settings["sandbox_idle_check_mode"])),
    false)
    error_message = "sandbox_idle_check_mode must be the JSON string report or enforce."
  }
}
