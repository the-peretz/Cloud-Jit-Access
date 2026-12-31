output "slack_events_url" {
  description = "URL for Slack Events API — verify this matches your Slack app configuration"
  value       = local.slack_events_url
}

output "main_lambda_arn" {
  value = aws_lambda_function.main.arn
}

output "revoke_lambda_arn" {
  value = aws_lambda_function.revoke.arn
}

output "api_v1_endpoint" {
  description = "Base URL of the read-only v1 API ($default stage, no path prefix)"
  value       = aws_apigatewayv2_api.api_v1.api_endpoint
}

output "api_lambda_arn" {
  value = aws_lambda_function.api.arn
}

output "spa_bucket_name" {
  description = "S3 bucket the SPA build is synced to (Terraform publishes the console build to it)"
  value       = aws_s3_bucket.spa.id
}

output "spa_distribution_id" {
  description = "CloudFront distribution ID to invalidate after a deploy"
  value       = aws_cloudfront_distribution.spa.id
}

output "spa_url" {
  description = "SPA's *.cloudfront.net URL (the CloudFront origin, not the console's public address). Use site_custom_url below for the permanent console URL."
  value       = "https://${aws_cloudfront_distribution.spa.domain_name}"
}


output "acm_certificate_arn" {
  description = "Certificate covering both hostnames. Gate apply #2 on this being ISSUED."
  value       = aws_acm_certificate.platform.arn
}

output "acm_validation_records" {
  description = "DNS records 1-2: the ACM validation CNAMEs. Create these, then wait for ISSUED."
  value = [
    for option in aws_acm_certificate.platform.domain_validation_options : {
      name  = option.resource_record_name
      type  = option.resource_record_type
      value = option.resource_record_value
    }
  ]
}

output "site_dns_target" {
  description = "DNS record 3: CNAME target for the console hostname"
  value       = aws_cloudfront_distribution.spa.domain_name
}

output "api_dns_target" {
  description = "Regional API Gateway target of the API custom domain. It bypasses CloudFront and its firewall: point api_domain at api_edge_distribution_domain_name."
  value       = try(aws_apigatewayv2_domain_name.api.domain_name_configuration[0].target_domain_name, "")
}

output "api_edge_distribution_domain_name" {
  description = "CloudFront distribution domain name fronting the API (edge_api.tf) -- the operator's new DNS record 4 target after the cutover soak"
  value       = aws_cloudfront_distribution.api_edge.domain_name
}

output "site_custom_url" {
  value = "https://${var.site_domain}"
}

output "api_custom_url" {
  description = "Set this as api_base_url in CloudAccess-Config (Stage 2)"
  value       = "https://${var.api_domain}"
}

# GitHub JIT protected storage (github_jit.tf). Exported so Tasks 13-20 can
# wire the handler Lambdas' environment to these tables by ARN rather than by
# restating the literal names, and so an operator can confirm from `terraform
# output` which tables the authority boundary actually consists of.
output "github_jit_authority_table_arn" {
  description = "Immutable GitHub request intents and their approval evidence -- written by the authority role alone"
  value       = aws_dynamodb_table.github_authority.arn
}

output "github_jit_authority_audit_table_arn" {
  description = "Append-only GitHub authority audit events -- no role holds UpdateItem or DeleteItem on it"
  value       = aws_dynamodb_table.github_authority_audit.arn
}

output "github_jit_entitlements_table_arn" {
  description = "GitHub baselines, active managed grants, operation generations and leases"
  value       = aws_dynamodb_table.github_entitlements.arn
}

output "github_jit_catalog_table_arn" {
  description = "GitHub repository catalog, membership and verified SAML identity mappings -- written by the sync role alone"
  value       = aws_dynamodb_table.github_catalog.arn
}

output "github_jit_team_entitlements_table_arn" {
  description = "GitHub team memberships the bot gave, and their operation state"
  value       = aws_dynamodb_table.github_team_entitlements.arn
}

# ---------------------------------------------------------------------------
# GitHub JIT rollout (Task 24)
# ---------------------------------------------------------------------------
#
# NO SECRET IS EVER AN OUTPUT. An output is printed on every apply and stored
# in state in the clear, so the App private key -- which lives only in Secrets
# Manager, never in Terraform -- has no representation here, not even its
# value's shape. Only the ARN variable an operator sets exists, and it is an
# input rather than an output for that reason.

# The function name an operator needs to read logs or invoke a dry run when
# an approved request is not executing. Task 24 attached this function; before
# that the role existed with nothing to run on it.
#
# The count-gated splat: with var.flag_github_jit_workers_enabled false there is no
# function, and `try` keeps the output valid rather than failing the plan.
output "github_jit_authority_function_name" {
  description = "Name of the private GitHub authorization Lambda, or empty when the lane is not enabled"
  value       = try(aws_lambda_function.github_authority[0].function_name, "")
}

# THE QUEUE URLS, DERIVED FROM THE RESOURCES. This matters more than it looks:
# github_jit.tf CONSTRUCTS the revoke queue URL from region + account in three
# places (a local plus two IAM Resource strings), because the queue is
# count-gated and a resource reference would be invalid when the gate is
# false. If a constructed string and the real queue ever disagree, AWS refuses
# the send at runtime -- a silent cleanup failure. An output taken from the
# resource is what lets an operator compare the two in one command.
output "github_jit_grant_queue_url" {
  description = "URL of the GitHub grant queue, or empty when the grant lane is not enabled"
  value       = try(aws_sqs_queue.github_grant[0].url, "")
}

output "github_jit_revoke_queue_url" {
  description = "URL of the GitHub revoke queue, or empty when the lane is not enabled"
  value       = try(aws_sqs_queue.github_revoke[0].url, "")
}

output "github_jit_team_grant_queue_url" {
  description = "URL of the GitHub team grant queue, or empty when the lane is not enabled"
  value       = try(aws_sqs_queue.github_team_grant[0].url, "")
}

output "github_jit_team_revoke_queue_url" {
  description = "URL of the GitHub team revoke queue, or empty when the lane is not enabled"
  value       = try(aws_sqs_queue.github_team_revoke[0].url, "")
}

# THE THREE FLAGS IN ONE PLACE, so an operator answering "why is nothing
# happening?" reads the actual rollout state instead of inferring it from a
# tfvars file. The separation these flags encode is the safety property of the
# whole lane: intake and granting can be switched off while expiry,
# revocation and reconciliation keep running, which is what makes a rollback
# something other than a way to strand live access.
output "github_jit_rollout_flags" {
  description = "The three independent GitHub JIT rollout controls and what each one gates"
  value = {
    workers_enabled = var.flag_github_jit_workers_enabled
    accept_requests = var.flag_github_jit_accept_requests
    grant_enabled   = var.flag_github_jit_grant_enabled
    # Stated as data rather than left implicit: cleanup reads NEITHER intake
    # flag, so turning both off does not stop revocation.
    cleanup_gated_by_intake_flags = false
    image_digest                  = var.github_jit_image_digest != null ? var.github_jit_image_digest : var.image_digest
  }
}

# ---------------------------------------------------------------------------
# Release outputs (release-engineering spec 4.1 step 3).
#
# The deploy workflow reads release_versions after `terraform apply` to learn
# which version each function was just published at, and creates one
# CodeDeploy deployment per function whose version moved. Terraform cannot
# report the alias's CURRENT version -- every alias carries
# `ignore_changes = [function_version]` because CodeDeploy owns it -- so the
# workflow records that separately with `get-alias` BEFORE the apply.
#
# Keyed by the AWS function NAME, not the terraform address: scripts/release.py
# passes these straight to codedeploy.create_deployment and lambda.get_alias.
#
# Both maps start EMPTY. Each cutover task adds its function's entry, in this
# order: agent_vend (Task 5), grant_worker (Task 6), revoke (Task 7),
# api (Task 8), slack_boundary (Task 9), main (Task 10). A function with a
# `live` alias and no entry here would be silently skipped by the deploy
# workflow -- tests/terraform/test_release_outputs.py's tripwire catches an
# entry that references a resource before it lands, but full coverage (every
# aliased function has an entry) is deferred to
# tests/terraform/test_codedeploy_groups.py's
# test_every_aliased_function_has_a_deployment_group, which flips at Task 10.
# ---------------------------------------------------------------------------

output "release_versions" {
  description = "AWS function name => the version published by this apply"
  value = merge({
    # Task 10 added the last remaining cut-over function (main). All six
    # phase-3 functions are represented here now.
    (aws_lambda_function.agent_vend.function_name)     = aws_lambda_function.agent_vend.version
    (aws_lambda_function.grant_worker.function_name)   = aws_lambda_function.grant_worker.version
    (aws_lambda_function.revoke.function_name)         = aws_lambda_function.revoke.version
    (aws_lambda_function.api.function_name)            = aws_lambda_function.api.version
    (aws_lambda_function.slack_boundary.function_name) = aws_lambda_function.slack_boundary.version
    (aws_lambda_function.main.function_name)           = aws_lambda_function.main.version
    },
    var.provision_oci_lane ? { (aws_lambda_function.oci_lane[0].function_name) = aws_lambda_function.oci_lane[0].version } : {},
    var.provision_gcp_lane ? { (aws_lambda_function.gcp_lane[0].function_name) = aws_lambda_function.gcp_lane[0].version } : {},
    var.provision_azure_lane ? { (aws_lambda_function.azure_lane[0].function_name) = aws_lambda_function.azure_lane[0].version } : {},
  )
}

output "release_aliases" {
  description = "AWS function name => the traffic alias CodeDeploy shifts"
  value = merge({
    # Task 10 added the last remaining cut-over function (main). All six
    # phase-3 functions are represented here now.
    (aws_lambda_function.agent_vend.function_name)     = aws_lambda_alias.agent_vend_live.name
    (aws_lambda_function.grant_worker.function_name)   = aws_lambda_alias.grant_worker_live.name
    (aws_lambda_function.revoke.function_name)         = aws_lambda_alias.revoke_live.name
    (aws_lambda_function.api.function_name)            = aws_lambda_alias.api_live.name
    (aws_lambda_function.slack_boundary.function_name) = aws_lambda_alias.slack_boundary_live.name
    (aws_lambda_function.main.function_name)           = aws_lambda_alias.main_live.name
    },
    var.provision_oci_lane ? { (aws_lambda_function.oci_lane[0].function_name) = aws_lambda_alias.oci_lane_live[0].name } : {},
    var.provision_gcp_lane ? { (aws_lambda_function.gcp_lane[0].function_name) = aws_lambda_alias.gcp_lane_live[0].name } : {},
    var.provision_azure_lane ? { (aws_lambda_function.azure_lane[0].function_name) = aws_lambda_alias.azure_lane_live[0].name } : {},
  )
}

# The Google attribute condition pins this id (runbook gcp-setup.md, after the dark deploy). Re-creating the role
# changes it, which breaks Google sign-in until the condition is updated.
output "gcp_lane_role_unique_id" {
  description = "Unique id (AROA...) of the Google Cloud lane's execution role."
  value       = one(aws_iam_role.gcp_lane_exec[*].unique_id)
}

output "azure_lane_role_arn" {
  description = "Subject for the Entra federated credential in each Azure tenant"
  value       = one(aws_iam_role.azure_lane_exec[*].arn)
}
