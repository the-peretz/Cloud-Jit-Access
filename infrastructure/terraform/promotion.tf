# CodeDeploy retains canary routing and rollback. Terraform starts the rollout
# only after the published versions and deployment groups exist.
variable "release_commit" {
  type        = string
  description = "Full source commit built into the Lambda image as GIT_SHA"
  validation {
    condition     = can(regex("^[a-f0-9]{40}$", var.release_commit))
    error_message = "Supply the complete lowercase Git commit ID used to build the image."
  }
}

locals {
  promotion_versions = merge({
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

resource "terraform_data" "promote" {
  triggers_replace = [var.release_commit, local.promotion_versions]
  depends_on = [
    aws_codedeploy_deployment_group.this,
    aws_codedeploy_deployment_group.gcp_lane,
    aws_codedeploy_deployment_group.azure_lane,
    aws_codedeploy_deployment_group.oci_lane,
    aws_lambda_alias.main_live, aws_lambda_alias.api_live, aws_lambda_alias.slack_boundary_live,
    aws_lambda_alias.grant_worker_live, aws_lambda_alias.agent_vend_live, aws_lambda_alias.revoke_live,
    aws_lambda_alias.gcp_lane_live, aws_lambda_alias.oci_lane_live,
    aws_lambda_alias.azure_lane_live,
    aws_dynamodb_table_item.initial_projection, aws_dynamodb_table_item.initial_ruleset,
    aws_dynamodb_table_item.operator, aws_lambda_function.deploy_hook
  ]
  provisioner "local-exec" {
    working_dir = "${path.module}/../.."
    interpreter = [".venv/bin/python", "-m", "scripts.terraform_release"]
    command     = "promote"
    environment = merge({
      AWS_DEFAULT_REGION   = var.aws_region
      JIT_RELEASE_ACCOUNT  = var.aws_account_id
      JIT_RELEASE_PROJECT  = var.project_name
      JIT_RELEASE_MAIN     = var.main_lambda_function_name
      JIT_RELEASE_SHA      = var.release_commit
      JIT_RELEASE_VERSIONS = jsonencode(local.promotion_versions)
    }, var.aws_profile == null ? {} : { AWS_PROFILE = var.aws_profile })
  }
  lifecycle {
    precondition {
      condition     = var.image_digest != null
      error_message = "Build and provide the image digest before deploying the platform."
    }
  }
}
