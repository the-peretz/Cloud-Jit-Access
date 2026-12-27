terraform {
  # Cross-variable validation requires Terraform 1.9.
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    # edge_api.tf's random_password.origin_verify: the CloudFront
    # origin-verify secret is Terraform-generated (no human in that loop --
    # see edge_api.tf's comment on why this differs from ssm.tf's two
    # placeholder parameters).
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    # deploy_hook.tf's data.archive_file.deploy_hook: zips deploy/hook/ for
    # the CodeDeploy lifecycle hook Lambda. That Lambda is deliberately a
    # managed-runtime zip, not the application image -- see deploy_hook.tf.
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }

  backend "s3" {
    encrypt = true
  }
}

provider "aws" {
  region              = var.aws_region
  profile             = var.aws_profile
  allowed_account_ids = [var.aws_account_id]
}
