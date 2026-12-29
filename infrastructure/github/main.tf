terraform {
  required_version = ">= 1.9.0, < 2.0.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

provider "github" {
  owner = var.owner
}

data "github_repository" "target" {
  full_name = "${var.owner}/${var.repository}"

  lifecycle {
    postcondition {
      # A transfer can redirect the original lookup to a different owner.
      condition = (
        self.default_branch == "main" &&
        lower(self.name) == lower(var.repository) &&
        lower(replace(self.html_url, "/^https://[^/]+//", "")) == lower("${var.owner}/${var.repository}")
      )
      error_message = "Verify the canonical owner, repository name and main default branch before adoption."
    }
  }
}

resource "github_repository_vulnerability_alerts" "main" {
  repository = data.github_repository.target.name
  enabled    = true
}

resource "github_branch_protection" "main" {
  repository_id       = data.github_repository.target.node_id
  pattern             = "main"
  enforce_admins      = true
  allows_deletions    = false
  allows_force_pushes = false

  required_status_checks {
    strict   = true
    contexts = ["verify"]
  }

  required_pull_request_reviews {
    dismiss_stale_reviews           = true
    required_approving_review_count = var.solo_maintainer ? 0 : 1
  }
}

resource "github_repository_environment" "distribution" {
  repository          = data.github_repository.target.name
  environment         = "distribution"
  prevent_self_review = true
  can_admins_bypass   = false

  reviewers {
    users = var.reviewer_ids
  }

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}

resource "github_repository_environment_deployment_policy" "main" {
  repository     = data.github_repository.target.name
  environment    = github_repository_environment.distribution.environment
  branch_pattern = "main"
}

resource "github_actions_variable" "distribution" {
  repository    = data.github_repository.target.name
  variable_name = "DISTRIBUTION_ENABLED"
  value         = tostring(var.distribution_enabled)
  depends_on    = [github_branch_protection.main, github_repository_environment_deployment_policy.main]
}

locals {
  release_environments = toset([
    "production",
    "github-jit-production",
    "rollback-production",
    "emergency-production",
    "image-publication",
  ])
}

resource "github_repository_environment" "release" {
  for_each = var.manage_release_environments ? local.release_environments : toset([])

  repository          = data.github_repository.target.name
  environment         = each.key
  prevent_self_review = true
  can_admins_bypass   = false

  reviewers {
    users = var.reviewer_ids
  }

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}

resource "github_repository_environment_deployment_policy" "release" {
  for_each = github_repository_environment.release

  repository     = data.github_repository.target.name
  environment    = each.value.environment
  branch_pattern = "main"
}
