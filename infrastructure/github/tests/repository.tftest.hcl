mock_provider "github" {
  mock_data "github_repository" {
    defaults = {
      name           = "sample"
      html_url       = "https://github.com/Example/Sample"
      node_id        = "example"
      default_branch = "main"
    }
  }
}

variables {
  owner        = "example"
  repository   = "sample"
  reviewer_ids = [123]
}

run "protected_by_default" {
  command = plan

  assert {
    condition = (
      length(github_repository_environment.release) == 0 &&
      length(github_repository_environment_deployment_policy.release) == 0
    )
    error_message = "Release environment management must be opt-in."
  }

  assert {
    condition = (
      github_repository_vulnerability_alerts.main.repository == data.github_repository.target.name &&
      github_repository_vulnerability_alerts.main.enabled
    )
    error_message = "Dependabot alerts must be enabled on the existing repository."
  }

  assert {
    condition = (
      github_branch_protection.main.repository_id == "example" &&
      github_branch_protection.main.pattern == "main" &&
      github_branch_protection.main.enforce_admins &&
      !github_branch_protection.main.allows_deletions &&
      !github_branch_protection.main.allows_force_pushes &&
      one(github_branch_protection.main.required_status_checks).strict &&
      one(one(github_branch_protection.main.required_status_checks).contexts) == "verify" &&
      one(github_branch_protection.main.required_pull_request_reviews).required_approving_review_count == 1 &&
      one(github_branch_protection.main.required_pull_request_reviews).dismiss_stale_reviews
    )
    error_message = "Main must require current offline checks and review, including for admins."
  }

  assert {
    condition = (
      github_repository_environment.distribution.repository == "sample" &&
      github_repository_environment.distribution.environment == "distribution" &&
      github_repository_environment.distribution.prevent_self_review &&
      !github_repository_environment.distribution.can_admins_bypass &&
      tonumber(one(one(github_repository_environment.distribution.reviewers).users)) == 123 &&
      one(github_repository_environment.distribution.deployment_branch_policy).custom_branch_policies &&
      !one(github_repository_environment.distribution.deployment_branch_policy).protected_branches &&
      github_repository_environment_deployment_policy.main.branch_pattern == "main" &&
      github_repository_environment_deployment_policy.main.environment == "distribution"
    )
    error_message = "Only main and independent reviewers may authorize distribution."
  }

  assert {
    condition = (
      github_actions_variable.distribution.variable_name == "DISTRIBUTION_ENABLED" &&
      github_actions_variable.distribution.value == "false"
    )
    error_message = "Publication must be opt-in."
  }
}

run "reject_empty_reviewers" {
  command = plan
  variables {
    reviewer_ids = []
  }
  expect_failures = [var.reviewer_ids]
}

run "reject_other_default_branch" {
  command = plan
  override_data {
    target = data.github_repository.target
    values = {
      name           = "sample"
      default_branch = "other"
      html_url       = "https://github.com/example/sample"
    }
  }
  expect_failures = [data.github_repository.target]
}

run "reject_transferred_repository" {
  command = plan
  override_data {
    target = data.github_repository.target
    values = {
      name           = "sample"
      default_branch = "main"
      html_url       = "https://github.com/another-owner/sample"
    }
  }
  expect_failures = [data.github_repository.target]
}

run "solo_preserves_other_controls" {
  command = plan
  variables {
    solo_maintainer             = true
    manage_release_environments = true
  }

  assert {
    condition = (
      length(github_repository_environment.release) == 5 &&
      alltrue([for env in github_repository_environment.release :
        env.prevent_self_review && !env.can_admins_bypass &&
        tonumber(one(one(env.reviewers).users)) == 123
      ])
    )
    error_message = "Solo branch mode must preserve independent deployment review."
  }

  assert {
    condition = (
      github_repository_vulnerability_alerts.main.repository == data.github_repository.target.name &&
      github_repository_vulnerability_alerts.main.enabled
    )
    error_message = "Dependabot alerts must be enabled on the existing repository."
  }

  assert {
    condition = (
      github_branch_protection.main.repository_id == "example" &&
      github_branch_protection.main.pattern == "main" &&
      github_branch_protection.main.enforce_admins &&
      !github_branch_protection.main.allows_deletions &&
      !github_branch_protection.main.allows_force_pushes &&
      one(github_branch_protection.main.required_status_checks).strict &&
      one(one(github_branch_protection.main.required_status_checks).contexts) == "verify" &&
      one(github_branch_protection.main.required_pull_request_reviews).required_approving_review_count == 0 &&
      one(github_branch_protection.main.required_pull_request_reviews).dismiss_stale_reviews
    )
    error_message = "Main must require current offline checks and a PR, including for admins."
  }

  assert {
    condition = (
      github_repository_environment.distribution.repository == "sample" &&
      github_repository_environment.distribution.environment == "distribution" &&
      github_repository_environment.distribution.prevent_self_review &&
      !github_repository_environment.distribution.can_admins_bypass &&
      tonumber(one(one(github_repository_environment.distribution.reviewers).users)) == 123 &&
      one(github_repository_environment.distribution.deployment_branch_policy).custom_branch_policies &&
      !one(github_repository_environment.distribution.deployment_branch_policy).protected_branches &&
      github_repository_environment_deployment_policy.main.branch_pattern == "main" &&
      github_repository_environment_deployment_policy.main.environment == "distribution"
    )
    error_message = "Only main and independent reviewers may authorize distribution."
  }

  assert {
    condition = (
      github_actions_variable.distribution.variable_name == "DISTRIBUTION_ENABLED" &&
      github_actions_variable.distribution.value == "false"
    )
    error_message = "Publication must be opt-in."
  }
}

run "adopt_release_environments" {
  command = plan
  variables {
    manage_release_environments = true
    reviewer_ids                = [123, 456]
  }

  assert {
    condition = (
      toset(keys(github_repository_environment.release)) == local.release_environments &&
      length(github_repository_environment_deployment_policy.release) == 5 &&
      alltrue([for name, env in github_repository_environment.release :
        env.repository == "sample" && env.environment == name &&
        env.prevent_self_review && !env.can_admins_bypass &&
        toset([for id in one(env.reviewers).users : tonumber(id)]) == var.reviewer_ids &&
        one(env.deployment_branch_policy).custom_branch_policies &&
        !one(env.deployment_branch_policy).protected_branches &&
        github_repository_environment_deployment_policy.release[name].repository == "sample" &&
        github_repository_environment_deployment_policy.release[name].environment == name &&
        github_repository_environment_deployment_policy.release[name].branch_pattern == "main"
      ])
    )
    error_message = "Every release environment must require independent review and allow only main."
  }

  assert {
    condition = (
      github_actions_variable.distribution.value == "false" &&
      one(github_branch_protection.main.required_pull_request_reviews).required_approving_review_count == 1
    )
    error_message = "Adoption must preserve branch review and leave publication disabled."
  }
}

run "reject_fractional_reviewers" {
  command = plan
  variables {
    manage_release_environments = true
    reviewer_ids                = [123.5]
  }
  expect_failures = [var.reviewer_ids]
}

run "reject_nonpositive_reviewers" {
  command = plan
  variables {
    manage_release_environments = true
    reviewer_ids                = [0]
  }
  expect_failures = [var.reviewer_ids]
}

run "reject_too_many_reviewers" {
  command = plan
  variables {
    manage_release_environments = true
    reviewer_ids                = [1, 2, 3, 4, 5, 6, 7]
  }
  expect_failures = [var.reviewer_ids]
}
