# Protect GitHub release environments implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Protect GitHub release environments.

**Architecture:** Reuse distribution protection and the current branch rule. Give each of the other five workflow environments its own exact main deployment policy with independent approval and no administrator bypass.

**Tech Stack:** Terraform, GitHub Actions, pytest

---

### Task 3 — Protect GitHub release environments

**Files:** `infrastructure/github/main.tf, infrastructure/github/variables.tf, infrastructure/github/README.md, infrastructure/github/tests/repository.tftest.hcl, tests/terraform/test_distribution_controls.py, docs/release.md`

- [ ] Inspect the current interfaces. Check all names against the workflow files and assert the five additional environments and exact branch policies. Cover reviewer validation, optional adoption, solo branch mode, manual publication kept off and preservation of existing resources. Keep the existing distribution resource addresses.
- [ ] Run `python -m pytest -q tests/terraform/test_distribution_controls.py && make github-check` in the isolated development environment to establish the baseline and reproduce the missing behavior.
- [ ] Implement the smallest change satisfying these tests. Use this contract.

```
locals {
  release_environments = toset(["production", "github-jit-production", "rollback-production", "emergency-production", "image-publication"])
}
resource "github_repository_environment" "release" {
  for_each = local.release_environments
  repository = data.github_repository.target.name
  environment = each.key
  prevent_self_review = true
  can_admins_bypass = false
  reviewers { users = var.reviewer_ids }
  deployment_branch_policy {
    protected_branches = false
    custom_branch_policies = true
  }
}
resource "github_repository_environment_deployment_policy" "release" {
  for_each = github_repository_environment.release
  repository = data.github_repository.target.name
  environment = each.value.environment
  branch_pattern = "main"
}
```

- [ ] Repeat `python -m pytest -q tests/terraform/test_distribution_controls.py && make github-check` sequentially with bounded timeouts and one test worker. Expect no failures. Run `git diff --check` and stage only the reviewed task files.
- [ ] Commit with `git commit -m "Protect GitHub release environments"`. Obtain independent specification and quality reviews.
- [ ] Use approved reviewer IDs only. Inspect and save a plan against the existing state. Verify no unrelated changes or replacements, apply only the approved GitHub controls, and read back all branch policies, reviewer restrictions, branch protection and disabled publishing flags. No cloud or secret changes.
