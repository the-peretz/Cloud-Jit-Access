# Enable Dependabot vulnerability alerts implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enable Dependabot vulnerability alerts.

**Architecture:** Use the standalone GitHub provider resource with the existing verified repository data source. Keep the weekly version-update schedule unchanged.

**Tech Stack:** Terraform, GitHub, pytest

---

### Task 1 — Enable Dependabot vulnerability alerts

**Files:** `infrastructure/github/main.tf, infrastructure/github/README.md, infrastructure/github/tests/repository.tftest.hcl, tests/terraform/test_distribution_controls.py`

- [ ] Inspect the current interfaces. Add a mocked plan assertion for the target name and enabled setting, then check that the resource inventory test fails until the implementation and the exact allowlist agree.
- [ ] Run `python -m pytest -q tests/terraform/test_distribution_controls.py && make github-check` in the isolated development environment to establish the baseline and reproduce the missing behavior.
- [ ] Implement the smallest change satisfying these tests. Use this contract.

```
resource "github_repository_vulnerability_alerts" "main" {
  repository = data.github_repository.target.name
  enabled    = true
}
```

- [ ] Repeat `python -m pytest -q tests/terraform/test_distribution_controls.py && make github-check` sequentially with bounded timeouts and one test worker. Expect no failures. Run `git diff --check` and stage only the reviewed task files.
- [ ] Commit with `git commit -m "Enable Dependabot vulnerability alerts"`. Obtain independent specification and quality reviews.
- [ ] Require only a create for the named alerts resource. Check for existing alerts management before adoption. Apply the reviewed resource with the existing local state. Confirm GitHub returns HTTP 204 for the setting, then report alert counts separately.
