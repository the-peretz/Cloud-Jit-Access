# Phase 8 — Resolve reported CodeQL issues and protect main implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Resolve reported CodeQL issues and protect main.

**Architecture:** Use the existing 43 GitHub alerts as a fixed remediation inventory. Keep credential formats compatible and distribution disabled.

**Tech Stack:** Python, JS, Terraform, GitHub

---

### Task 1 — Resolve reported CodeQL issues and protect main

**Files:** `src/api/{key_store,keys,routers/oauth,oauth/store}.py, src/security/{github_followup,evidence,web_ingress,policy_authority}.py, src/core/sandbox/{events,leases}.py, src/app_identity_boundary.py, scripts/provision_{alicloud,tencent}_agent_role.py, demo/app.js, web/src/__tests__/readonly-guard.test.ts, tests/{api/oauth/test_oauth_jumpcloud,test_notifications,terraform/test_*}.py, infrastructure/github/{main.tf,variables.tf,tests/repository.tftest.hcl,README.md}`. Tests in `tests/security/test_logging_privacy.py`.

- [x] Inspect the existing interfaces in the listed files. Add regression cases in `tests/security/test_logging_privacy.py`. Exercise the redaction paths with synthetic inputs and mock both approval modes.
- [x] Run `python -m pytest -q tests/security tests/api/oauth tests/terraform` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [x] Replace sensitive logging arguments and traceback responses with stable diagnostics. Preserve audit contracts. Separate high-entropy token fingerprints from password handling without changing persisted identifiers. Replace ambiguous regex and substring assertions with structured parsing. Build the flagged DOM output using text nodes. Document any findings requiring manual review. Keep one approval by default. Add a solo mode requiring a PR with zero approvals, strict verify checks, enforced admins and no force pushes or deletions. Preserve distribution review. Never dismiss alerts automatically. Apply this core operation within the existing contracts.

```
assert "sample-secret" not in caplog.text
```

- [x] Repeat `python -m pytest -q tests/security tests/api/oauth tests/terraform`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [x] Exercise the redaction paths with synthetic inputs and mock both approval modes.
- [x] Stage only the files for this task and commit with `git commit -m "Phase 8 - Resolve reported CodeQL issues and protect main"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.

### Remote follow-up

- [x] Use an isolated Terraform state and a reviewed, targeted protection-only plan for the authorized solo setting. Verify main via GitHub.
- [ ] Compare the PR scan against the default branch alerts after merge.

### Implementation notes

The GitHub rule requires a PR and a current verify check with zero mandatory approvals in solo mode. See [the alert inventory](../../security-review.md) for three retained credential and integrity formats awaiting review. Reconcile GitHub alerts after merge.
