# Phase 8 — Resolve reported CodeQL issues and protect main implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve reported CodeQL issues and protect main.

**Architecture:** Use the existing 43 GitHub alerts as a fixed remediation inventory. Keep credential formats compatible and distribution disabled.

**Tech Stack:** Python, JS, Terraform, GitHub

---

### Task 1 — Resolve reported CodeQL issues and protect main

**Files:** `src/api/{key_store,keys,routers/oauth,oauth/store}.py, src/security/{github_followup,evidence,web_ingress,policy_authority}.py, src/core/sandbox/{events,leases}.py, src/app_identity_boundary.py, scripts/provision_{alicloud,tencent}_agent_role.py, demo/app.js, web/src/__tests__/readonly-guard.test.ts, tests/{api/oauth/test_oauth_jumpcloud,test_notifications,terraform/test_*}.py, infrastructure/github/{main.tf,variables.tf,tests/repository.tftest.hcl,README.md}`. Tests in `tests/security/test_logging_privacy.py`.

- [ ] Inspect the existing interfaces in the listed files. Add regression cases in `tests/security/test_logging_privacy.py`. Check the PR CodeQL result and compare remaining alert counts after merge. Verify the active rule on main only after approval of reviewer policy.
- [ ] Run `../../.venv/bin/python -m pytest -q tests/security tests/api/oauth tests/terraform` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [ ] Replace sensitive logging arguments and traceback responses with stable diagnostics. Preserve audit contracts. Separate high-entropy token fingerprints from password handling without changing persisted identifiers. Replace ambiguous regex and substring assertions with structured parsing. Build the flagged DOM output using text nodes. Document any findings requiring manual review. Preserve existing one-review default and test branch protection independently. Never dismiss alerts automatically. Apply this core operation within the existing contracts.

```
assert "sample-secret" not in caplog.text
```

- [ ] Repeat `../../.venv/bin/python -m pytest -q tests/security tests/api/oauth tests/terraform`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [ ] Check the PR CodeQL result and compare remaining alert counts after merge. Verify the active rule on main only after approval of reviewer policy.
- [ ] Stage only the files for this task and commit with `git commit -m "Phase 8 - Resolve reported CodeQL issues and protect main"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.
