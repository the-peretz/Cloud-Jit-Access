# Platform parity implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Give operators a guided path from a local demo through provider onboarding, controlled releases and recovery across all supported vendors.

**Architecture:** Terraform owns persistent infrastructure and feature flags. The console generates reviewable configuration and displays runtime evidence. Keep credentials in external secret stores. Reuse existing sync, release and incident commands. Never deploy as part of development or PR checks.

**Tech Stack:** Python, React, TypeScript, Terraform, GitHub Actions, pytest, Vitest and Playwright.

---

Treat each phase as one independently reviewed changeset. From the repository root, install web dependencies with `cd web && npm ci --ignore-scripts && cd ..`. Use synthetic fixtures throughout. In each phase run the named tests before implementation to confirm the new assertions fail, then repeat to green. Review the diff and commit only the listed scope and associated tests.

## Phase 1 — Provider and feature management

- [x] Add `web/src/pages/Platform.test.tsx` covering administrator access, profile switching, vendor selection, invalid inputs and secret exclusion. Run `cd web && npx vitest run src/pages/Platform.test.tsx --maxWorkers=1`.
- [x] Implement `web/src/pages/Platform.tsx` and a typed configuration helper. Register in App.tsx and components/layout/Sidebar.tsx. Provide a feature dashboard, conservative and recommended profiles and guided forms for AWS, GovCloud, Tencent, Alibaba, GCP, OCI, optional sandbox and experimental GitHub. Generate downloadable tfvars JSON using declared variables, e.g. `{"flag_sync_provider_role_catalogs":true}` only when requested. Keep privileged grants opt-in.
- [x] Add tests in `tests/terraform/test_platform_profiles.py` for matching names, types and prerequisites. Include example profiles under `infrastructure/terraform/profiles/`. Show effective state separately from draft values.
- [x] Provide provider connection checks and account and role catalog sync controls using existing safe operations or operator-run commands in `scripts/platform_admin.py` with explicit target, confirmation for writes, bounded execution, no credential output. Cover success and failure with mocked tests in `tests/test_platform.py`. Distinguish offline validation from real connectivity.
- [x] Run `python -m pytest -q tests/test_platform.py tests/terraform/test_platform_profiles.py` and frontend route/guard tests. Commit as `Add Terraform provider setup and catalog controls`.

## Phase 2 — Release automation

- [x] Add `tests/terraform/test_platform_release.py` for dispatch-only triggers, protected main and environment, explicit enablement, least permissions, pinned actions, immutable digests, concurrency and policy before apply. Run `python -m pytest -q tests/terraform/test_platform_release.py`.
- [x] Implement manual GitHub Actions under `.github/workflows/` for versioned Terraform release, rollback and emergency operation using existing scripts/release.py and Terraform promotion contracts. Use OIDC, constrained inputs, no shell interpolation of untrusted data and no plan uploads. Document bootstrap, remote state, artifact preparation, approvals and recovery in docs/release.md.
- [x] Add optional separate worker digest in infrastructure/terraform/github_jit.tf. Preserve existing fallback. Update scripts/plan_policy.py, tests/terraform/test_image_digest_variable.py and tests/terraform/test_github_jit_deploy.py for all eight functions, override, fallback and disabled lane with null digests. Provide independent GitHub JIT release with an isolated gate and fail closed on unrelated changes. Test plan fixtures with `python scripts/plan_policy.py` and scope guards. Reject invalid versions and unsafe plans.
- [x] Run focused pytest, workflow syntax checks and `terraform -chdir=infrastructure/terraform fmt -check`. Commit as `Gate Terraform releases and isolate GitHub JIT promotion`.

## Phase 3 — Operations and resilience

- [x] Write `tests/test_operations.py` for health evidence, unavailable integrations, redaction, kill switch confirmation, backup inventory and recovery safeguards. Run `python -m pytest -q tests/test_operations.py`.
- [x] Build integration health dashboard and emergency management in `scripts/operations.py` or Platform console using existing kill_switch.py and observe_kill_switch.py. Show unknowns explicitly. Provide backup and recovery using Terraform-managed protections and documented isolated restore commands, never overwrite active tables.
- [x] Add synthetic provider validation, throttling and partial-failure drills for all lanes. Document triage, sync, kill switch, rollback, backup and restore verification under docs/runbooks/. Ship a reusable `skills/cloud-jit-operations/SKILL.md` with read-only defaults and approval boundaries.
- [x] Rerun operations and relevant existing tests, check Terraform formatting and commit as `Add integration health and recovery tooling`.

## Phase 4 — Guided first install and Wiki

- [x] Write `web/e2e/setup.spec.ts` for guided first install, incomplete prerequisites, readiness checklist and synthetic demo isolation. Run `cd web && npx playwright test setup --workers=1 --retries=0`.
- [x] Extend the Platform page with a first-install flow from bootstrap through identity, vendor configuration, review and verification. Add a local loopback-only interactive demonstration using web/e2e/fixtures.ts or equivalent isolated mocks. No production auth bypass or real requests.
- [x] Update README.md, docs/setup.md and docs/wiki/ with every phase, limitations and two or more synthetic screenshots under docs/images/. Run `cd web && npm run build && CAPTURE_SCREENSHOTS=1 npx playwright test setup screenshots --workers=1 --retries=0`. Inspect images and links. Commit as `Guide first install and document a local demo`.

## Release verification

- [x] Run bounded offline pytest, frontend lint/build, single-worker Vitest and Playwright, Terraform init without backend, validate and mock tests, workflow checks, Gitleaks and privacy review. Record any skipped checks.
- [ ] Review all four phases. Verify only the clean public history and corresponding Wiki pages are published. Check remote revisions and offline CI status. Never invoke a live workflow.
