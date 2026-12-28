# Phase 14 — Guide installation and diagnose provider configuration implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Guide installation and diagnose provider configuration.

**Architecture:** Add a local preflight command that reads a documented operator configuration and reports missing prerequisites for each supported vendor. Distinguish offline checks and live health.

**Tech Stack:** Python, pytest, Make

---

### Task 1 — Guide installation and diagnose provider configuration

**Files:** `scripts/doctor.py, Makefile, examples/doctor.json, docs/wiki/First-install.md, README.md`. Tests in `tests/scripts/test_doctor.py`.

- [x] Inspect the existing interfaces in the listed files. Add regression cases in `tests/scripts/test_doctor.py`. Run synthetic valid and invalid fixtures. Make skipped live checks explicit.
- [x] Run `python -m pytest -q tests/scripts/test_doctor.py` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [x] Provide ordered remediation steps, human and JSON output, valid vendor-specific checks for all seven providers, identity, Slack, Terraform and runtime readiness. Reuse existing formats and readiness evidence where possible. Never echo submitted values or contact providers. Apply this core operation within the existing contracts.

```
raise SystemExit(1 if any(c["state"] == "fail" for c in checks) else 0)
```

- [x] Repeat `python -m pytest -q tests/scripts/test_doctor.py`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [x] Run synthetic valid and invalid fixtures. Make skipped live checks explicit.
- [x] Stage only the files for this task and commit with `git commit -m "Phase 14 - Guide installation and diagnose provider configuration"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.

### Implementation notes

Run `make doctor` for the synthetic example. Use [First install](../../wiki/First-install.md) to check a private console draft and inspect skipped live checks.
