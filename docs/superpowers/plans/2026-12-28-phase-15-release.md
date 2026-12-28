# Phase 15 — Gate the first stable release on production validation implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Gate the first stable release on production validation.

**Architecture:** Add a fail-closed release evidence gate to existing distribution automation. Bind operator evidence to the exact revision, explicit version and environment.

**Tech Stack:** Python, pytest, GitHub Actions

---

### Task 1 — Gate the first stable release on production validation

**Files:** `scripts/stable_gate.py, .github/workflows/distribution.yml, docs/release.md, examples/production-evidence.json`. Tests in `tests/scripts/test_stable_gate.py`.

- [x] Inspect the existing interfaces in the listed files. Add regression cases in `tests/scripts/test_stable_gate.py`. Dry-run negative and synthetic positive fixtures. Production evidence and the stable release remain pending an authorized pilot.
- [x] Run `python -m pytest -q tests/scripts/test_stable_gate.py` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [x] Require explicit evidence for protected main, passing checks, security review, isolated install, identity, Slack, each supported provider, revocation, recovery, rollback and teardown. Reject placeholders, stale or malformed records and mismatched versions. Keep preview releases functional. Provide operator rehearsal and approval instructions. No live pilot, version bump, tag, deploy or publication. Apply this core operation within the existing contracts.

```
if evidence["commit"] != expected_commit: raise ValueError("revision mismatch")
```

- [x] Repeat `python -m pytest -q tests/scripts/test_stable_gate.py`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [x] Dry-run negative and synthetic positive fixtures. Production evidence and the stable release remain pending an authorized pilot.
- [x] Stage only the files for this task and commit with `git commit -m "Phase 15 - Gate the first stable release on production validation"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.

### Requires a real pilot

- [ ] Rehearse all production checks and obtain independent release approval.
- [ ] Confirm the stable artifacts and signatures after authorized publication.

### Implementation notes

The [release procedure](../../release.md) requires operator evidence. Offline checks cannot attest that a real pilot succeeded. No tag, infrastructure deployment or stable publication was performed.
