# Phase 11 — Schedule independent access recertification implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Schedule independent access recertification.

**Architecture:** Use opt-in Terraform scheduling with a narrow worker and DynamoDB campaign records. Operator decisions are auditable and cannot extend grants.

**Tech Stack:** Python, Terraform, DynamoDB, EventBridge

---

### Task 1 — Schedule independent access recertification

**Files:** `infrastructure/terraform/access_reviews.tf, src/access_reviews.py, scripts/access_review.py, docs/access-reviews.md`. Tests in `tests/test_access_reviews.py`.

- [x] Inspect the existing interfaces in the listed files. Add regression cases in `tests/test_access_reviews.py`. Verify repeat delivery, bounded retention, disabled defaults, IAM scope, and Terraform mock plans.
- [x] Run `python -m pytest -q tests/test_access_reviews.py` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [x] Snapshot active grants on a configurable schedule with pagination and idempotent writes. Provide list, certify and flag-for-revocation operations restricted by IAM. Require independent reviewer identity, reject expired and duplicate decisions, expose overdue reviews. Route flags to documented existing revocation procedure, never renew or silently mutate grants. Apply this core operation within the existing contracts.

```
ConditionExpression="attribute_not_exists(review_id)"
```

- [x] Repeat `python -m pytest -q tests/test_access_reviews.py`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [x] Verify repeat delivery, bounded retention, disabled defaults, IAM scope, and Terraform mock plans.
- [x] Stage only the files for this task and commit with `git commit -m "Phase 11 - Schedule independent access recertification"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.

### Implementation notes

The [recertification worker](../../access-reviews.md) covers confirmed human grants in the shared request table. It requires dedicated reviewer role bindings. Flagged grants require manual revocation.
