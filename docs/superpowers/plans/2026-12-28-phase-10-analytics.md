# Phase 10 — Report access activity and approval latency implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Report access activity and approval latency.

**Architecture:** Aggregate the filtered Requests pages on the client using already authorized records. Label data coverage and report access granted separately from actual cloud usage.

**Tech Stack:** TypeScript, React, Vitest

---

### Task 1 — Report access activity and approval latency

**Files:** `web/src/pages/RequestsPage.tsx, web/src/pages/AuditPage.tsx, web/src/components/RequestAnalytics.tsx, web/src/lib/requestAnalytics.ts`. Tests in `web/src/lib/requestAnalytics.test.ts`.

- [x] Inspect the existing interfaces in the listed files. Add regression cases in `web/src/lib/requestAnalytics.test.ts`. Confirm filtered scope, empty and partial lists, invalid times, duplicate IDs and export safety.
- [x] Run `cd web && npm run test:run -- --maxWorkers=1 src/lib/requestAnalytics.test.ts src/pages/RequestsPage.test.tsx` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [x] Show an accessible summary of loaded unique requests, provider counts, approval median and valid sample size, granted hours and missing data. Pair request.created and request.approved or request.auto_approved by request ID on the authorized Audit page. Use only valid nonnegative intervals. The mutable resolved_at field can reflect expiry or denial, making it unsuitable for measuring approval time. Provide aggregate CSV download without identities, raw roles or free text. Explain incomplete pages. Apply this core operation within the existing contracts.

```
const latencyMs = Date.parse(approval.timestamp) - Date.parse(created.timestamp)
```

- [x] Repeat `cd web && npm run test:run -- --maxWorkers=1 src/lib/requestAnalytics.test.ts src/pages/RequestsPage.test.tsx`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [x] Confirm filtered scope, empty and partial lists, invalid times, duplicate IDs and export safety.
- [x] Stage only the files for this task and commit with `git commit -m "Phase 10 - Report access activity and approval latency"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.

### Implementation notes

Requests shows scheduled grant windows and counts for the filtered pages already loaded. Audit calculates median approval time from paired events. Neither metric measures provider activity. The export contains aggregates only.
