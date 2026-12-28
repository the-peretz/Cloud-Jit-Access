# Phase 10 — Report access activity and approval latency implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Report access activity and approval latency.

**Architecture:** Aggregate the filtered Requests pages on the client using already authorized records. Label data coverage and report access granted separately from actual cloud usage.

**Tech Stack:** TypeScript, React, Vitest

---

### Task 1 — Report access activity and approval latency

**Files:** `web/src/pages/RequestsPage.tsx, web/src/components/RequestAnalytics.tsx, web/src/lib/requestAnalytics.ts`. Tests in `web/src/lib/requestAnalytics.test.ts`.

- [ ] Inspect the existing interfaces in the listed files. Add regression cases in `web/src/lib/requestAnalytics.test.ts`. Confirm filtered scope, empty and partial lists, invalid times, duplicate IDs and export safety.
- [ ] Run `cd web && npm run test:run -- --maxWorkers=1 src/lib/requestAnalytics.test.ts src/pages/RequestsPage.test.tsx` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [ ] Show an accessible summary of loaded unique requests, provider counts, approval median and valid sample size, granted hours and missing data. Use only approved decisions with valid nonnegative intervals. Provide aggregate CSV download without identities, raw roles or free text. Explain incomplete pages. Apply this core operation within the existing contracts.

```
const latencyMs = Date.parse(row.resolved_at!) - Date.parse(row.created_at)
```

- [ ] Repeat `cd web && npm run test:run -- --maxWorkers=1 src/lib/requestAnalytics.test.ts src/pages/RequestsPage.test.tsx`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [ ] Confirm filtered scope, empty and partial lists, invalid times, duplicate IDs and export safety.
- [ ] Stage only the files for this task and commit with `git commit -m "Phase 10 - Report access activity and approval latency"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.
