# Phase 9 — Reduce initial console JavaScript implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Reduce initial console JavaScript.

**Architecture:** Split secondary routes using lazy imports inside the authenticated shell. Keep login, routing and role gates unchanged.

**Tech Stack:** React, Vite, Vitest

---

### Task 1 — Reduce initial console JavaScript

**Files:** `web/src/App.tsx, web/src/components/layout/AppShell.tsx, web/vite.config.ts`. Tests in `web/src/__tests__/routeLoading.test.tsx`.

- [x] Inspect the existing interfaces in the listed files. Add regression cases in `web/src/__tests__/routeLoading.test.tsx`. Measure before and after against the 548.53 kB entry and check browser navigation.
- [x] Run `cd web && npm run test:run -- --maxWorkers=1 && npm run build` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [x] Defer heavy secondary routes using named exports. Add accessible Suspense fallback and recoverable load failure. Check emitted entry plus static imports against a measured budget during build. No raised warning thresholds. Apply this core operation within the existing contracts.

```
const AuditPage = lazy(() => import("./pages/AuditPage").then(m => ({default:m.AuditPage})))
```

- [x] Repeat `cd web && npm run test:run -- --maxWorkers=1 && npm run build`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [x] Measure before and after against the 548.53 kB entry and check browser navigation.
- [x] Stage only the files for this task and commit with `git commit -m "Phase 9 - Reduce initial console JavaScript"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.

### Implementation notes

Route splitting reduced the application entry and static imports from 548,585 to 379,649 bytes in the initial measurement. The 400,000-byte limit runs inside Vite. The separate theme bootstrap is unchanged.
