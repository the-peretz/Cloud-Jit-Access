# Phase 9 — Reduce initial console JavaScript implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reduce initial console JavaScript.

**Architecture:** Split secondary routes using lazy imports inside the authenticated shell. Keep login, routing and role gates unchanged.

**Tech Stack:** React, Vite, Vitest

---

### Task 1 — Reduce initial console JavaScript

**Files:** `web/src/App.tsx, web/vite.config.ts, web/package.json, web/scripts/check-bundle.mjs`. Tests in `web/src/__tests__/routeLoading.test.tsx`.

- [ ] Inspect the existing interfaces in the listed files. Add regression cases in `web/src/__tests__/routeLoading.test.tsx`. Measure before and after against the 548.53 kB entry and check browser navigation.
- [ ] Run `cd web && npm run test:run -- --maxWorkers=1 && npm run build` from the project root in the prepared workspace. Expect the new behavior to fail before implementation.
- [ ] Defer heavy secondary routes using named exports. Add accessible Suspense fallback and recoverable load failure. Check emitted entry plus static imports against a measured budget during build. No raised warning thresholds. Apply this core operation within the existing contracts.

```
const AuditPage = lazy(() => import("./pages/AuditPage").then(m => ({default:m.AuditPage})))
```

- [ ] Repeat `cd web && npm run test:run -- --maxWorkers=1 && npm run build`. Expect the new cases and existing tests to pass. Run `git diff --check` and verify no unrelated files changed.
- [ ] Measure before and after against the 548.53 kB entry and check browser navigation.
- [ ] Stage only the files for this task and commit with `git commit -m "Phase 9 - Reduce initial console JavaScript"`. Request independent specification and quality reviews before integration.

Use synthetic fixtures only. Keep infrastructure under Terraform. Run Terraform fmt and validate on affected roots and use mock tests without live credentials. No cloud apply or publication is part of offline verification.
