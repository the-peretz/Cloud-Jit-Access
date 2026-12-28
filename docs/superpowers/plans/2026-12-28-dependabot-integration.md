# Integrate nine dependency updates implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Integrate nine dependency updates.

**Architecture:** Combine the exact changes from PRs 24–32 into one reviewed dependency stack on top of current main. Preserve CI protections, Terraform ownership and all supported runtimes.

**Tech Stack:** Terraform, pip, npm, TypeScript, Vite, Vitest, Playwright

---

### Task 4 — Integrate nine dependency updates

**Files:** `infrastructure/vendors/oci/{main.tf,.terraform.lock.hcl}, requirements{,-dev}.txt, web/{package.json,package-lock.json,tsconfig.json,tsconfig.node.json,vite.config.ts}, docs/runbooks/upgrades.md`

- [ ] Compare the current contracts against the requested behavior. Write focused regression cases first or capture the existing dependency versions and reproduce any incompatibility for upgrades.
- [ ] Run `terraform -chdir=infrastructure/vendors/oci init -backend=false -lockfile=readonly && terraform -chdir=infrastructure/vendors/oci validate` with a bounded timeout to establish baseline behavior.
- [ ] Compare each PR against its merge base. Apply the OCI 10.1 constraint and verify locks, validate without backend. Combine pip group, cryptography and certifi pins in isolated environments and run pip check. Reconcile the eight grouped npm updates plus jest-dom 8, jsdom 31, TypeScript 7 and Vite 8. Upgrade necessary peers, adjust configs without weakening tests and verify lockfile and major-version migration notes. Keep incompatible changes separate and explain any blocks.

```
cd web && npm ci --ignore-scripts && npm run lint && npm run build && npm run test:run -- --maxWorkers=1
```

- [ ] Repeat the targeted checks. Expect passing results with the existing security and test settings. Run `git diff --check` and stage only the files for this change.
- [ ] Commit with `git commit -m "Integrate nine dependency updates"`. Complete independent specification and quality reviews.
- [ ] Run single-worker browser tests, npm audit, Python and Terraform checks and a full-history secret scan. Push the integrated branch, open a protected source PR and verify GitHub CI. Keep the nine originals open until exact updates are on main.
