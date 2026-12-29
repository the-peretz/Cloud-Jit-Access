# Maintain compatible Python and TypeScript dependencies implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Maintain compatible Python and TypeScript dependencies.

**Architecture:** Keep the build compiler separate from the JavaScript API required by lint. Use the actual dependency resolver and installed package metadata to verify the supported Python combination.

**Tech Stack:** Python, npm, ESLint, TypeScript, Vite

---

### Task 2 — Maintain compatible Python and TypeScript dependencies

**Files:** `requirements.txt, web/package.json, web/package-lock.json, web/eslint.config.js, tests/terraform/test_toolchain_pinned.py, docs/runbooks/upgrades.md, .github/workflows/checks.yml`

- [ ] Inspect the current interfaces. Capture failed peer resolution with TypeScript 7 and the parser. Confirm the Alibaba SDK version range from installed metadata. Check for a supported newer pair first. Isolate the legacy lint API from the main TypeScript 7 compiler with an npm workspace or equivalent supported boundary. Preserve lint rules and fail installation on incompatible peers. Keep an exact supported cryptography pin, test it against the upstream SDK constraint and document when it can be lifted. Do not hide security updates or override package metadata.
- [ ] Run `python -m pip check && python -m pytest -q tests/terraform/test_toolchain_pinned.py && (cd web && npm ci --strict-peer-deps && npm run lint && npm run build && npm run test:run -- --maxWorkers=1)` in the isolated development environment to establish the baseline and reproduce the missing behavior.
- [ ] Implement the smallest change satisfying these tests. Use this contract.

```
from importlib.metadata import requires, version
from packaging.requirements import Requirement
rules = [Requirement(line) for line in requires("alibabacloud-tea-openapi")]
assert all(version("cryptography") in rule.specifier for rule in rules if rule.name == "cryptography" and (rule.marker is None or rule.marker.evaluate()))
```

- [ ] Repeat `python -m pip check && python -m pytest -q tests/terraform/test_toolchain_pinned.py && (cd web && npm ci --strict-peer-deps && npm run lint && npm run build && npm run test:run -- --maxWorkers=1)` sequentially with bounded timeouts and one test worker. Expect no failures. Run `git diff --check` and stage only the reviewed task files.
- [ ] Commit with `git commit -m "Maintain compatible Python and TypeScript dependencies"`. Obtain independent specification and quality reviews.
- [ ] Verify the deployed Python runtime as well as 3.11. Run the browser suite with one worker and check the bundle limit. Record remaining upstream limits explicitly.
