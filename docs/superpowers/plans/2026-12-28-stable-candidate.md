# Prepare and verify a release candidate implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prepare and verify a release candidate.

**Architecture:** Use a clean committed source export, the existing Linux amd64 image builder, Trivy gate and SPDX format. Isolate outputs from Git and keep source provenance distinct from any future stable tag.

**Tech Stack:** Python, Docker, Trivy, SPDX

---

### Task 5 — Prepare and verify a release candidate

**Files:** `scripts/distribution.py, scripts/stable_gate.py, docs/runbooks/distribution.md, tests/test_distribution.py, tests/scripts/test_stable_gate.py, scripts/candidate.py, tests/scripts/test_candidate.py`

- [ ] Inspect the current interfaces. Add tests for the offline candidate path. Use a new non-overwriting output directory, validate exact revision, build from the committed tree, verify image commit and platform, produce source ZIP, image, SPDX and SHA256SUMS. Fail closed on missing tools, invalid files, high or critical findings, or mismatches. Never call a publication command from candidate preparation. Include release evidence requirements and the remaining operator steps.
- [ ] Run `python -m pytest -q tests/test_distribution.py tests/scripts/test_stable_gate.py tests/scripts/test_candidate.py` in the isolated development environment to establish the baseline and reproduce the missing behavior.
- [ ] Implement the smallest change satisfying these tests. Use this contract.

```
from scripts import distribution

distribution.archive(output, candidate, sha)
distribution.build(output, sha)
assert distribution.image_config(output / "image.tar", sha) == (output / "config").read_text()
```

- [ ] Repeat `python -m pytest -q tests/test_distribution.py tests/scripts/test_stable_gate.py tests/scripts/test_candidate.py` sequentially with bounded timeouts and one test worker. Expect no failures. Run `git diff --check` and stage only the reviewed task files.
- [ ] Commit with `git commit -m "Prepare and verify a release candidate"`. Obtain independent specification and quality reviews.
- [ ] Run the local build against the reviewed source. Recheck checksums, verify the synthetic evidence template fails and confirm no tag, registry push or deployment occurred. A stable release requires the approved main SHA, real pilot attestation and protected environment approval. Keep it blocked without those prerequisites.
