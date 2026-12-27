# Phase 7 open-source distribution implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish verifiable versioned releases and package the controls and contributor resources needed to maintain a public repository.

**Architecture:** A standalone Terraform root manages repository safeguards. The release workflow builds and scans in a separate job before signing and publishing, independent of cloud promotion. Keep live actions opt-in and test offline with synthetic data.

**Tech Stack:** Terraform, Python 3.11, pytest, GitHub Actions, Docker, Trivy, Cosign, CodeQL, Dependabot and TFLint.

---

### Task 7a — Versioned GitHub distribution

Create `.github/workflows/distribution.yml`, `scripts/distribution.py`, `tests/test_distribution.py` and `docs/runbooks/distribution.md`. Reuse the Dockerfile and the stable version policy in `scripts/upgrade.py`. Leave the private ECR promotion workflow separate.

- [ ] Write failing tests for each contract, including the following assertions with local fixtures.

```python
assert "workflow_dispatch" in workflow
assert "pull_request" not in workflow
assert "id-token: write" in workflow
```

- [ ] Run `python -m pytest -q tests/test_distribution.py` and confirm the missing behavior fails.
- [ ] Build a manual, opt-in protected-main workflow requiring repository variable DISTRIBUTION_ENABLED=true and protected environment distribution. Automate stable vMAJOR.MINOR.PATCH GitHub releases from a reviewed SHA with prior green offline checks on that exact commit. Check version order, branch drift and duplicate tags/releases. Use minimal per-job permissions, timeouts, serialized runs, SHA-pinned official actions, safe input passing and explicit failures. Never execute untrusted build code with publishing credentials.
- [ ] Build the linux/amd64 Lambda image with the release GIT_SHA. Scan that image using Trivy with a fail-closed vulnerability policy and generate a machine-readable SPDX or CycloneDX SBOM. Include source ZIP from git archive, SHA256SUMS and versioned release notes. Test version parsing, archive contents, failures and commands offline with fixtures.
- [ ] Publish the scanned image to GHCR under an immutable-by-convention version tag. Refuse existing versions and verify remote digest. Sign and verify the digest with keyless Cosign using the workflow identity. Bind the SBOM and checksums to that digest. Prepare the GitHub release automatically and make publication the last step after verification. Document prerequisites, verification commands, partial failure recovery and transparency-log visibility. No live signing, publishing, tag creation or cloud actions in development.
- [ ] Repeat the failing tests, then run `actionlint && python -m pytest -q tests/test_distribution.py tests/test_public_export.py`. Expect all checks to pass without credentials.
- [ ] Review the staged diff and run `git commit -m "Automate gated distribution with signed images and release assets"`.

### Task 7a follow-up — Lambda image remediation

Local Trivy verification found 40 high-severity Amazon Linux package findings and two vendored Python findings. Keep the release policy unchanged.

- [ ] Reproduce with the saved amd64 image and `trivy image --input image.tar --scanners vuln --ignorefile /dev/null --severity HIGH,CRITICAL --exit-code 1`. Expect a failure before patching.
- [ ] Patch the Dockerfile while retaining Python 3.11 Lambda compatibility, add regression coverage alongside `tests/terraform/test_ca_trust_floor.py` and document the patch policy.
- [ ] Rebuild, rerun the scan and verify non-root handler imports. Expect no high or critical findings. Commit the image and test changes together.

### Task 7b — Repository controls and dependency maintenance

Create `infrastructure/github/{main.tf,variables.tf,README.md,tests/repository.tftest.hcl,.terraform.lock.hcl}`, `.github/dependabot.yml`, `.github/workflows/codeql.yml`, `tests/terraform/test_distribution_controls.py`. Integrate the separate GitHub root into `Makefile` and `.github/workflows/checks.yml` offline validation.

- [ ] Write failing tests for each contract, including the following assertions with local fixtures.

```python
assert "pull_request_target" not in workflow
assert "security-events: write" in workflow
```

- [ ] Run `python -m pytest -q tests/terraform/test_distribution_controls.py` and confirm the missing behavior fails.
- [ ] Add standalone Terraform controls for an existing repository, resolving an explicit owner and repository. Manage main branch protection, required offline checks and a distribution environment restricted to main with independent reviewer protection. Preserve existing repo visibility, history and settings, no repository creation or deletion. Keep tokens external via provider authentication. Include provider locks for Linux amd64 and macOS arm64, mock-only tests, adoption/import instructions, default-off release enablement and compatibility notes for sole maintainers and forks. Do not apply settings.
- [ ] Add weekly Dependabot coverage for Actions, Docker, Python, npm and every Terraform root. Add SHA-pinned CodeQL for Python and JavaScript/TypeScript on main, pull requests and scheduled scans, with least privilege, no secrets and no privileged PR execution. Check current action pins and avoid changes to existing deployment triggers.
- [ ] Extend offline checks to validate, format and mock test the GitHub root with no real credentials. Keep existing contract tests green. Document how maintainers verify effective controls without locking themselves out.
- [ ] Repeat the failing tests, then run `actionlint && make tf-lint && terraform -chdir=infrastructure/github validate && terraform -chdir=infrastructure/github test`. Expect all checks to pass without credentials.
- [ ] Review the staged diff and run `git commit -m "Manage GitHub protections with Terraform and configure maintenance checks"`.

### Task 7c — Contributor experience and documentation

Create `.github/ISSUE_TEMPLATE/{bug.yml,feature.yml,config.yml}`, `.github/pull_request_template.md`, `docs/wiki/Distribution.md`, `docs/wiki/Troubleshooting.md` and `tests/test_distribution_docs.py`. Update `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/setup.md`, `docs/wiki/{Home,Architecture}.md`.

- [ ] Write failing tests for each contract, including the following assertions with local fixtures.

```python
assert "SECURITY.md" in bug_form
assert "mermaid" in architecture
```

- [ ] Run `python -m pytest -q tests/test_distribution_docs.py` and confirm the missing behavior fails.
- [ ] Provide usable GitHub issue forms for reproducible bugs and feature proposals plus a PR checklist. Guide security reports to private disclosure, exclude credentials, state and production data, and link support guidance. Do not assume a public support service or promise response times.
- [ ] Add accurate Mermaid diagrams for deployment boundaries and signed distribution, alongside the existing request sequence. Include runnable installation troubleshooting steps for prerequisites, locks, provider configuration, secrets, Slack verification, OIDC and SCIM, GitHub gates, signature verification and recovery. Distinguish runtime installation from maintainer-only GitHub controls.
- [ ] Cross-link the new guides and actual workflow, Terraform root and artifact names. Explain the opt-in defaults, version upgrade notes, fork setup and release status. Check relative links and YAML semantics offline. Avoid false claims about live validation.
- [ ] Repeat the failing tests, then run `python -m pytest -q tests/test_distribution_docs.py tests/test_public_export.py && git diff --check`. Expect all checks to pass without credentials.
- [ ] Review the staged diff and run `git commit -m "Guide contributors through installation and release verification"`.
