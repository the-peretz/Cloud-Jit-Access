# Signed distribution

[Home](Home.md) · [Architecture](Architecture.md) · [Troubleshooting](Troubleshooting.md)

Development preview. The [changelog](../../CHANGELOG.md) tracks work in progress.
Check the intended repository's Releases page for an actual published version.
A workflow file or green test run alone gives no assurance of publication or live readiness.

## Verify a release

Use Bash, GitHub CLI, Cosign 3, Skopeo and GNU coreutils on Linux. These commands contact
GitHub, Sigstore and GHCR. Use a clean directory and a trusted repository name,
including its original capitalization. Substitute the desired stable version and
the full commit SHA from an independent review. The values below are examples.
For a fork, use its own trusted repository and lower-case GHCR path.

```bash
(
set -euo pipefail
repo=the-peretz/Cloud-Jit-Access
version=v1.2.3
sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
cd "$(mktemp -d)"
pwd
gh release download "$version" --repo "$repo" \
  -p "project-$version.zip" -p "notes-$version.md" -p sbom.spdx.json \
  -p SHA256SUMS -p SHA256SUMS.sigstore.json
identity=(--certificate-identity "https://github.com/$repo/.github/workflows/distribution.yml@refs/heads/main"
          --certificate-oidc-issuer https://token.actions.githubusercontent.com)
cosign verify-blob "${identity[@]}" --bundle SHA256SUMS.sigstore.json SHA256SUMS
notes="notes-$version.md"
sha256sum "$notes" sbom.spdx.json "project-$version.zip" | cmp - SHA256SUMS
grep -Fx "## $version" "$notes"
grep -Fx "Commit \`$sha\`" "$notes"
image="ghcr.io/${repo,,}"
digest=$(skopeo inspect --format '{{.Digest}}' "docker://$image:$version")
grep -Fx "Image \`$image@$digest\`" "$notes"
cosign verify "${identity[@]}" "$image@$digest"
)
```

The printed directory contains the verified source archive, release notes and
SPDX image inventory if all steps succeed. GitHub's automatic source downloads
are outside the signed list. The registry tag must resolve to the digest in the signed notes. Pull by verified digest. Stop on any failure. Check package visibility and
read permissions, version, signer and commit. Never bypass verification.
Report suspected substitution [privately](../../SECURITY.md).

Review changes and migration requirements with the [upgrade runbook](../runbooks/upgrades.md).
Keep the previous deployment digest and state backups. Follow [installation](../setup.md)
from a reviewed checkout for the AWS build and ECR promotion. A new build needs
its own review and digest. A GHCR signature covers only the signed image.

## Check the protected attestation

For stable publication, copy the [failing template](../../examples/production-evidence.json) outside Git. Verify grant, expiry and revocation for every provider in the isolated pilot. A skipped check blocks publication. Independently recompute `report_sha256` from the private report and match the repository, reviewed commit, version and `distribution` environment to the dispatch.

Store the attestation only in the protected `distribution` environment secret `PRODUCTION_EVIDENCE`. Check for inherited secrets with the same name. Keep the report and attestation out of dispatch inputs, artifacts and logs. Remove the secret after the attempt.

The [gate](../../scripts/stable_gate.py) rejects future reviews and reviews older than 24 hours. Repeat the pilot if the candidate changes. Reviewers must inspect the actual report because the gate cannot observe the pilot or authenticate the digest independently.

## Maintainers and forks

The [distribution workflow](../../.github/workflows/distribution.yml) and
[release script](../../scripts/distribution.py) publish independently of
[AWS image publication](../../.github/workflows/image.yml) and [deployment](../release.md).
Runtime operators can skip the entire [infrastructure/github root](../../infrastructure/github).

```mermaid
flowchart TD
    A[Manual dispatch on protected main] --> B[Check reviewed SHA and Offline checks]
    B --> C[Build amd64 image and scan with Trivy]
    C --> D[Save image and SPDX inventory]
    D --> E{Distribution environment approval}
    E -->|Approved| L[Check private production evidence]
    L -->|Accepted| F[Push version to GHCR and check digest]
    F --> G[Sign and verify image with Cosign]
    G --> H[Sign and verify checksums for source, notes and SPDX]
    H --> I[Stage draft release]
    I --> J[Recheck registry and draft assets]
    J --> K[Publish release]
```

1. On a fork, leave publishing disabled. Review Actions permissions and package
   visibility. Run `make github-check` for mock plans. Follow the
   [adoption guide](../../infrastructure/github/README.md) with separate state,
   including importing existing controls. Confirm protected main requires
   independent review and the current `verify` check. Restrict the `distribution`
   environment to main with independent reviewers and bypass disabled.
2. Review the [Offline checks](../../.github/workflows/checks.yml) push run for
   the exact main SHA. Confirm the publishing job can write contents and packages
   and request an OIDC token. Complete the [isolated pilot](../release.md#stable-publication-pilot)
   and configure the protected environment secret `PRODUCTION_EVIDENCE` using
   the [distribution runbook](../runbooks/distribution.md#private-production-evidence).
   Reviewers must verify private grant, expiry and revocation results for every target, including Azure (`azure-primary`, `azure-dev`, `azure-research`), GitHub repositories (`github`) and teams (`github-team`). Missing, stale or mismatched
   attestations block publication. Only then explicitly enable `DISTRIBUTION_ENABLED=true`
   through the default-off Terraform input `distribution_enabled`.
3. Review migration notes with `python -m scripts.upgrade notes` on full history.
   Dispatch **Public distribution** on main with `reviewed_sha` and a higher
   unused stable `version` such as `v1.2.3`. Review commit subjects for disclosure.
   The previous highest stable tag must be an ancestor with new commits since it.
   Inspect the build before approval. HIGH or CRITICAL findings block publication.
4. Verify the release as a consumer. If publication stalls, suspend the variable
   and inspect active runs, GHCR tags, signatures, drafts and release assets.
   A pushed image can survive a later failure. Preserve evidence, reconcile
   partial output and choose a fresh version after review. Never overwrite tags.
