# Public distribution

This workflow publishes a source ZIP and a signed Linux amd64 Lambda image. Private ECR promotion, deployment and AWS credentials stay separate.

## Prepare an unsigned local candidate

Use Python 3.11 or newer, Git, Docker with BuildKit and Trivy from the repository root. Verify the full reviewed HEAD commit independently. Choose a new directory under an existing parent outside the repository. Allow network access for build dependencies and scanner databases.

```bash
set -euo pipefail
sha=FULL_REVIEWED_HEAD_SHA
version=v0.1.0-rc.1
out="$HOME/project-$version"
python3 -m scripts.candidate --version "$version" --sha "$sha" --output "$out"
(
  cd "$out"
  shasum -a 256 -c SHA256SUMS
  cat provenance.json
)
```

The build runs in a temporary extraction of the committed ZIP, excluding local edits and untracked files. Docker exports directly to `image.tar` without assigning a tag. Trivy rejects HIGH or CRITICAL findings and scanner errors. A successful run writes checksums for the ZIP, image configuration digest (`config`), saved image, SPDX inventory and provenance. Check the recorded commit and version against the review. Discard incomplete output after any failure and choose a fresh path for another attempt.

These unsigned checksums detect local changes. The candidate command never creates a Git tag, pushes, signs, deploys or performs a pilot. Stable publication remains blocked pending protected main review, passing checks on that exact SHA, real private pilot evidence and independent environment approval. Follow the steps below using a stable version. Never upload the local bundle as a stable release.

## Enable after review

1. Protect `main` with required reviews, a successful Offline checks workflow and restricted pushes. Review changes to the workflow, distribution scripts, Dockerfile and dependencies. Restrict creation and changes of `v*` tags to the release process. Allow the workflow to create release tags.
2. Create the **distribution** environment in advance. Limit deployments to `main`, require independent reviewers and disable self-approval and administrator bypass. A missing environment can be automatically created without protection. Keep the repository variable `DISTRIBUTION_ENABLED` unset until these controls are verified, then set it to `true`.
3. Allow the repository token to read Actions runs, write releases and GHCR packages, and request GitHub OIDC tokens in the publishing job. Grant package access to this repository. Reserve `ghcr.io/<lowercase-owner>/<lowercase-repository>` for this workflow alone. GHCR tags are mutable. Serialization and a preflight lookup cannot prevent another writer from racing the push. Set package visibility to public for anonymous pulls and check it after the first push.
4. Use GitHub-hosted Ubuntu runners with access to Docker registries, Trivy databases, GitHub releases and Sigstore. Recheck official action commit IDs and Linux tool checksums on upgrades. See [Trivy releases](https://github.com/aquasecurity/trivy/releases) and [Cosign releases](https://github.com/sigstore/cosign/releases).

Keyless signing shares identity and signing metadata with public Sigstore infrastructure. Expect permanent, searchable transparency log entries, including workflow identity and artifact digests, even if a release later fails or is deleted. Never dispatch for confidential material. See [Sigstore signing](https://docs.sigstore.dev/cosign/signing/signing_with_containers/).

## Private production evidence

Complete the [stable publication pilot](../release.md#stable-publication-pilot) for this release. Copy the [deliberately failing template](../../examples/production-evidence.json) outside the repository. Preserve its exact keys and set each result to JSON `true` only after independent verification. Every provider needs a successful grant, expiry and revocation. Record Azure separately for `azure-primary`, `azure-dev` and `azure-research`. Use `github` for repository access and `github-team` for membership. Missing, skipped and unknown results block the release.

- Use the exact GitHub `OWNER/REPOSITORY` spelling, lowercase 40-character reviewed main commit, proposed stable version and target environment `distribution`.
- Set `report_sha256` to the lowercase SHA-256 of the final private report. The reviewer must recompute it from the retained bytes and match it to the attestation. Set `reviewed_at` to the actual approval time in UTC (`YYYY-MM-DDTHH:MM:SSZ`). The gate accepts reviews up to 24 hours old and rejects future times. Repeat the review after expiry and repeat the pilot for a changed candidate.
- Set the protected **distribution environment secret** `PRODUCTION_EVIDENCE` to this JSON. Restrict secret administrators and confirm there is no same-named repository or organization secret that could be inherited. Keep the report, attestation and all credentials out of Git, dispatch inputs, logs and artifacts. Remove the secret after the attempt.

Before environment approval, compare the private record to the actual dispatch and verify reviewer controls. The [gate](../../scripts/stable_gate.py) checks the attestation just before publication. It relies on environment protections and honest reviewers. It cannot determine the secret's scope, authenticate a report digest on its own or observe the pilot. The distribution script separately rechecks branch protection and the checks run. Restrict release writers to the workflow and never invoke publication directly.

For an offline rehearsal run `python -m pytest -q tests/scripts/test_stable_gate.py`. This uses synthetic data and exercises both acceptance and refusal without publishing.

## Release

Wait for **Offline checks** on the exact reviewed push to main. In Actions, select **Public distribution**, choose main, enter its full 40-character SHA and a stable version such as `v1.2.3`. Start above `v0.0.0` and every previous v-tag and release, including drafts. Reserve the v-prefix for stable versions. The previous tag must be an ancestor with new commits since then.

The Lambda Python 3.15 image uses Amazon Linux 2023. The build applies current package updates, checks Python dependencies and removes pip and setuptools with their vendored build dependencies. For local patch verification, use `docker build --pull --no-cache --platform linux/amd64 --provenance=false .` to refresh the base image and package updates.

The read-only build saves one image, scans its archive with Trivy and generates SPDX JSON. Any HIGH or CRITICAL finding, including an unfixed one, or any scanner error blocks publication. Review the SHA and run before approving the separate environment job. That runner copies the archive without executing the image. It compares the registry manifest digest and image configuration, signs and verifies the digest, then signs and verifies checksums covering the source, SBOM and digest-bearing notes. It checks the draft asset hashes, branch and checks before publishing. No floating image alias is created.

## Verify a release

Use Bash, GitHub CLI, Cosign 3, Skopeo and GNU sha256sum in an empty directory. Supply the canonical repository spelling, expected version and independently reviewed SHA. Use the uploaded project ZIP for checksum verification. GitHub also offers generated source archives with different bytes.

```bash
set -euo pipefail
repo=OWNER/REPOSITORY
version=v1.2.3
sha=FULL_REVIEWED_SHA
gh release download "$version" --repo "$repo"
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
```

The checksum command rebuilds the complete manifest in publication order. This rejects a valid signed manifest from another version even if all its files are present. Use the verified digest for pulls. Reject a mismatched tag, unexpected identity or incomplete asset set.

## Partial failure

Disable the repository variable and inspect the run, GHCR, tags and drafts before retrying. After a scan failure, fix dependencies and wait for checks on the new SHA. If no remote write occurred, dispatch a fresh run after correcting the cause. The temporary build artifact expires after one day.

A failed push, signing attempt or draft upload may leave a visible image or draft. Treat an ambiguous write as a consumed version. Record the SHA, digest, run and any log entries. Quarantine incomplete assets and keep drafts unpublished. Never overwrite a tag or force an old run through the checks. For a timeout during final publication, check the release and verify all assets before deciding whether it succeeded. Address any public discrepancy through the security process. After review, re-enable distribution and dispatch a higher unused version from reviewed main.
