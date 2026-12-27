# Public distribution

This workflow publishes a source ZIP and a signed Linux amd64 Lambda image. Private ECR promotion, deployment and AWS credentials stay separate.

## Enable after review

1. Protect `main` with required reviews, a successful Offline checks workflow and restricted pushes. Review changes to the workflow, distribution scripts, Dockerfile and dependencies. Restrict creation and changes of `v*` tags to the release process. Allow the workflow to create release tags.
2. Create the **distribution** environment in advance. Limit deployments to `main`, require independent reviewers and disable self-approval. A missing environment can be automatically created without protection. Keep the repository variable `DISTRIBUTION_ENABLED` unset until these controls are verified, then set it to `true`.
3. Allow the repository token to read Actions runs, write releases and GHCR packages, and request GitHub OIDC tokens in the publishing job. Grant package access to this repository. Reserve `ghcr.io/<lowercase-owner>/<lowercase-repository>` for this workflow alone. GHCR tags are mutable. Serialization and a preflight lookup cannot prevent another writer from racing the push. Set package visibility to public for anonymous pulls and check it after the first push.
4. Use GitHub-hosted Ubuntu runners with access to Docker registries, Trivy databases, GitHub releases and Sigstore. Recheck official action commit IDs and Linux tool checksums on upgrades. See [Trivy releases](https://github.com/aquasecurity/trivy/releases) and [Cosign releases](https://github.com/sigstore/cosign/releases).

Keyless signing shares identity and signing metadata with public Sigstore infrastructure. Expect permanent, searchable transparency log entries, including workflow identity and artifact digests, even if a release later fails or is deleted. Never dispatch for confidential material. See [Sigstore signing](https://docs.sigstore.dev/cosign/signing/signing_with_containers/).

## Release

Wait for **Offline checks** on the exact reviewed push to main. In Actions, select **Public distribution**, choose main, enter its full 40-character SHA and a stable version such as `v1.2.3`. Start above `v0.0.0` and every previous v-tag and release, including drafts. Reserve the v-prefix for stable versions. The previous tag must be an ancestor with new commits since then.

The Lambda Python 3.11 build updates Amazon Linux packages and removes setuptools after installation to keep its vendored build dependencies out of the runtime. For local patch verification, use `docker build --pull --no-cache --platform linux/amd64 --provenance=false .` to refresh the base image and package updates. Trivy flags Amazon Linux 2 as unsupported, so a clean scan can miss vulnerabilities. Track migration to a supported base and keep the release gate enabled.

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
