# Release readiness

1. Enable Dependabot vulnerability alerts. Use the standalone GitHub provider resource with the existing verified repository data source. Keep the weekly version-update schedule unchanged. Require only a create for the named alerts resource. Check for existing alerts management before adoption. Apply the reviewed resource with the existing local state. Confirm GitHub returns HTTP 204 for the setting, then report alert counts separately.

2. Maintain compatible Python and TypeScript dependencies. Keep the build compiler separate from the JavaScript API required by lint. Use the actual dependency resolver and installed package metadata to verify the supported Python combination. Verify the deployed Python runtime as well as 3.11. Run the browser suite with one worker and check the bundle limit. Record remaining upstream limits explicitly.

3. Protect GitHub release environments. Reuse distribution protection and the current branch rule. Give each of the other five workflow environments its own exact main deployment policy with independent approval and no administrator bypass. Use approved reviewer IDs only. Inspect and save a plan against the existing state. Verify no unrelated changes or replacements, apply only the approved GitHub controls, and read back all branch policies, reviewer restrictions, branch protection and disabled publishing flags. No cloud or secret changes.

5. Prepare and verify a release candidate. Use a clean committed source export, the existing Linux amd64 image builder, Trivy gate and SPDX format. Isolate outputs from Git and keep source provenance distinct from any future stable tag. Run the local build against the reviewed source. Recheck checksums, verify the synthetic evidence template fails and confirm no tag, registry push or deployment occurred. A stable release requires the approved main SHA, real pilot attestation and protected environment approval. Keep it blocked without those prerequisites.

Preserve the existing main branch settings and Terraform state. Do not perform a live pilot, grant access, upload secrets, or use synthetic data for release authorization.
