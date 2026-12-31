# Platform upgrades and recovery

## Establish a baseline

Start with [setup](../setup.md) in an isolated account. Create separate locked state per root, bootstrap the image repository and permanent reservations, review the initial plan and install with intake off. Verify identity, Slack, administrator recovery, policy projections and the first pilot. Configure the [protected environments](../release.md#bootstrap-manual-releases). Keep durable configuration in Terraform. Keep credentials, state, records and samples outside the checkout in restricted storage.

Use Bash at the repository root with the project virtual environment active. Run the [provider drills](validation.md) and `make upgrade-check PYTHON=python` offline. Tests include synthetic smoke and restored-table fixtures. For approved reads follow the [operations guide](operations.md) for session, table names, health permissions and project overrides. Export both `JIT_RELEASE_PROJECT` and `JIT_RELEASE_MAIN` for custom names. Set `EXPECTED_ACCOUNT` and `EXPECTED_REGION` from independent change records. The platform workflow uses us-east-1. Verify the SDK profile and region match. Add STS caller identity, Lambda GetAlias and GetFunction on the selected fleet and readiness invocation on its live aliases. Allow GetFunctionConfiguration on the project's GitHub authority even if absent. Never log Lambda configuration or GetFunction responses.

## Dependency upgrade checks

The platform and bootstrap roots now use AWS provider 6, the Google vendor root uses provider 8 and the Alibaba vendor root uses provider 2. The platform also updates the Random provider patch release. The OCI vendor root moves from provider 7 to 10.1.0 (#24). Its lock covers Linux amd64 and macOS arm64. Review the changes in OCI 8, 9 and 10 before planning, especially the Identity Domains group resources. Back up each affected state before upgrading and retain the previous checkout and lock files. For each root, review the provider migration guides for every major version skipped, initialize using the committed lock with `terraform init -lockfile=readonly` and review a private plan against the intended account. Stop on unexpected replacements, deletions or changes to access policies. AWS 6 deprecates some DynamoDB key arguments. Review any table migration separately. The offline tests cannot predict the diff against existing state.

Before any apply, you can return to the previous checkout and run `terraform init -lockfile=readonly` again. After a state change, check provider schema compatibility and follow the recovery procedure before considering any downgrade. Keep a known-good Lambda digest and verify a Python 3.15 pilot including Slack requests and provider revocation before moving traffic.

### Python and web dependencies

The Python refresh (#25 and #27) updates boto3, the Alibaba Cloud SDKs, FastAPI, MCP and development tools, and raises the certifi floor to 2026.11.20. Install both requirements files together in a fresh environment and run `uv pip check` and the Python suite. Check the runtime image separately.

**Blocked upgrade (#26)**. Keep cryptography 50.0.2 while alibabacloud-tea-openapi 0.4.10 requires cryptography below 51. Revisit 51.0.1 once the SDK permits it. Check for newer compatible patches and security advisories on every refresh. Resolve both requirements files together on Python 3.11 and 3.15. Run `python -m pip check` and `python -m pytest -q tests/terraform/test_toolchain_pinned.py` in each environment to verify the pin against the installed SDK’s active requirements.

The web refresh (#28–#32) updates the UI dependencies, Tailwind, Testing Library, jest-dom, jsdom and Vite. Run `npm ci --strict-peer-deps`, `npm audit`, `npm run lint`, `npm run build` and `npm run test:run -- --maxWorkers=1` from `web/` before the browser checks.

The web root runs TypeScript 7.1.2 with `tsc -b` (#31). The private `lint` workspace uses TypeScript 5.9.3 because typescript-eslint 8.79.0 requires the JavaScript API below 6.1. Keep one lockfile in `web/`. When updating lint dependencies, use `npm install --workspace lint --install-strategy=nested --strict-peer-deps` from `web/`. Check `npm ls typescript` to confirm the parser, plugin and `ts-api-utils` all resolve 5.9.3. The latter declares a broad peer range and can load the wrong API if hoisted. Remove the workspace once the full lint stack supports TypeScript 7 and the strict install, lint and build pass together.

### Check the runtime and infrastructure tools

On a Linux x86-64 runner with Docker, build and scan the same image locally before publishing it.

```bash
sha=$(git rev-parse HEAD)
docker build --platform linux/amd64 --provenance=false --build-arg GIT_SHA="$sha" -t "lambda:sha-$sha" .
python3 -m scripts.image_smoke run "lambda:sha-$sha"
bash scripts/scan-runtime.sh "lambda:sha-$sha"
```

The scan reports all severities and fails on high or critical findings. The image workflow runs it before requesting AWS credentials. Review lower-severity findings as well. Repeat the scan when the base image or vulnerability database changes.

Scan the Terraform CLI, each unpacked provider and CI scanners separately with `trivy rootfs --scanners vuln --ignorefile /dev/null <directory>`. Record the platform, binary version, affected component, advisory and available fixes. A clean Lambda scan covers only the contents of that image.

## Workflow rules take effect as stored

This release applies each stored workflow's priority, time limit and requested-duration conditions. A rule that was skipped or ran in a different order before can now approve requests, or approve them for a different time. Before upgrading, review every enabled workflow: its priority, conditions and duration. Disable any you do not intend to apply. A rule whose stored duration is not a whole number from 1 to 720 approves nothing.

Grants already scheduled keep their old end time. If such a grant is retried after the upgrade and the new duration differs, its schedule is rewritten and can only end earlier.

## Prepare a release

Use a full, reviewed local checkout of main with all release tags. Reserve v-prefixed tags for stable vMAJOR.MINOR.PATCH releases. The default increments the highest patch in the latest series, starting at v0.0.1. A divergent highest tag, malformed version, empty range or shallow history blocks generation.

```sh
python -m scripts.upgrade notes
# After review, optionally specify a higher version with --version v1.2.4
python -m scripts.upgrade notes --write
git diff -- CHANGELOG.md
```

Only the second command writes the local changelog. Check subjects for sensitive text even after punctuation filtering. Edit for migration, compatibility and breaking changes. Merge through review. Tagging and publication are separate decisions. Verify the final clean main SHA, immutable image digest, scan and provenance with another reviewer per [release checks](../release.md). Retain the previous record, image, versions and rollback capacity.

## Check prerequisites

Freeze changes. Verify locks are free, review the private plan for drift and confirm a recoverable encrypted state version for each affected root. Verify backup access independently. Check PITR via `python -m scripts.operations backups`. Complete [capacity checks](../release.md#required-capacity-checks). Save a private JSON file named by `REVIEW`. Replace every sample value. List every enabled sync provider and every provisioned lane, including idle lanes. Include each active Azure slot in providers and the shared `azure` lane once when provisioned. Include github whenever workers are enabled, even when intake is paused. Use an empty lane list when none are provisioned. For a staged installation with no active providers or GitHub workers, explicitly set `"providers": []` and still list every provisioned idle lane. Live smoke rejects an empty list when any provider is deployed as enabled.

```json
{
  "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "state_backup": "verified-state-version",
  "reviewed": true,
  "capacity_ok": true,
  "capacity": {"main": [50, 2, 2], "api": [60, 5, 5], "unreserved_after": 150},
  "providers": ["aws", "aws-gov", "tencent", "alicloud", "gcp", "oci", "azure-primary", "azure-dev", "azure-research", "github"],
  "lanes": ["gcp", "oci", "azure"]
}
```

Each triple holds the reservation, total outstanding allocation and incoming allocation. Include Slack boundary and concurrent demand when calculating regional unreserved executions remaining. Require more than 100 and sufficient operating headroom. Record the state version ID and sign off both booleans only after independent verification. Preflight checks local evidence and arithmetic. Compare against Terraform inputs independently. Preflight cannot authenticate attestations. Live smoke checks provider coverage against the deployed settings. Halt on unknowns.

```sh
set -euo pipefail
umask 077
python -m scripts.upgrade preflight "$REVIEW"
```

Before change, run live smoke below with the last successful record to rule out existing drift. Follow [Approve and release](../release.md#approve-and-release). Dispatch [Terraform release](../../.github/workflows/release.yml) manually on protected main with platform scope and the reviewed digest. Reject a changed SHA or scope before environment approval. Wait for the saved-plan apply and all CodeDeploy operations to succeed. Keep GitHub worker changes separate under the documented worker approval and rollback procedure.

## Existing-assignment check

Releases that refuse a request for an already assigned role need the following before and during the upgrade.

* Add the provider permissions first: `sso:ListAccountAssignments` on the AWS and GovCloud organization roles, `organization:ListRoleAssignments` and `organization:GetTaskStatus` on the Tencent platform identity, and `cloudsso:ListAccessAssignments` on the Alibaba platform identity. Without the list permission nothing is granted on that provider. Without `organization:GetTaskStatus` no Tencent grant or removal is confirmed.
* If you apply the [Tencent vendor root](../../infrastructure/vendors/tencent/main.tf), add the `trusted_owner_uin` input, the UIN of the main account that owns `trusted_uin`, before its next plan. See [setup](../setup.md).
* Update the grant worker before the main and API functions. The promotion in [scripts/release.py](../../scripts/release.py) shifts the grant worker first and starts the others only after it succeeds. When shifting aliases by hand or with `--only`, keep that order, and roll back in the reverse order: main and API before the grant worker. An older worker grants without the check, and an expiry can then leave that grant in place.

## Verify or recover

With dispatches frozen, verify the workflow SHA and digest against the record. From the approved initialized backend capture just the version map. Confirm every published number against the promotion record before smoke.

```sh
terraform -chdir=infrastructure/terraform output -json release_versions > "$REVIEW.versions"
jq --slurpfile v "$REVIEW.versions" '.versions = $v[0]' "$REVIEW" > "$REVIEW.deployed"
python -m scripts.upgrade smoke "$REVIEW.deployed" --live \
  --account "$EXPECTED_ACCOUNT" --region "$EXPECTED_REGION"
```

Smoke requires all six shared functions and selected lanes, unweighted live aliases at the expected versions, matching resolved image digests, successful readiness with the reviewed SHA, fresh successful provider sync and GitHub catalog and identity for every organization plus the team publication when configured. It checks JIT_PROVIDERS and the GovCloud, GCP, OCI and Azure tenant flags on every published shared version, including lane routing from grant and revoke workers. It verifies lane flags and checks GitHub intake at the Slack boundary against the separately deployed GitHub authority. Only an explicit missing authority with intake off indicates disabled workers. A coverage mismatch, inconsistent settings or unreadable configuration stops verification. Before reading health evidence, smoke checks that AUDIT_LOG_TABLE and GITHUB_CATALOG_TABLE in the operator environment (or their defaults) match both the deployed revoke and Slack boundary versions. Resolve mismatches against Terraform before retrying. It also uses the operations integration health reads and readiness action. For offline rehearsal substitute `--fixture path.json` for all live options using the [synthetic evidence format](../../tests/test_upgrade.py). Fixture success is never deployment evidence.

* On success inspect alarms, queue age, failed cleanup, current switch status, Slack delivery, SCIM, directory refresh, agents and sandbox health per [operations](operations.md). Use [targeted validation](validation.md) as approved. Sync freshness alone cannot establish successful grant or removal. Record UTC times, workflow and deployment references, approvals, verification and rollback decision. Update protected release inputs and obtain approval before reopening intake.
* On any failure hold intake, preserve revocations, stop dispatches and inspect locks and partial promotion. For compatible code regressions follow [protected alias rollback](../release.md#recover-one-alias) per affected function. Verify the retained fleet against the prior deployed record. Mixed versions need individual checks and remain on hold through reconciliation. For incompatible schema or infrastructure changes prepare a reviewed forward fix. Never rewind state or replay grants. Repeat smoke and capacity checks before resuming.
* During maintenance monitor scheduled sync, stale credentials, backups and retention. Review old allocations with another operator before [capacity cleanup](../release.md#after-successful-promotion). Repeat recovery drills after schema changes.

## Rehearse isolated recovery

Follow [backup and isolated recovery](operations.md#backup-and-isolated-recovery) to select an in-window UTC second, isolate a new recovery-prefixed table, review the generated command and obtain approval before restoring. Wait for completion. Grant DescribeTable on source and copy and GetItem only on the copy. Set `KEY_FILE` to a private DynamoDB JSON key known to exist at that time, for example `{"request_id":{"S":"synthetic"}}` for access requests.

```sh
python -m scripts.upgrade restore access_requests "$TARGET" "$RESTORE_AT" "$KEY_FILE" \
  --live --account "$EXPECTED_ACCOUNT" --region "$EXPECTED_REGION"
```

The check verifies local ARNs, exact source and restore time, completion, active table and indexes, key definitions and projections against today's source, then reads only the projected key. Historical schema differences require investigation. Repeat across samples and related tables. Check counts, encryption, isolation, expiry and deprovision markers independently. Reconcile [image reservations](../setup.md#existing-publisher-migration) before any publisher recovery. Record recovery time and data gap. Quarantine discrepancies. Never route production to the copy. After retention and cleanup approval recheck the copy ARN, delete only the isolated table through the approved recovery process and verify absence. Remove temporary access and private samples per retention policy.

## GitHub installation migration

Pause intake and new grants, coordinate a deployment freeze and preserve cleanup. Inventory the primary installation and every active entitlement. Back up encrypted Terraform state and the policy authority table, verify recovery and record the state version privately. Replace legacy inputs with [the organization list](../wiki/Providers.md#github-repository-and-team-access), keeping the existing installation first. Compare IDs and secret references to the reviewed installation.

Review a full plan and the exact state addresses with a second operator. The two obsolete singleton bindings have `prevent_destroy`. A blocked removal is expected when they are present. Keep both original AWS records and all unrelated state. Never remove the lifecycle guard or destroy the table items. Skip this procedure for new installations. If the addresses or planned changes differ, stop and reconcile them.

In the verified platform workspace preview only those obsolete bindings.

```sh
terraform state rm -dry-run \
  'aws_dynamodb_table_item.initial_authority["github_installation"]' \
  'aws_dynamodb_table_item.initial_provenance["github_installation"]'
```

After explicit change approval, with state locking and an audit record of the reviewer, operator, backup and exact addresses, forget only the confirmed obsolete bindings before per-organization seeding.

```sh
terraform state rm \
  'aws_dynamodb_table_item.initial_authority["github_installation"]' \
  'aws_dynamodb_table_item.initial_provenance["github_installation"]'
```

Verify the legacy records still exist in AWS. Generate a fresh full plan. Confirm creation of `github_installation#<organization_id>` and its provenance per organization, without replacing existing policy. If any item already exists, stop and review ownership before seeding. Apply only through the reviewed platform process. Verify authority, per-organization identity and catalog publications, team freshness when configured and cleanup before restoring intake. If verification fails, keep intake closed and reconcile current state and retained records before rollback.

## GitHub repository IDs in approval settings

`risk_approvals.accounts` takes a GitHub repository's numeric ID. Earlier releases accepted node IDs there; a node ID (`R_...`, or the older form starting `MDEwOlJlcG9zaXRvcnk`) now fails the plan. Before upgrading, replace each one with the numeric ID, which `gh api repos/OWNER/REPOSITORY --jq .id` prints.

## GitHub team name rules

Earlier releases also blocked some teams by name, with no setting. Name rules are now inputs and empty by default, so after upgrading only `github_blocked_team_ids`, secret teams and enterprise teams (and their child teams) are blocked. To keep the earlier behaviour, set these before applying the upgrade:

```hcl
github_blocked_team_name_prefixes  = ["team-"]
github_blocked_team_reserved_names = ["gh-admins", "managed teams"]
github_blocked_team_slugs          = ["gh-admins", "managed-teams"]
```

Then run a team sync and check the `github_jit.sync.team_blocked` log lines against the teams you expect to be blocked.
