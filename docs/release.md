# Release review

**Development preview for isolated evaluation.** The public repository runs offline checks. Live deployment, provider grants and Slack delivery still need a pilot.

## Capability inventory

| Area | Included | Verification required before production use |
| --- | --- | --- |
| Slack, console, API | Modal, catalog, roles, requests, approval, denial and audit | Workspace installation, browser sign-in and independent approver |
| Identity | JumpCloud, configurable OIDC broker, OAuth, directory and SCIM handlers | Provider interoperability, provisioning and failure recovery |
| AWS and GovCloud | Identity Center adapter and partition-specific controls | Permission sets, partition separation and end-to-end expiry |
| Tencent and Alibaba Cloud | CAM and Cloud SSO adapters | Account sync, grants and provider-side removal |
| GCP and OCI | Optional isolated executors, drift and cleanup | Federation, tenancy configuration, disable intake during active leases |
| GitHub JIT | Experimental authority, broker, sync, grant, revoke and reconciliation | Shared deployment and privilege review, pilot, rollback |
| Agents and sandbox | API keys, temporary credentials, confirmation and lease workers | Scope ceilings, identity binding and deprovisioning |
| Operations | Terraform, Lambda image, hook, queues, alarms and scheduler | Fresh account install, backup, rollback and teardown |

All live integrations in this edition are experimental. The export deliberately leaves behind private state, deployment values, organization workflows, account seeds, one-off migrations, operator drills, original artwork and fonts. Public tests replace private deployment contracts with checks for opt-in configuration and read-only CI. References in inherited comments to private operations documents or build targets are historical context. Follow [the public setup guide](setup.md).

## Release checks

- Run the read-only [CI workflow](../.github/workflows/checks.yml) on a clean checkout. Review failures and skipped tests before tagging.
- Scan the exact release tree, reachable Git history and built assets with Gitleaks. Inspect ignored files and third-party notices. Never upload a working directory containing local state or credentials.
- Enable private vulnerability reporting. Protect main and require the `verify` check before merging changes.
- Before production use, rehearse installation, administrator recovery, provider-specific revocation, rollback and teardown in a dedicated pilot.

## Bootstrap manual releases

These workflows are opt-in and untested against a live deployment. Use an isolated pilot first.

1. Follow [setup](setup.md) to bootstrap versioned private S3 state, DynamoDB locking, ECR and DNS. Back up bootstrap state independently. Complete the initial reviewed installation with intake off. Confirm the account, lock, backend key, live aliases and CodeDeploy alarms. Keep optional vendor roots in separate states. The workflows operate only on the platform root.
2. Protect main, require reviewed changes and the offline checks, and restrict workflow edits. Create four protected GitHub environments named `production`, `github-jit-production`, `rollback-production` and `emergency-production`. Restrict each to main with independent required reviewers and no self-approval or administrator bypass. A branch restriction in the environment is essential because the environment OIDC subject does not contain the branch.
3. Provision separate short-lived AWS roles in your operator Terraform stack. Require audience `sts.amazonaws.com` and an exact subject `repo:OWNER/REPOSITORY:environment:ENVIRONMENT` per role. Keep the optional plan role separate. Allow two-hour sessions for the apply roles. Scope state access to the platform key, encryption key and lock table. The production role needs reviewed stack operations and CodeDeploy promotion. The worker role needs refresh reads, state and locking, and code updates limited to the eight GitHub functions. Deny it IAM mutations and shared deployment access. Recovery roles need targeted alias reads and CodeDeploy creation and polling. Rollback also needs readiness invocation. Emergency needs read-only state access. Neither recovery role should apply infrastructure.
4. In each environment set `RELEASE_ROLE_ARN` and `RELEASE_ACCOUNT_ID`. Set `RELEASE_PROJECT` and `RELEASE_MAIN` in both recovery environments to the deployed project and main function names. Store the [backend HCL](../examples/backend.hcl.example) as the environment secret `RELEASE_BACKEND_HCL` everywhere except rollback. Never include credentials. In both apply environments store reviewed Terraform inputs as `RELEASE_TFVARS_JSON` in tfvars JSON format. Omit local profiles, credentials and custom console paths. Keep both copies synchronized with the active deployment, including `image_digest`, `release_commit` and any `github_jit_image_digest`.
5. Set the repository variable `PLATFORM_RELEASE_ENABLED` to `true` only after verifying all protections. Leave `JIT_WORKER_RELEASE_ENABLED` and `BREAK_GLASS_ENABLED` unset until explicitly authorized. Never put release credentials into the checks workflow.

## Approve and release

Build the Linux amd64 image using the [artifact instructions](setup.md#build-and-deploy) with the exact reviewed main SHA as GIT_SHA. Verify scan results, source provenance and the immutable ECR digest with a second operator. Keep the previous digest available. The runner builds the console from the checked-out commit and Terraform packages the hook. No workflow pushes an image.

Before approval, review a private speculative plan with the same source, backend, inputs and compiled web assets. Verify the account, main SHA, digest and scope against the dispatch. Reviewers approve **before** the job obtains credentials. The runner creates a fresh saved plan, checks its JSON with `scripts/plan_policy.py` and applies that same file. Plans and logs stay private on the ephemeral runner. Reproduce policy failures locally with `terraform show -json review.tfplan | python scripts/plan_policy.py --scope platform` from the appropriate paths. Never attach plan files or raw policy diagnostics to tickets.

- Dispatch **Terraform release** on main with scope `platform` and the lowercase `sha256:` digest. Terraform publishes versions and invokes `scripts/terraform_release.py` once through `terraform_data.promote`. Check live aliases, readiness, alarms and optional executor lanes after CodeDeploy completes. Record the successful digest and commit in both protected input sets before another release.
- For independent GitHub JIT releases, provision workers first through a reviewed platform change. The default worker image follows the shared digest. Pin the current worker digest explicitly in both input sets before changing the platform image. Enable `JIT_WORKER_RELEASE_ENABLED`, select `github-jit` and supply the approved worker digest. Retain the deployed platform SHA and digest. The full plan must contain only in-place worker image updates and their digest output. Changes to the console, IAM, queues, flags or shared promotion block the run. Resolve drift separately. These workers consume unqualified images immediately and have no CodeDeploy canary. Verify sync, grant, revoke and reconciliation, then record the worker pin in both input sets. To recover, repeat the worker dispatch with the previous digest. Preserve cleanup while suspending intake.

## Recover one alias

Stop further dispatches and check for active CodeDeploy operations and state locks before intervention. All workflows share one concurrency group. A pending run can be superseded. Check partial progress after timeouts.

- Dispatch **Recover a published Lambda** with `rollback`, a configured function, a retained positive integer version and an incident reference. Confirm dependencies remain compatible. Rollback verifies readiness and keeps hooks on for shared functions. GCP and OCI executors use direct readiness checks.
- Only for a broken hook, independently authorize `BREAK_GLASS_ENABLED=true` and choose `break-glass`. Supply the exact version in Terraform's current `release_versions` output. Review the selected live alias and test the publication independently. This skips hooks for one shift and cannot select an arbitrary older version. Disable the switch immediately afterward.
- Verify traffic, alarms and cleanup, record the outcome, repair the cause and reconcile the next reviewed Terraform release. Alias recovery leaves published versions and durable configuration intact. Never restore production state to move an alias.
