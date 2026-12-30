# Release review

**Development preview for isolated evaluation.** The public repository runs offline checks. Live deployment, provider grants and Slack delivery still need a pilot.

## Capability inventory

| Area | Included | Verification required before production use |
| --- | --- | --- |
| Slack, console, API | Modal, catalog, roles, requests, approval, denial and audit | Workspace installation, browser sign-in and independent approver |
| Identity | JumpCloud, configurable OIDC broker, OAuth, directory and SCIM handlers | Provider interoperability, provisioning and failure recovery |
| AWS and GovCloud | Identity Center adapter and partition-specific controls | Permission sets, partition separation and end-to-end expiry |
| Tencent and Alibaba Cloud | CAM and Cloud SSO adapters | Account sync, grants and provider-side removal |
| GCP, OCI and Azure | Optional isolated executors, drift and cleanup | Federation, tenancy configuration, disable intake during active leases |
| GitHub JIT | Experimental authority, broker, sync, grant, revoke and reconciliation | Shared deployment and privilege review, pilot, rollback |
| Agents and sandbox | API keys, temporary credentials, confirmation and lease workers | Scope ceilings, identity binding and deprovisioning |
| Operations | Terraform, Lambda image, hook, queues, alarms and scheduler | Fresh account install, backup, rollback and teardown |

All live integrations in this edition are experimental. The export deliberately leaves behind private state, deployment values, organization workflows, account seeds, one-off migrations, operator drills, original artwork and fonts. Public tests replace private deployment contracts with checks for opt-in configuration and read-only CI. References in inherited comments to private operations documents or build targets are historical context. Follow [the public setup guide](setup.md).

Use [the upgrade runbook](runbooks/upgrades.md) to prepare release notes from reviewed history, verify capacity and state backup evidence, and compare the promoted fleet with Terraform outputs. Keep the signed review and recovery record private.

## Release checks

- Run the read-only [CI workflow](../.github/workflows/checks.yml) on a clean checkout. Review failures and skipped tests before tagging.
- Scan the exact release tree, reachable Git history and built assets with Gitleaks. Inspect ignored files and third-party notices. Never upload a working directory containing local state or credentials.
- Enable private vulnerability reporting. Protect main and require the `verify` check before merging changes.
- Before production use, rehearse installation, administrator recovery, provider-specific revocation, rollback and teardown in a dedicated pilot.

## Stable publication pilot

Stable publication remains blocked pending an authorized live pilot. Keep preview evaluation and private deployment separate from **Public distribution**. For each proposed stable version, identify the exact protected main commit and arrange an independent review. Keep the report in restricted storage outside the checkout. Record the repository, version, SHA, pilot scope, dates, operators, reviewers, observed outcomes and private references to supporting audit events.

1. Confirm main protection and successful Offline checks for the exact push. Complete the security review above, including workflow permissions and findings. Stop on unresolved findings, failures or skipped pilot cases.
2. Follow [setup](setup.md) in a fresh isolated account with dedicated test identities and a separate Slack workspace. Confirm OIDC login and rejection of unauthorized identities. Exercise SCIM provisioning and deprovisioning, then verify access disappears. Test Slack request delivery, independent approval, denial and audit history.
3. For each of AWS, AWS GovCloud, Tencent, Alibaba Cloud, GCP, OCI, Azure (azure-primary, azure-dev and azure-research), GitHub repositories and GitHub teams, grant minimal test access and observe natural expiry. Grant again and revoke early. Verify effective access and subsequent removal directly at each provider, including partition and account boundaries. Reconcile the audit trail and check for residual access.
4. Rehearse administrator recovery and rollback to the retained version. Verify readiness, alarms and outstanding lease cleanup. Tear down the isolated installation and confirm grants, credentials and test resources are gone. Retain the private report and have a second operator verify it.

Use the [distribution runbook](runbooks/distribution.md#private-production-evidence) to supply the reviewed attestation. Offline tests and synthetic records alone cannot establish pilot success.

## Bootstrap manual releases

These workflows are opt-in and untested against a live deployment. Use an isolated pilot first.

The [GitHub Terraform root](../infrastructure/github/README.md#adopt-release-environments) can protect the four environments below plus `image-publication` with `manage_release_environments = true` (default false). Import existing environments and their exact main policies before applying. Verify all five alongside `distribution` and keep publication and release flags off during adoption. A sole reviewer cannot approve their own run, even with `solo_maintainer = true`. Arrange independent review before relying on rollback or emergency access.

1. Follow [setup](setup.md) to bootstrap versioned private S3 state, DynamoDB locking, ECR and DNS. Back up bootstrap state independently. Complete the initial reviewed installation with intake off. Confirm the account, lock, backend key, live aliases and CodeDeploy alarms. Keep optional vendor roots in separate states. The workflows operate only on the platform root.
2. Protect main, require reviewed changes and the offline checks, and restrict workflow edits. Create four protected GitHub environments named `production`, `github-jit-production`, `rollback-production` and `emergency-production`. Restrict each to main with independent required reviewers and no self-approval or administrator bypass. A branch restriction in the environment is essential because the environment OIDC subject does not contain the branch.
3. Provision separate short-lived AWS roles in your operator Terraform stack. Require audience `sts.amazonaws.com` and an exact subject `repo:OWNER/REPOSITORY:environment:ENVIRONMENT` per role. Keep the optional plan role separate. These roles need the account's GitHub OIDC provider, and an account holds only one. If you also enable the plan role, set `github_actions.oidc_provider_arn` to the existing provider so this stack does not try to create it. If this stack already created the provider for the plan role, reuse it for these roles and leave the input unset; the provider is removed if `github_actions` is removed. Allow two-hour sessions for the apply roles. Scope state access to the platform key, encryption key and lock table. The production role needs reviewed stack operations and CodeDeploy promotion. The worker role needs refresh reads, state and locking, and code updates limited to the reviewed GitHub functions including team workers and brokers. Deny it IAM mutations and shared deployment access. Recovery roles need targeted alias reads and CodeDeploy creation and polling. Rollback also needs readiness invocation. Emergency needs read-only state access. Neither recovery role should apply infrastructure.
4. In each environment set `RELEASE_ROLE_ARN` and `RELEASE_ACCOUNT_ID`. Set `RELEASE_PROJECT` and `RELEASE_MAIN` in both recovery environments to the deployed project and main function names. Store the [backend HCL](../examples/backend.hcl.example) as the environment secret `RELEASE_BACKEND_HCL` everywhere except rollback. Never include credentials. In both apply environments store reviewed Terraform inputs as `RELEASE_TFVARS_JSON` in tfvars JSON format. Omit local profiles, credentials and custom console paths. Keep both copies synchronized with the active deployment, including `image_digest`, `release_commit` and any `github_jit_image_digest`.
5. Set the repository variable `PLATFORM_RELEASE_ENABLED` to `true` only after verifying all protections. Leave `JIT_WORKER_RELEASE_ENABLED` and `BREAK_GLASS_ENABLED` unset until explicitly authorized. Never put release credentials into the checks workflow.

## Approve and release

Build the Linux amd64 image using the [artifact instructions](setup.md#build-and-deploy) with the exact reviewed main SHA as GIT_SHA. Verify scan results, source provenance and the immutable ECR digest with a second operator. Keep the previous digest available. The runner builds the console from the checked-out commit and Terraform packages the hook. The release workflow does not push an image. The separate manual [image workflow](../.github/workflows/image.yml) requires protected main, the protected `image-publication` environment and `IMAGE_PUBLISH_ENABLED` set to `true`.

Complete the [required capacity checks](#required-capacity-checks) before approval and after promotion. Before approval, review a private speculative plan with the same source, backend, inputs and compiled web assets. Verify the account, main SHA, digest and scope against the dispatch. Reviewers approve **before** the job obtains credentials. The runner creates a fresh saved plan, checks its JSON with `scripts/plan_policy.py` and applies that same file. Plans and logs stay private on the ephemeral runner. Reproduce policy failures locally with `terraform show -json review.tfplan | python scripts/plan_policy.py --scope platform` from the appropriate paths. Never attach plan files or raw policy diagnostics to tickets.

- Dispatch **Terraform release** on main with scope `platform` and the lowercase `sha256:` digest. Terraform publishes versions and invokes `scripts/terraform_release.py` once through `terraform_data.promote`. Check live aliases, readiness, alarms and optional executor lanes after CodeDeploy completes. Record the successful digest and commit in both protected input sets before another release.
- For independent GitHub JIT releases, provision workers first through a reviewed platform change. The default worker image follows the shared digest. Pin the current worker digest explicitly in both input sets before changing the platform image. Enable `JIT_WORKER_RELEASE_ENABLED`, select `github-jit` and supply the approved worker digest. Retain the deployed platform SHA and digest. The full plan must contain only in-place worker image updates and their digest output. Changes to the console, IAM, queues, flags or shared promotion block the run. Resolve drift separately. These workers consume unqualified images immediately and have no CodeDeploy canary. Verify sync, grant, revoke and reconciliation, then record the worker pin in both input sets. To recover, repeat the worker dispatch with the previous digest. Preserve cleanup while suspending intake.

## Recover one alias

Stop further dispatches and check for active CodeDeploy operations and state locks before intervention. All workflows share one concurrency group. A pending run can be superseded. Check partial progress after timeouts.

- Dispatch **Recover a published Lambda** with `rollback`, a configured function, a retained positive integer version and an incident reference. Confirm dependencies remain compatible. Rollback verifies readiness and keeps hooks on for shared functions. GCP, OCI and Azure executors use direct readiness checks.
- Only for a broken hook, independently authorize `BREAK_GLASS_ENABLED=true` and choose `break-glass`. Supply the exact version in Terraform's current `release_versions` output. Review the selected live alias and test the publication independently. This skips hooks for one shift and cannot select an arbitrary older version. Disable the switch immediately afterward.
- Verify traffic, alarms and cleanup, record the outcome, repair the cause and reconcile the next reviewed Terraform release. Alias recovery leaves published versions and durable configuration intact. Never restore production state to move an alias.

## Required capacity checks

Terraform sets `skip_destroy = true` on version-level provisioned concurrency for main, API and Slack boundary. Old allocations keep consuming capacity and incurring charges. The daily deploy-hook reconciliation reports anomalies only. Assign an operator and a second reviewer to complete both checks for every platform promotion.

Use an initialized production backend with read-only state access and short-lived operator credentials. Grant `lambda:GetAccountSettings`, `lambda:GetFunctionConcurrency`, `lambda:ListProvisionedConcurrencyConfigs`, `lambda:ListAliases`, `lambda:ListVersionsByFunction`, `codedeploy:ListDeployments` and `codedeploy:GetDeployment`. Scope reads to the deployment where supported. Only the approved cleanup session needs `lambda:DeleteProvisionedConcurrencyConfig` on the three functions. Withhold `lambda:DeleteFunction` and alias-write permissions.

### Before approval

In Bash with AWS CLI and jq, set `PROJECT` and `MAIN` to the deployed project and main function names. Verify the account against the approved change. Keep pagination enabled.

```bash
set -euo pipefail
export AWS_REGION=us-east-1 AWS_PAGER=""
aws sts get-caller-identity
aws lambda get-account-settings --query AccountLimit
aws deploy list-deployments --application-name "$PROJECT-releases" \
  --include-only-statuses Created Queued InProgress Ready Baking --output json |
  jq -e '.deployments == []'
for fn in "${MAIN:?}" "${PROJECT:?}-api" "$PROJECT-slack-boundary"; do
  echo "$fn"
  aws lambda get-function-concurrency --function-name "$fn"
  aws lambda list-provisioned-concurrency-configs --function-name "$fn" --output json |
    jq '.ProvisionedConcurrencyConfigs | {configs: ., requested: (map(.RequestedProvisionedConcurrentExecutions) | add // 0)}'
  aws lambda list-aliases --function-name "$fn" --output json
done
```

Count **all** existing requests, including abandoned releases. Add the incoming allocation for every version being published. For main and API keep the respective totals below their reserved limits (50 and 35 by default). Use the planned inputs, which default to 2 and 5. Slack boundary requests 5 from the regional unreserved pool. Check regional Lambda usage and other outstanding unreserved allocations with the account owner. Preserve at least 100 unreserved executions plus operating headroom after the new allocation. Stop if capacity is uncertain, any configuration is pending or failed, routing is weighted or a deployment is active. Reconcile prior releases first. Never remove serving capacity to make a plan fit.

### After successful promotion

Freeze new dispatches, manual alias changes and Terraform applies through verification. Confirm the workflow succeeded and all affected deployment IDs report `Succeeded` using `aws deploy get-deployment --deployment-id "$ID" --query deploymentInfo.status`. Stop on partial promotion, rollback, failed readiness or alarms. Keep all capacity for investigation if Terraform and live disagree.

For each of the three functions, set `FN` to its exact name. Save the version inventory in the private change record. Repeat the following checks immediately before **each** deletion. Set `OLD` to a single reviewed superseded numeric qualifier from the inventory above. Exclude any version needed by direct callers or a warm rollback plan. Confirm the live allocation is READY at the planned size.

```bash
case "${FN:?}" in "$MAIN"|"$PROJECT-api"|"$PROJECT-slack-boundary") ;; *) exit 1 ;; esac
[[ ${OLD:?} =~ ^[1-9][0-9]*$ ]]
published=$(terraform -chdir=infrastructure/terraform output -json release_versions |
  jq -er --arg fn "$FN" '.[$fn] | select(test("^[1-9][0-9]*$"))')
[[ "$OLD" != "$published" ]]
versions() {
  aws lambda list-versions-by-function --function-name "$FN" --output json |
    jq -cer '[.Versions[].Version] | sort'
}
before=$(versions)
echo "$before"
aws lambda list-provisioned-concurrency-configs --function-name "$FN" --output json |
  jq -e --arg v "$published" --arg old "$OLD" '
    .ProvisionedConcurrencyConfigs |
    (all(.[]; .Status == "READY")) and
    (any(.[]; .FunctionArn | endswith(":" + $v))) and
    (any(.[]; .FunctionArn | endswith(":" + $old)))'
aws deploy list-deployments --application-name "$PROJECT-releases" \
  --include-only-statuses Created Queued InProgress Ready Baking --output json |
  jq -e '.deployments == []'
aws lambda list-aliases --function-name "$FN" --output json |
  jq -e --arg v "$published" --arg old "$OLD" '
    .Aliases |
    (any(.[]; .Name == "live" and .FunctionVersion == $v)) and
    (all(.[]; .FunctionVersion != $old and ((.RoutingConfig.AdditionalVersionWeights // {}) | length == 0)))'
```

Proceed only after every check succeeds and both operators confirm the account, function and stale qualifier. Delete **only the obsolete concurrency configuration**. Do not use `scripts/release.py cleanup`, which also prunes published versions.

```bash
aws lambda delete-provisioned-concurrency-config --function-name "$FN" --qualifier "$OLD"
after=$(versions)
[[ "$before" == "$after" ]]
aws lambda list-provisioned-concurrency-configs --function-name "$FN" --output json
aws lambda list-aliases --function-name "$FN" --output json
```

Verify the stale allocation disappears, the live version remains READY and unweighted, and the full version inventory is unchanged. Preserve every published version under this procedure. Record outstanding exceptions and review the next daily reconciliation alarm before closing the change.

## Offline CI evidence

Review all four deterministic pytest shards and the aggregate checks on the same commit. Check the native runner results, import-cycle tests, web checks and Terraform validation. Inspect the Lambda image import smoke check before authorizing image publication. An offline pass supplies no live grant or pilot evidence.
