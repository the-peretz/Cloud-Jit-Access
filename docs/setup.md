# Terraform installation

Start with the [offline quickstart](../README.md). Use a clean checkout and a dedicated non-production AWS account in us-east-1. Several tables and the SSM prefix are shared constants. Allow for charges including CloudFront, WAF, Lambda, queues, storage and logging. Live installation and rollback still need a pilot.

Run the commands from the repository root with Terraform 1.9+, AWS CLI, Docker, Python 3.11, uv and Node.js 22.x (22.22.2+), 24.x (24.15.0+) or 26+. Install the Python dependencies in .venv as shown in the quickstart. Review code and provider locks before supplying any credentials. Keep deployment permissions out of contributor CI.

## Guided first install

Try the [interactive walkthrough](wiki/First-install.md) with `cd web && npm run demo` after installing npm dependencies and Playwright Chromium. The demo simulates an administrator before any infrastructure exists. In a deployment, **Administration → Platform** requires an authenticated human administrator. You can prepare the initial variables directly from the Terraform examples.

1. [Create the Slack app and provision its credentials](wiki/Slack-setup.md) before the first rollout. Validate offline, [prepare state](#prepare-state) and [build the image](#build-and-deploy). Leave intake closed. [Check the Lambda concurrency limit](#check-the-lambda-concurrency-limit) before the first apply.
2. Configure [identity and Slack](#identity-and-slack) before approving rollout. Verify administrator access after the initial apply.
3. Review [vendor infrastructure](#vendor-infrastructure) and [provider onboarding](#provider-onboarding). Start with the [conservative](../infrastructure/terraform/profiles/conservative.example.json) or [recommended](../infrastructure/terraform/profiles/recommended.example.json) feature values. Recommended enables three safeguards. Both leave catalog ownership for separate review.
4. Merge the Platform draft into private Terraform variables. Preserve existing list members and map entries explicitly. The download is partial and does not load automatically. Keep secrets outside the draft. Separate provisioning from enablement for GCP, OCI and Azure even when both flags appear in the draft. Review [manual release gates](release.md) before subsequent dispatches.
5. Run the live checks below with approved operator credentials. The checklist cannot verify deployment or connectivity. Reconfirm after edits and record independent evidence outside the browser.

## Validate offline

Provider installation and npm require network access. Tests use mock AWS providers.

```sh
(cd web && npm ci && npm run build)
terraform fmt -check -recursive infrastructure
terraform -chdir=infrastructure/terraform init -backend=false -input=false
terraform -chdir=infrastructure/terraform validate
terraform -chdir=infrastructure/terraform test
```

With the virtual environment active, install jq, Bash, GNU Make, actionlint and TFLint (tested with 0.63.1). After npm installation and backend-free Terraform initialization, run `make check` for sequential offline lint, Python tests, single-worker web tests, console build and mock Terraform checks. `make tf-lint` alone checks bootstrap, platform and every vendor root using the bundled recommended Terraform rules. No plugin download is necessary. Bare `make` shows help. Run `make build` for a local amd64 Lambda image tagged `cloud-access-bot:local`. Docker may download base images and dependencies. A timeout or failure stops the target. Inspect the failed step before retrying.

## Prepare state

Check the active account with `aws sts get-caller-identity`. Use short-lived operator credentials. Set TF_VAR_aws_account_id to that account and TF_VAR_state_bucket to a globally unique private bucket name. Review every proposed change before approving. The bootstrap root uses local state initially. Secure and back up that state separately. For an existing backend, skip bootstrap and prepare backend.hcl from the [example](../examples/backend.hcl.example).

```sh
umask 077
terraform -chdir=infrastructure/bootstrap init
terraform -chdir=infrastructure/bootstrap plan
terraform -chdir=infrastructure/bootstrap apply
terraform -chdir=infrastructure/bootstrap output -raw backend > infrastructure/terraform/backend.hcl
cd infrastructure/terraform
terraform init -reconfigure -backend-config=backend.hcl
cp terraform.tfvars.example terraform.tfvars
cd ../..
```

Edit the ignored terraform.tfvars. Match the account, domains, delegated Route 53 zone, globally unique console bucket, workspace, administrator and contact information. Keep intake off. For external DNS omit route53_zone_id, target aws_acm_certificate.platform first, publish its validation records and point both names at the corresponding CloudFront distributions. Protect plans and state like credentials. They can include administrator identities, generated origin headers and StackSet external IDs. Restrict state read access and leave the optional GitHub plan role disabled unless reviewed.

## Optional first-install account inventory

In the private platform tfvars file, supply only reviewed, non-secret values. This synthetic example assumes the corresponding projects have already been verified.

```hcl
initial_accounts = [
  { cloud_provider = "aws", account_id = "111111111111", account_name = "Development" },
  { cloud_provider = "gcp", account_id = "example-demo", account_name = "Demo" },
]
provider_settings = {
  aws_region   = "\"us-east-1\""
  gcp_role_ids = "{}"
}
```

The default list is empty. Use globally unique IDs across providers. AWS and aws-gov use 12 digits, tencent and alicloud use 6 to 20 digits, gcp uses the project ID, oci uses DEFAULT or TEST, and github uses a numeric repository ID. Each entry has exactly the three fields above. Keep credentials in the designated secret stores. Terraform continuously manages the allowlisted JSON strings in `provider_settings` through runtime.tf.

On apply Terraform invokes the repository's .venv Python with boto3 using the configured aws_profile (otherwise the default credential chain) and aws_region. The operator needs STS identity verification and dynamodb:PutItem on the accounts table, including permission to return the old item on failed conditions. The caller must match aws_account_id. Each conditional insert targets the Terraform table ARN and starts with no available roles. Existing rows for that provider remain intact. A collision with another provider or an API failure stops the apply. Inspect ownership and credentials before retrying. Earlier inserts may already have succeeded.

Provider sync owns later names, roles and removals. Verify sync and remove the entries from tfvars after handoff. Removing or replacing a Terraform seed marker leaves rows alone. A new seed operation can recreate a missing row. Protect the table itself separately against destruction.

## Optional manual image publication

After creating the repository and reservation table below, operators can replace the manual Docker build, reservation and push with the **Publish Lambda image** workflow. Require reviews on protected main and on the `image-publication` environment, restrict deployment branches to main, and prevent self-approval. Set environment variables `IMAGE_ACCOUNT_ID`, `IMAGE_REPOSITORY` (the repository name only) and `IMAGE_ROLE_ARN`. Enable with repository variable `IMAGE_PUBLISH_ENABLED=true` only after review. Remove that variable to disable new runs.

Use a dedicated short-lived role with OIDC audience `sts.amazonaws.com` and exact subject `repo:OWNER/REPOSITORY:environment:image-publication`. Allow `ecr:GetAuthorizationToken` on * and only the following ECR actions on the single us-east-1 repository ARN. Grant DescribeRepositories, ListImages, DescribeImages, BatchCheckLayerAvailability, InitiateLayerUpload, UploadLayerPart, CompleteLayerUpload and PutImage. Also attach the policy from `terraform -chdir=infrastructure/terraform output -raw image_reservation_policy` to each publisher. It allows only `dynamodb:PutItem` on CloudAccess-ImageReservations for keys beginning with this repository URL and `:sha-`. Exclude reservation deletion, table administration, tag deletion, repository mutation, state access and deployment permissions.

Dispatch manually from protected main. Check the summary's SHA tag and digest against the reviewed commit and scan results before a separate [manual release](release.md). The workflow rejects mutable repositories and used tags. If a push or verification fails, inspect ECR for a partial or completed publication. A conditional reservation survives ECR lifecycle expiry, cancellation and failed pushes. Treat even an ambiguous write as consumed. Never clear a reservation or delete a tag to retry. Independently verify any existing artifact or publish a newly reviewed commit. Stop on any account, region or digest mismatch.

### Existing publisher migration

Freeze all publishing before creating the table. Reconcile current ECR tags with archived successful PutImage events, release records and publication logs, including expired tags. For each distinct historical SHA tag use the conditional reservation command below with the original repository URL and tag, without building or pushing. Have a separate read-authorized operator verify every key against the inventory. Only then enable publishers, and require the same reservation on every path. If history is incomplete, keep the repository closed to new pushes and migrate to a fresh repository namespace. Apply the same reconciliation after restoring a backup. A point-in-time restore can omit recent reservations.

After initial installation, follow [the upgrade runbook](runbooks/upgrades.md) for later promotions, health checks and recovery rehearsals.

## Check the Lambda concurrency limit

Do this before the first apply. Every installation reserves 170 concurrent executions across five functions and provisions 5 on the unreserved `<project>-slack-boundary` function, and Lambda requires at least 100 to stay unreserved, so the account limit in us-east-1 must be at least 275. Optional cloud lanes and GitHub workers reserve more. New AWS accounts often start below this.

```sh
aws lambda get-account-settings --region us-east-1 --query AccountLimit
```

If `ConcurrentExecutions` is below 1,000, request an increase to at least 1,000 for **Concurrent executions** in Service Quotas and wait for approval, which can take several days.

```sh
aws service-quotas request-service-quota-increase --region us-east-1 --service-code lambda --quota-code L-B99A9384 --desired-value 1000
```

## Build and deploy

Use a reviewed clean commit. The following targeted apply creates the empty ECR repository and permanent reservation table for the first image. Skip that apply on later releases. Authenticate Docker to ECR with your approved credential helper. Reuse an existing immutable image when its source and digest have already been verified.

```sh
set -e
export TF_VAR_release_commit="$(git rev-parse HEAD)"
terraform -chdir=infrastructure/terraform apply -target=aws_ecr_repository.app -target=aws_dynamodb_table.image_reservations
repo="$(terraform -chdir=infrastructure/terraform output -raw ecr_repository_url)"
tag="sha-$TF_VAR_release_commit"
docker build --platform linux/amd64 --provenance=false --build-arg GIT_SHA="$TF_VAR_release_commit" -t "$repo:$tag" .
test "$(aws sts get-caller-identity --region us-east-1 --query Account --output text)" = "${repo%%.*}"
item=$(jq -cn --arg key "$repo:$tag" '{image_tag:{S:$key}}')
aws dynamodb put-item --region us-east-1 --table-name CloudAccess-ImageReservations --item "$item" \
  --condition-expression 'attribute_not_exists(image_tag)'
docker push "$repo:$tag"
export TF_VAR_image_digest="$(aws ecr describe-images --region us-east-1 --repository-name "${repo#*/}" --image-ids imageTag="$tag" --query 'imageDetails[0].imageDigest' --output text)"
terraform -chdir=infrastructure/terraform plan -out=review.tfplan
```

Verify the image digest, account, IAM, DNS, table creation, retention and deletion protections with a second operator. Use **fresh tables only**. The initial policy, audit provenance and projections seed administrator IDs, no workflows, automatic approval off and a deny-by-default ruleset. Later administrator changes go through the protected application API. Stop on any unexpected recreation, missing row or state loss. Terraform can reseed missing items. Limit table writes and deployment access accordingly.

Configure secret references and external clients below before approving the rollout. The platform publishes the compiled console and production config.json. Terraform invokes .venv/bin/python via local-exec for CodeDeploy promotion. The runner needs AWS credentials for the same account. Review CodeDeploy alarms and alias versions after apply. Experimental GitHub workers share the stack and image and are outside this promotion helper. Treat anyone who can change this stack or image as a privileged operator.

```sh
terraform -chdir=infrastructure/terraform apply review.tfplan
terraform -chdir=infrastructure/terraform output -raw slack_events_url
```

## Identity and Slack

See [Identity setup](wiki/Identity-setup.md) for the optional administrator wizard. Terraform defines the initial provider and trusted issuers. Keep the original provider and its secret available for recovery.

Register a confidential upstream client with `https://<api-domain>/oauth/callback`. The public spa-console callback is `https://<site-domain>/auth/callback`. Set identity in terraform.tfvars with HTTPS endpoints and an issuer matching the upstream tokens. Use mode = "jumpcloud" for compatibility. The generic broker uses client_secret_post and RS256. Require a trustworthy email and boolean verified claim. Test legacy authentication, SCIM and deprovisioning separately.

Provision SecureStrings through a private secret manager workflow outside Terraform. The default broker_secret_path is /cloud-access-bot/jumpcloud-broker-client-secret for either mode. Follow [Slack setup](wiki/Slack-setup.md) to install the bootstrap app before deployment and update the same app with the Terraform-rendered callbacks after deployment. Confirm alert subscriptions. Test direct origin restrictions and switch api_edge_origin_verify_mode to enforce after verification. The mode applies to every web API route, including sign-in (`/oauth`), SCIM (`/scim/v2`) and the console routes. In enforce mode, identity provider, SCIM, MCP and API clients must all use `https://<api-domain>`. The Slack endpoint is separate and not affected.

Independently verify the first administrator's Slack ID and email. Compare policy projections with authority records. Test sign-in, approval and self-approval denial with separate identities. Self-approval is refused for console role holders and for anyone using a registered client (MCP or REST). Administrators in the console and API keys are not refused, so test the denial with a console role holder or a registered client. Review a short-duration rule and workflow before enabling a pilot. Review API keys, sandbox leasing and agent issuance separately.

## Vendor infrastructure

Each optional root under infrastructure/vendors uses independent state. Copy backend.hcl into the selected root and **change its key** to a unique vendor and target account path before init. Use a separate checkout or isolated Terraform data directory per target. Supply vendor credentials through the provider's credential chain and AWS backend credentials independently. Review permission ceilings before applying. For example, with the correct backend.hcl and terraform.tfvars in the Tencent root, run the following.

```sh
terraform -chdir=infrastructure/vendors/tencent init -backend-config=backend.hcl
terraform -chdir=infrastructure/vendors/tencent plan
terraform -chdir=infrastructure/vendors/tencent apply
```

- Tencent agent roles use target_account_id, a dedicated trusted_uin and trusted_owner_uin, the UIN of the main account that owns that sub-account. The role trusts `qcs::cam::uin/<trusted_owner_uin>:uin/<trusted_uin>`. Existing inputs must add trusted_owner_uin before the next plan. A role created by scripts/provision_tencent_agent_role.py keeps its old trust policy on rerun, so correct that principal in the CAM console. Alibaba roles use target_account_id, trusted_account_id and trusted_ram_user. Keep allow_account_root false. These roles support vending and require independent review from workforce SSO.
- Google requires a project with IAM, STS and service account credentials APIs enabled. After provisioning the AWS lane, supply project_id, aws_account_id and lane_role_id from gcp_lane_role_unique_id. Copy the two federation outputs to the platform inputs. Review [AWS federation](https://cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds) and test token exchange, including rejection of a different role. Grant only reviewed project or organization permissions separately.
- Oracle requires domain_endpoint per tenancy. The root creates three [identity domain groups](https://docs.oracle.com/en-us/iaas/tools/terraform-provider-oci/latest/docs/r/identity_domains_group.html). Check their SCIM IDs against group_ids. Bind reviewed policies separately. Use existing groups directly in configuration if already managed elsewhere.
- AWS organization access, GovCloud roles, Identity Center directories, external apps, permission catalogs and sandbox infrastructure can belong to existing administrators. Supply their identifiers. The platform does not create external accounts or authorize itself to administer them.

The [platform inputs](../infrastructure/terraform/variables.tf) list accepted provider_settings. Each value is JSON encoded as a Terraform string. For example, use `oci_group_ids = "{\"ReadOnly\":{\"DEFAULT\":\"example-group-id\"}}"` with a verified group ID. Use no credentials here. GitHub workers require `github_organizations` with one entry per installation. Existing installations must review the [state migration](runbooks/upgrades.md#github-installation-migration) before planning changes. Review github_max_hours before first apply.

`flag_provider_gcp` requires `gcp_excluded_folder_ids`, a list of the Google folder IDs that account sync must never list. Include the folder that holds the executor's own project. For example, `gcp_excluded_folder_ids = "[\"123456789012\"]"`. `flag_sandbox_leases` requires `sandbox_keep_permission_set_arns`; see the [sandbox settings](runbooks/aws-sandbox-isb.md#settings).

### Settings already written to the config table

Earlier releases did not accept `gcp_excluded_folder_ids`, `sandbox_keep_permission_set_arns`, `sandbox_pool_roles` or `sandbox_idle_check_mode`. A running installation that has these rows written by hand keeps working, but its next plan requires the settings above, and Terraform does not overwrite a row it did not create. Before that apply, for each row that exists:

1. Read it: `aws dynamodb get-item --table-name CloudAccess-Config --key '{"config_key":{"S":"gcp_excluded_folder_ids"}}'`.
2. Add the same value to `provider_settings`.
3. Import it, with the same variables as your plan: `terraform -chdir=infrastructure/terraform import 'aws_dynamodb_table_item.operator["gcp_excluded_folder_ids"]' 'CloudAccess-Config,gcp_excluded_folder_ids'`.

The plan then shows an in-place update to the value in `provider_settings`. Without the import the apply fails on that row. From then on Terraform owns the row, and removing the setting deletes it.

## Provider onboarding


Only configure credentials for the providers you use. The Terraform sample enables the grant and revoke worker paths. Set jit_providers to a subset of aws, tencent and alicloud. Lambda receives these IDs in JIT_PROVIDERS. Other provider switches are independent.

| Provider | Operator inputs and pilot checks |
| --- | --- |
| AWS | [Create the management account role](aws-management-account-role.md) and configure aws_org_role_arn, Identity Center account mappings and permission sets. Test role assumption and removal of a temporary assignment. |
| AWS GovCloud | Use separate partition credentials under aws-gov and partition-specific role mappings. Verify the partition before enabling flag_provider_aws_gov. |
| Tencent Cloud | Set tencent-secret-id, tencent-secret-key and tencent-zone-id under /cloud-access-bot/. Verify user sync and a temporary CAM assignment. |
| Alibaba Cloud | Set alicloud-access-key-id, alicloud-access-key-secret and alicloud-directory-id under the same prefix. Verify directory and permission mappings. |
| Google Cloud | Enable provision_gcp_lane first. Bind federation to the executor role ID. Set organization ID, WIF audience, service account, member domains, gcp_role_ids, gcp_role_limits and gcp_excluded_folder_ids. Enable flag_provider_gcp after a readiness check. |
| Oracle Cloud | Enable provision_oci_lane first. Set tenancy SecureStrings under /cloud-access-bot/oci/tenancy/ for the configured DEFAULT and TEST keys. Supply oci_group_ids, verify SCIM group removal, then enable flag_provider_oci. |
| Microsoft Azure | Follow [optional federation setup](../infrastructure/vendors/azure/README.md) and [tenant configuration](wiki/Providers.md#azure-subscriptions). Provision the shared lane first. Test consent, subscription boundaries and assignment removal before enabling each tenant. |
| AWS sandbox | Enable AWS first. Set sandbox_keep_permission_set_arns. Keep the ISB external ID private. Verify pool OU isolation, lease expiry and cleanup with the [sandbox runbook](runbooks/aws-sandbox-isb.md). |
| GitHub (experimental) | Follow the [multi-organization and team guide](wiki/Providers.md#github-repository-and-team-access). Restrict the deployment identity and review shared image changes. Review the installation and duration catalogs with scripts/seed_protected_policy.py in dry-run mode. Provision workers first, verify membership, sync, authority, broker and cleanup, then separately enable grants and intake. Never repurpose an ordinary application deploy role to update privileged workers. |

Use only synthetic identities in shared diagnostics. Check account sync, role visibility and directory matching before any grant. Verify rejection, approval, expiry, early revocation and audit for every enabled adapter. Confirm temporary access disappears at the provider and preexisting access survives. On AWS, GovCloud, Tencent and Alibaba, a request for a role the person already holds directly is refused; see [existing direct assignments](wiki/Providers.md#existing-direct-assignments) for the required list permissions. Simulated results do not establish live behavior.

### Verify the pilot

From an authorized shell with the deployed provider configuration, run `python -m scripts.platform_admin check --target "aws:$DEPLOYMENT_ACCOUNT"`. Substitute `aws-gov`, `tencent`, `alicloud`, `gcp`, `oci`, `azure-primary`, `azure-dev` or `azure-research` for AWS, or use `"github:$ORG_ID"`. Set `JIT_RELEASE_PROJECT` or `TF_VAR_project_name` to match Terraform for custom function names. The [operator script](../scripts/platform_admin.py) attempts a bounded live read. Empty or failed reads are inconclusive. Test sandbox leases separately.

Before enabling role sync, transfer ownership of both Tencent and Alibaba maps away from manual Terraform settings. After approval, use **Sync now** or `python -m scripts.platform_admin sync --target "$REVOKE_FUNCTION_ARN" --confirm` with the unqualified us-east-1 revoke function ARN. This queues writes across enabled providers. Verify the results before retrying. Review GitHub publication independently.

Run `python -m scripts.operations health` and `python -m scripts.operations backups` per the [operations runbook](runbooks/operations.md). Investigate unknown or stale results. Rehearse a restore to an isolated new table. Verify approval separation, revocation and retention before widening intake.

## Recovery and removal

See [release recovery](release.md#recover-one-alias) for protected rollback and emergency promotion. Use the [operations runbook](runbooks/operations.md) for targeted switches, backup inventory and isolated restore planning.

Disable new intake first. Keep workers, provider credentials, expiry schedules and queues available. For GitHub retain the worker flag, and for GCP, OCI and Azure retain the provisioning toggles. Inspect failed operations, dead-letter queues and audit events. Reconcile with provider state before retrying uncertain grants. Roll back to a previously reviewed image digest and compatible configuration if necessary. Check expiry again.

Before teardown, drain requests and outstanding grants, verify removals with each provider and preserve required audit records. Review a destroy plan separately. Protected resources including the GCP role may block removal by design. Retire federation and integrations before removing those protections. Revoke credentials, uninstall the Slack app and retire DNS, artifacts and state according to retention requirements.

## Release inputs

Before installing from a release, [verify signed artifacts](wiki/Distribution.md).
The optional [GitHub administration root](../infrastructure/github) is for repository maintainers.
Skip it for runtime installation, including installations that use GitHub JIT.
The platform still requires its own ECR image digest. For lock, provider or identity
failures see [Troubleshooting](wiki/Troubleshooting.md).
