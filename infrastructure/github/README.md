# Protect an existing GitHub repository

This optional Terraform root reads one existing repository with default branch
`main`. It manages Dependabot vulnerability alerts, the exact main protection
rule, the distribution environment, one deployment branch policy and the
repository variable `DISTRIBUTION_ENABLED`. Weekly grouped version updates
remain configured separately in `.github/dependabot.yml`.

Set `manage_release_environments = true` to also manage `production`,
`github-jit-production`, `rollback-production`, `emergency-production` and
`image-publication`. The default is false. Each environment gets its own
exact `main` branch policy and the same `reviewer_ids` as distribution.
A sole reviewer cannot approve a run they initiated, even in solo branch
mode. Arrange independent approval for recovery runs too.

It leaves visibility, Git history, the default branch and cloud infrastructure
alone. The checked-in settings have no effect on a live repository by themselves.

From the project root, run `make github-check` with Terraform 1.9 or newer
(1.x). Initialization downloads a locked public provider. Validation and plan
tests use no GitHub credentials and all test data is mocked. To refresh the
provider hashes after reviewing a dependency update, run
`terraform -chdir=infrastructure/github providers lock -platform=linux_amd64 -platform=darwin_arm64`.

By default a second maintainer must approve every pull request. A sole
maintainer can explicitly set `solo_maintainer = true` to require zero branch
approvals. This allows authors to merge their own PRs after the strict
`verify` check passes. PRs remain mandatory even for admins. Force pushes
and deletion remain blocked. Distribution still requires separate reviewers
and prevents self-review. Keep publishing disabled without independent
reviewers. Restore the default when a second maintainer joins.

## Prepare before enabling protection

1. Confirm the exact owner, repository, default branch and access plan. Check
   that the repository supports protected branches, required environment
   reviewers, prevention of self-review and disabling admin bypass. Check that
   Actions is enabled. CodeQL requires code scanning support and may conflict
   with default setup. Use advanced setup for this workflow.
2. Run Offline checks on a normal pull request and main first. Confirm GitHub
   Actions reports a unique successful job named `verify`. Check that PRs can
   be updated from main and, by default, a second maintainer can approve.
   These rules apply to administrators too. Keep a second administrator able
   to restore settings and record the current rules for recovery.
3. Pick one to six numeric GitHub user IDs with at least read access to review
   deployments. A reviewer other than the person initiating the deployment must
   approve. Sole maintainers should defer publishing until they have independent
   review. Forks should leave publishing disabled and evaluate their own plan,
   reviewer access and workflow permissions. Never pass secrets to fork PRs.
4. Ensure the release variable is absent or false before adoption. Inspect
   organization variables, existing rulesets, branch rules, environment
   reviewers and **all** deployment policies. Extra branch or tag patterns
   grant additional access even if Terraform manages the main policy. Resolve
   these before enabling publication.

## Adopt controls separately

Only an authorized administrator should perform adoption. Use dedicated,
access-controlled state per repository. Keep local state and plans private.
For live management supply short-lived provider authentication externally
through `GITHUB_TOKEN` with access limited to this repository and the required
administration, environment and Actions variable settings. Keep credentials
out of Terraform inputs, files and CI.

In this directory, substitute real identifiers for these examples. Import
only existing controls using the [provider import formats](https://github.com/integrations/terraform-provider-github/tree/v6.13.0/docs/resources).
If Dependabot alerts are already enabled, [import the alert setting by repository name](https://github.com/integrations/terraform-provider-github/blob/v6.13.0/docs/resources/repository_vulnerability_alerts.md#import).
Otherwise skip that import and review the plan to enable alerts.
Skip the branch import for unprotected main. Use the existing numeric deployment
policy ID from the environment's deployment branch policies API.

```sh
export TF_VAR_owner=example TF_VAR_repository=sample
export TF_VAR_reviewer_ids='[123]'
terraform init -lockfile=readonly
terraform import github_repository_vulnerability_alerts.main sample
terraform import github_branch_protection.main sample:main
terraform import github_repository_environment.distribution sample:distribution
terraform import github_repository_environment_deployment_policy.main sample:distribution:456
terraform import github_actions_variable.distribution sample:DISTRIBUTION_ENABLED
terraform plan
```

Do not import the repository itself. Review the entire plan with another
administrator. Stop on replacements, unexpected changes, loss of stricter
settings or an incorrect target. Reconcile imported controls in configuration
before authorizing changes. Keep `distribution_enabled` false during adoption.

## Adopt release environments

Keep `DISTRIBUTION_ENABLED`, `IMAGE_PUBLISH_ENABLED`, `PLATFORM_RELEASE_ENABLED`,
`JIT_WORKER_RELEASE_ENABLED` and `BREAK_GLASS_ENABLED` unset or false. This
root manages only the first of these variables. Persist the opt-in in the
repository's private Terraform inputs. Switching it back to false after
adoption plans deletion of the five environments and their policies.

For each existing environment and matching main policy, import by name
and numeric policy ID before planning. For example, with the same repository
and reviewer inputs as above, substitute the actual policy ID for 789.

```sh
export TF_VAR_manage_release_environments=true
terraform import 'github_repository_environment.release["production"]' sample:production
terraform import 'github_repository_environment_deployment_policy.release["production"]' sample:production:789
terraform plan
```

Skip imports for missing resources and review their planned creation.
Check that existing distribution controls and branch rules stay intact.

## Verify effective settings

After approved adoption, verify that Dependabot alerts are enabled in the
repository settings. Inspect GitHub's effective rules for main. Confirm
force pushes and deletion are blocked and a test PR requires an up-to-date
`verify` check plus one independent approval that expires on new commits.
In solo mode confirm the PR is still required with zero approvals.
Check that distribution and each managed release environment allow only the exact main branch,
no tags, no self-review and no administrator bypass. Confirm the reviewer
accounts and the repository variable in Settings. Review a fresh plan for
drift. Do not dispatch a publication to test these controls.

Only after these checks should maintainers separately review setting
`distribution_enabled = true`. Publication still requires manual dispatch on
protected main and environment approval. To suspend releases set the repository
variable false, reconcile the Terraform input and check for in-flight runs.
