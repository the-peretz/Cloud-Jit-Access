# Providers

[Wiki home](Home.md) · [Installation guide](../setup.md) · [Operations](Operations.md)

Choose the hosting account and target accounts separately. Start with all request switches off. Configure identities, catalogs and cleanup first. The [example inputs](../../infrastructure/terraform/terraform.tfvars.example) show the initial settings.

## Workforce access

| Target | Enable intake | Prepare and verify |
| --- | --- | --- |
| AWS | Include `aws` in `jit_providers` | Confirm the [organization role](../aws-management-account-role.md), Identity Center instance, identity store and permission sets. Check assignment removal. |
| AWS GovCloud | `flag_provider_aws_gov` | Configure separate credentials and mappings for the GovCloud partition. Verify the target partition before granting. |
| Tencent Cloud | Include `tencent` in `jit_providers` | Configure the directory zone and SSM credential references. Verify account synchronization and CAM assignment. |
| Alibaba Cloud | Include `alicloud` in `jit_providers` | Configure the directory and access configuration IDs. Verify Cloud SSO synchronization and removal. |
| Google Cloud | `flag_provider_gcp` | Set `provision_gcp_lane` first. Bind federation to the executor role ID. Verify service account impersonation and permitted member domains. |
| Oracle Cloud | `flag_provider_oci` | Set `provision_oci_lane` first. Map role and tenancy to identity group IDs. Check membership removal in each tenancy. |
| Microsoft Azure | `flag_provider_azure_primary`, `flag_provider_azure_dev`, `flag_provider_azure_research` | Provision one shared executor and verify federation and assignments per tenant. |

For example, `jit_providers = ["aws"]` selects AWS from the base provider list. Check the independent GovCloud, Google, Oracle, Azure and GitHub switches as well.

On AWS, GovCloud, Tencent and Alibaba, directory users are matched to the requester by email address, ignoring letter case and surrounding spaces. If two directory users have addresses that differ only in those, neither is matched and the sync logs their user IDs. Give each user a distinct address.

### Existing direct assignments

AWS, GovCloud, Tencent and Alibaba keep one assignment per user, account and role. A request is refused if the requester already holds that assignment and no other request on this platform accounts for it, so that expiry never removes access the platform did not grant. The existing assignment may come from outside the platform, or from a permanent or not-yet-removed earlier grant here. To move standing access to temporary access, remove that assignment first.

The lookup runs before the first grant attempt. If it cannot run, nothing is granted and the approval can be retried. The provider identity therefore needs `sso:ListAccountAssignments` on the AWS and GovCloud organization roles, `organization:ListRoleAssignments` for Tencent and `cloudsso:ListAccessAssignments` for Alibaba. Add these before upgrading.

Tencent assigns and removes roles through asynchronous tasks. A grant or removal counts only when the task reports success. A grant that is still running is checked again, and a removal that is still running or failed is retried or reported to operators like any other failed removal. The platform key therefore also needs `organization:GetTaskStatus`. A later removal that answers `RoleConfigurationAuthorizationNotFound` counts as removed only when `organization:ListRoleAssignments` shows the assignment is gone. `flag_revoke_tencent_absent_codes` also lets `UserNotExist` count as removed.

## Terraform ownership

| Root | Purpose |
| --- | --- |
| [Bootstrap](../../infrastructure/bootstrap) | Private state bucket and lock table |
| [Platform](../../infrastructure/terraform) | AWS hosting, console, initial policy, runtime settings, workers and rollout coordination |
| [Tencent](../../infrastructure/vendors/tencent) and [Alibaba](../../infrastructure/vendors/alicloud) | Optional agent roles and permission ceilings |
| [Google](../../infrastructure/vendors/gcp) | Workload identity federation and executor service account |
| [Oracle](../../infrastructure/vendors/oci) | Identity domain groups |
| [Azure](../../infrastructure/vendors/azure/README.md) | Optional outbound federation and Entra application configuration |

Use a unique backend key per root and target account. External identities, application registrations, reviewed vendor permissions and real credential values remain operator responsibilities. See the [installation guide](../setup.md) for the order of operations.

## Azure subscriptions

1. Keep tenant switches off. Set `provision_azure_lane = true`. Use [Azure federation](../../infrastructure/vendors/azure/README.md) per tenant with the shared `azure_lane_role_arn`. Verify issuer, role subject and audience. Grant consent for required Graph user reads and restrict ARM assignment read, write and delete to the intended subscriptions, roles and principals.
2. Populate `azure_source_domains` and each `azure_tenants` entry with its tenant ID, client ID and user domain. Follow the [example](../../infrastructure/terraform/terraform.tfvars.example) for `azure_primary_role_ids` and `azure_primary_role_limits` in `provider_settings`. Use matching `azure_dev_` or `azure_research_` keys for other slots. Require an explicit positive whole-hour `max_hours` per role. Start with Reader for one hour.
   A requester is matched to the tenant account with the same name before the @. When `azure_source_domains` lists more than one domain, two people can share that name, so the account must also carry the requester's address as its user principal name, `mail` or one of `otherMails`, ignoring letter case. Otherwise the grant is refused. Because removal goes by the tenant account name, an expiry also leaves the assignment in place while a later grant for the same name is still live. Before adding a second domain, check those attributes and confirm the Graph permission can read `mail` and `otherMails`.
3. Verify readiness and subscription discovery. Enable one tenant switch at a time, require human approval and test disabled or mismatched identities. Compare assignments before and after [a test request](Request-and-review.md#try-a-tenant-or-organization-request). Disable only intake during recovery. Keep the lane, tenant bindings, domains and federation until cleanup is complete.

## GitHub repository and team access

1. Follow [migration steps](../runbooks/upgrades.md#github-installation-migration) for existing installations. In `github_organizations`, supply one object per installation with `app_id`, `organization_id`, `login`, `installation_id` and `private_key_secret_arn`. Keep the PEM exclusively in Secrets Manager. Use unique numeric organization IDs and unique logins ignoring case. Preserve list order. The first entry is primary.
2. Limit each App installation to reviewed repositories. Sync needs read access to metadata, repository administration, members and organization administration. Repository grants and removals require repository administration write. Review `github_max_hours` before first seed and the catalog for read, triage, write, maintain and admin. Keep administrative access out of the initial pilot.
3. Enable `flag_github_jit_workers_enabled` first. Verify installation authority, identity mapping, per-organization catalog freshness, cleanup and broker narrowing. Then review `flag_github_jit_grant_enabled` and `flag_github_jit_accept_requests` separately. With `flag_github_jit_multi_org_picker` off, new repository access is restricted to the primary organization. Enable it for Slack organization selection after cross-organization isolation tests.
4. Use `flag_github_jit_web_requests` for the console and `flag_github_jit_mcp_requests` for [human MCP](Agents-and-API.md#github-over-mcp). Both depend on intake. Verify the selected target and status on each enabled surface.
5. For membership designate one configured `github_team_organization_id`. Set a nonempty `github_blocked_team_ids` list of numeric strings and optional matching `github_blocked_team_names`. Organization members write permission extends beyond one team. To block by name as well, set `github_blocked_team_name_prefixes`, `github_blocked_team_reserved_names` or `github_blocked_team_slugs`. All three are empty by default, ignore case and also block child teams. Together they are limited to 384 bytes as JSON, because every function that applies them holds them in its environment; the team sync logs why each blocked team is blocked. See [keeping the earlier name rules](../runbooks/upgrades.md#github-team-name-rules). Restrict broker invocation and test [team rules](Policy-and-identity.md#team-membership-policy), blocked parents and existing members. Enable `flag_github_jit_team_requests` only after checking the team snapshot and removal worker. The team forms offer temporary durations up to the seeded team limit (`github_max_hours`, 1 by default and at most 24) and preselect its default.
6. To pause new access disable intake and team additions. Retain workers, installations, permissions and credentials through expiry and reconciliation. Inspect [operational alarms](Operations.md#respond-to-alarms).

The optional GitHub Actions plan role is independent of access grants. [CI](../../.github/workflows/checks.yml) runs offline checks without a deployment identity.
