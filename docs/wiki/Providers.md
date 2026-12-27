# Providers

[Wiki home](Home.md) · [Installation guide](../setup.md) · [Operations](Operations.md)

Choose the hosting account and target accounts separately. Start with all request switches off. Configure identities, catalogs and cleanup first. The [example inputs](../../infrastructure/terraform/terraform.tfvars.example) show the initial settings.

## Workforce access

| Target | Enable intake | Prepare and verify |
| --- | --- | --- |
| AWS | Include `aws` in `jit_providers` | Confirm the organization role, Identity Center instance, identity store and permission sets. Check assignment removal. |
| AWS GovCloud | `flag_provider_aws_gov` | Configure separate credentials and mappings for the GovCloud partition. Verify the target partition before granting. |
| Tencent Cloud | Include `tencent` in `jit_providers` | Configure the directory zone and SSM credential references. Verify account synchronization and CAM assignment. |
| Alibaba Cloud | Include `alicloud` in `jit_providers` | Configure the directory and access configuration IDs. Verify Cloud SSO synchronization and removal. |
| Google Cloud | `flag_provider_gcp` | Set `provision_gcp_lane` first. Bind federation to the executor role ID. Verify service account impersonation and permitted member domains. |
| Oracle Cloud | `flag_provider_oci` | Set `provision_oci_lane` first. Map role and tenancy to identity group IDs. Check membership removal in each tenancy. |

For example, `jit_providers = ["aws"]` selects AWS from the base provider list. Check the independent GovCloud, Google, Oracle and GitHub switches as well.

## Terraform ownership

| Root | Purpose |
| --- | --- |
| [Bootstrap](../../infrastructure/bootstrap) | Private state bucket and lock table |
| [Platform](../../infrastructure/terraform) | AWS hosting, console, initial policy, runtime settings, workers and rollout coordination |
| [Tencent](../../infrastructure/vendors/tencent) and [Alibaba](../../infrastructure/vendors/alicloud) | Optional agent roles and permission ceilings |
| [Google](../../infrastructure/vendors/gcp) | Workload identity federation and executor service account |
| [Oracle](../../infrastructure/vendors/oci) | Identity domain groups |

Use a unique backend key per root and target account. External identities, application registrations, reviewed vendor permissions and real credential values remain operator responsibilities. See the [installation guide](../setup.md) for the order of operations.

## GitHub repository access · experimental

1. Configure a dedicated GitHub App. Pin the organization ID, login, App ID, installation ID and Secrets Manager reference for the private key.
2. Review the duration limits for `read`, `triage`, `write`, `maintain` and `admin`. Start with one test repository and the least powerful role.
3. Enable `flag_github_jit_workers_enabled`. Verify catalog sync, installation identity, membership and cleanup before enabling grants.
4. Review `flag_github_jit_grant_enabled` and `flag_github_jit_accept_requests` separately. The latter controls new requests and visibility in the Slack picker.
5. To pause requests, turn off intake and retain the workers and App credentials until existing grants are reconciled.

The optional GitHub Actions plan role is independent of repository access. The public [CI workflow](../../.github/workflows/checks.yml) runs offline checks without a deployment identity.
