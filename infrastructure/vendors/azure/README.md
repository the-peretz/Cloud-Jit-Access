# Optional Azure federation

Use a separate encrypted S3 state key and working directory for each Entra tenant. Keep the platform flags off while setting up trust. Provision the platform Azure lane first and copy its `azure_lane_role_arn` output into `lane_role_arn`. Configure the AWS region and credentials for that account and authenticate the AzureAD provider to the selected tenant. Keep provider credentials outside Terraform variables and state inputs.

Start with `terraform.tfvars.example`. By default this root reads the AWS account's existing outbound issuer and creates a dedicated single-tenant application and service principal. To reuse a dedicated single-tenant registration with a service principal already provisioned, set `existing_client_id` to its application client ID. Review all existing permissions and credentials first. The lane inherits access to that application's grants. Terraform manages only the new federated credential on a reused registration.

AWS has one outbound issuer per account. If absent, authorize exactly one state to set `create_account_issuer = true` and keep that setting in its configuration. All other states use the default. The owner state blocks issuer destruction with `prevent_destroy`. Before retiring that state, inventory dependents and transfer issuer ownership under separate review. Removing the resource block also removes its lifecycle protection.

From this directory, supply a tenant-specific backend configuration containing the bucket, key, region and locking settings. Review the plan before any authorized deployment.

```sh
terraform init -backend-config=/path/to/tenant.s3.tfbackend
terraform plan
```

Check the credential against [AWS token claims](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_token_claims.html) and the [AzureAD provider schema](https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/application_federated_identity_credential). The issuer is the exact account issuer URL, the subject is the IAM execution role ARN and the only audience is `api://AzureADTokenExchange`. Protect role creation and assumption because recreating the same ARN can restore trust.

After deployment copy `terraform output -json azure_tenant` into one platform `azure_tenants` entry under `azure-primary`, `azure-dev` or `azure-research`. Set trusted source domains separately. This root grants no Microsoft Graph permissions or Azure Resource Manager roles. Have tenant administrators review the Graph user lookups for member status, account state, object ID and principal name and grant only the minimum application permissions with required consent. Separately scope ARM role assignment read, write and delete permissions to approved subscriptions with conditions limiting eligible roles and principals. Avoid tenant-wide administrative roles and unrestricted role delegation. Verify token exchange, target restrictions, grant and revocation in an isolated tenant before enabling production access.

For local checks in a fresh directory run `terraform init -backend=false -lockfile=readonly`, `terraform validate` and `terraform test`. The tests use mocked providers.
