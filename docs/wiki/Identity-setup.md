# Identity setup

[Wiki home](Home.md) · [Policy and identity](Policy-and-identity.md) · [Operations](Operations.md)

Open **Admin → Identity & access** in the console as a full administrator. Use **Sign-in** to manage OpenID Connect (OIDC). Use **Provisioning** to connect a directory with SCIM. They work independently. Signing in does not import a directory, and creating a SCIM token does not change sign-in.

![The Identity and access page with an approved example issuer and an empty client secret field](../images/identity.png)

## Before the first sign-in

An operator configures the initial provider, its SSM secret reference and the first administrators during [Terraform installation](../setup.md). Keep this provider available for recovery. Existing deployments default to Terraform-managed sign-in. Directory provisioning is available without enabling console changes to OIDC.

To let administrators configure a replacement through the browser, the operator approves exact issuers using the [Terraform identity inputs](../../infrastructure/terraform/identity_console.tf). This example uses a synthetic organization domain.

```hcl
console_oidc_issuers = {
  "https://identity.example.com" = ["keys.example.com"]
}
```

Use an empty list for an issuer that hosts all its own endpoints. Include additional **hostnames** only when needed for authorization, token exchange or signing keys. Trust only issuers authorized to assert verified email addresses for your organization. Check tenant boundaries and email ownership before adding an issuer. A matching email address can carry administrator access.

## Connect and test OIDC

1. In **Sign-in**, copy the redirect URI shown for your deployment into a confidential application at the identity provider. This is the API callback ending in `/oauth/callback`.
2. Confirm the provider offers HTTPS discovery, authorization code flow, `client_secret_post`, RS256, and the `openid email profile` scopes. The console setup expects top-level `email` and boolean `email_verified` claims. Providers requiring custom claim names can use the Terraform configuration.
3. Choose the approved issuer, enter the client ID and secret, and select **Start sign-in test**. The service reads the discovery document and checks the endpoint hosts. Starting another test replaces the pending one for this installation.
4. Click **Verify in a new tab**. Sign in using the same administrator email within ten minutes. The test callback verifies the identity without issuing a platform session or switching providers.
5. Return to **Sign-in** and click **Refresh status**. Check the issuer and client ID, then select **Activate verified provider**. This changes new sign-ins for everyone. Restart any sign-in already in progress.
6. Keep the original session open. In a separate browser, verify sign-in for a second administrator and an ordinary user. Review the `config.identity_changed` event in the audit log.

The console manages one active provider. It supports compatible OIDC discovery endpoints without vendor-specific presets. Verify your provider's tenant and claim behavior in a pilot.

## Provision users and groups

1. Open **Provisioning**. Copy the displayed SCIM base URL, including `/scim/v2`, without adding a trailing slash.
2. Choose **Mint token**. Copy the one-time value into your identity provider's SCIM bearer token field. Keep the OIDC client secret separate.
3. Assign one pilot user and one group to the connector. Start the push **at the identity provider**. Check the last push and user and group counts in the console.
4. Open **Users** or **Groups** and select **Refresh directory** to reload stored records. Search by email, group name or identifier. Expand a row to inspect membership. This is a read-only view of the directory.
5. Use **Settings → Access rules** to pair the synchronized group with the permitted accounts and roles. Test a removed membership and a deactivated user before enabling wider access.

A directory may send profile changes as PUT or PATCH. PATCH applies userName, emails (the work or primary address), displayName, the given and family names and externalId, and a group's name. Other attributes are ignored. When the stored address is the userName, a new userName moves the address unless the same request names one.

Deactivation and deletion also cover requests whose approval never recorded an answer. A request still being approved is looked at again about eleven minutes later: its access is removed, or operators are alerted.

When a person's address changes, every session under the old address ends and they sign in again, also when another user already has that address. The directory row records up to 20 earlier addresses with the time each was held; older entries are dropped. Deactivation, deletion and group removal cover requests, grants, API keys and sessions created under an earlier address while this person held it. If another user holds or held the address and the time does not show whose something is, or if it falls outside the recorded period, it is left alone and operators get one alert per run naming the ids to check by hand. The same limit applies to the current address when another user held it before: only what was created since this person took it up is covered, while every session under it ends. GitHub cleanup cannot go by time, so for an address another user holds or held it is skipped and named in the same alert. Addresses changed before this version were not recorded: review that person's grants by hand.

If a person is deactivated or deleted while their request is being approved, the approval does not complete: the access is removed again and the request shows as revoked. On a sandbox pool account the removal is queued first, and the approver is told so. If the removal fails, operators are alerted and it is retried or left for manual revocation. A person who is reactivated can be approved as before.

For rotation, mint a replacement token, update the connector, verify a successful push and revoke the old token. **View provisioning events** opens the audit log with the SCIM actor filter. Do not paste tokens into issues or screenshots.

## Recovery and retention

- **The test fails.** The active provider stays in place. Verify the redirect URI, exact issuer, approved hosts, client authentication method and email claims. Start a fresh test after correcting the configuration.
- **The new provider fails after activation.** Use **Restore Terraform sign-in** from an existing administrator session after verifying the original credentials. If locked out, an operator can set `console_oidc_issuers = {}` and redeploy through the normal Terraform process.
- **Credential retention.** Pending and active documents are SecureStrings under `/<project_name>/console-oidc/`. The ten-minute limit expires the test, not the stored parameter or its history. Restrict read and history permissions, rotate unused client secrets at the provider and retire obsolete parameters through your secret-retention process. Disabling the feature leaves the stored override in place. Review or remove it before re-enabling.
- **Scope of change.** Switching providers does not revoke existing sessions, credentials or cloud assignments. Reconcile them separately when retiring a directory.
