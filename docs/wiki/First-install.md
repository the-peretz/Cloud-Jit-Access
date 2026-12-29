# First install

[Wiki home](Home.md) · [Terraform installation](../setup.md) · [Operations](Operations.md)

## Rehearse locally

Start in a checkout with npm and Node.js 22.x (22.22.2+), 24.x (24.15.0+) or 26+. The two dependency installation commands require network access. Run the demo on a desktop.

```sh
cd web
npm ci
npx playwright install chromium
npm run demo
```

Playwright opens Chromium at a loopback address. It serves built assets from disk and answers API calls with synthetic fixtures inside an offline browser context. No server listens for connections. Look for **Local demo · Synthetic data only**. Use invented inputs and close the window to exit. Unsupported operations such as live sync fail locally. Reloading clears the checklist and draft. Downloaded files remain on disk.

![Synthetic Platform page showing the five readiness checks](../images/first-install.png)

## Check the startup budget

Run `npm run build` in `web` after installing dependencies. Look for **Initial JavaScript**. The [Vite build check](../../web/vite.config.ts) fails above 400,000 uncompressed bytes across entry chunks and their static imports, counting shared chunks once. If it fails, check for a new import that pulls a route into the initial bundle. Dynamically loaded routes still cost time when opened. The budget measures neither network transfer nor page load time.

## Walk through the checklist

1. **Bootstrap.** In the demo, assume a pilot account, private state, lock, DNS and immutable image are ready. For a real deployment, follow [setup](../setup.md) first. The deployed console requires an administrator sign-in.
2. **Identity.** Confirm the first administrator, Slack workspace, OIDC callbacks and recovery path. Use [Identity setup](Identity-setup.md) for the live sign-in tests.
3. **Providers.** Try Google Cloud with an empty organization ID. The checklist blocks provider confirmation and hides the download. Deselect Google and choose Tencent and Alibaba. Leave both optional mappings empty. Compare the synthetic effective settings with the draft. Review [provider requirements](../setup.md#provider-onboarding) for AWS, GovCloud, sandbox, Tencent, Alibaba, Google, Oracle and GitHub.
4. **Review.** Compare Conservative and Recommended, then inspect the JSON. The latter blocks recent identical grants, refuses permanent roles and retains scheduled removal after decline. Selecting role sync separately gives the sync process control of both Tencent and Alibaba catalogs. Review existing mappings first. Terraform owns durable deployment settings. Merge maps and lists carefully before reviewing a private plan.
5. **Verify.** Confirm the remaining steps only against evidence in a real pilot. Changing the draft clears provider, review and verification confirmations. The counter cannot establish live readiness.

![Synthetic Tencent and Alibaba provider options with optional role mappings](../images/provider-draft.png)

## Run the offline preflight

From the repository root, try the [synthetic example](../../examples/doctor.json) with Python 3.11. It exercises every provider. Never deploy this fixture or copy its switches into a rollout.

```sh
make doctor
make doctor DOCTOR_CONFIG=platform.tfvars.json
python3 -m scripts.doctor --config platform.tfvars.json --json
```

The doctor reads one JSON object. It makes no network requests, runs no external tools and reads no credentials from the environment. Keep the file private. Use public configuration and secret references only. Reports use fixed labels and omit input values, paths and parser errors.

1. Start with the console download or a private JSON copy of the [operator variables](../../infrastructure/terraform/terraform.tfvars.example). A console draft covers provider choices only. Merge reviewed inputs by hand, including nested maps. Include the expected release_commit and image_digest in the diagnostic copy even if Terraform receives them through environment variables.
2. Resolve failures in order. Check the deployment account, domains, OIDC metadata, initial administrator, Slack workspace and worker settings. The doctor checks a first-install configuration with at least one selected provider and both worker paths enabled. It does not validate the full Terraform schema, installed tools, backend, DNS or running services.
3. Select aws, tencent and alicloud in `jit_providers`. Other checks follow `flag_provider_aws_gov`, `flag_provider_gcp`, `flag_provider_oci`, `flag_provider_azure_primary`, `flag_provider_azure_dev`, `flag_provider_azure_research`, `flag_github_jit_workers_enabled` and `flag_sandbox_leases`. Use JSON booleans and string identifiers. Each [provider_settings](../../infrastructure/terraform/variables.tf) value is itself JSON encoded as a string. For Tencent and Alibaba supply manual mappings or explicitly transfer both catalogs to sync. Follow [provider onboarding](../setup.md#provider-onboarding) for staged rollout. Review [Azure federation and GitHub organization inputs](Providers.md) in private tfvars and run doctor on the merged file. Keep experimental GitHub intake and grants closed during worker setup.
4. Treat every skipped check as outstanding. Review the private Terraform plan, [Slack callbacks](Slack-setup.md), OIDC sign-in and optional [SCIM provisioning](Identity-setup.md). Only after deployment, run the suggested live reads from an authorized shell with the correct deployment account or GitHub organization ID. Empty or failed reads are inconclusive. Sandbox leases require separate testing.

The Python command exits with 0 when all offline checks pass, 1 for configuration failures and 2 for invalid arguments or unreadable or malformed input. For automation use the Python command directly. JSON reports contain `mode` and an ordered `checks` array with `id`, `state` (pass, fail or skipped) and `action`.

## Operate a pilot

- Use [platform_admin.py](../../scripts/platform_admin.py) for targeted live reads. The [pilot instructions](../setup.md#verify-the-pilot) explain the separate confirmation for sync across enabled providers. Test real removal at expiry and preserve preexisting access.
- Follow [release review](../release.md) before enabling the manual [release workflow](../../.github/workflows/release.yml). GitHub workers follow the shared image unless pinned. Their independent release checks for unrelated changes and has no canary. Use the protected [recovery workflow](../../.github/workflows/recovery.yml) for alias rollback or an authorized broken-hook emergency.
- Use [operations.py](../../scripts/operations.py) for health and backup evidence. Unknown results require investigation. Follow the [runbook](../runbooks/operations.md) for throttling, partial failures, emergency switches and restore planning. Restore only to isolated tables. Live integration and disaster recovery still require rehearsal.

For headless verification run `npx playwright test setup --workers=1 --retries=0` from `web`. Prefix with `CAPTURE_SCREENSHOTS=1` to refresh the two synthetic images in `docs/images`.
