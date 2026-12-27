# First install

[Wiki home](Home.md) · [Terraform installation](../setup.md) · [Operations](Operations.md)

## Rehearse locally

Start in a checkout with Node.js 22.12+ and npm. The two dependency installation commands require network access. Run the demo on a desktop.

```sh
cd web
npm ci
npx playwright install chromium
npm run demo
```

Playwright opens Chromium at a loopback address. It serves built assets from disk and answers API calls with synthetic fixtures inside an offline browser context. No server listens for connections. Look for **Local demo · Synthetic data only**. Use invented inputs and close the window to exit. Unsupported operations such as live sync fail locally. Reloading clears the checklist and draft. Downloaded files remain on disk.

![Synthetic Platform page showing the five readiness checks](../images/first-install.png)

## Walk through the checklist

1. **Bootstrap.** In the demo, assume a pilot account, private state, lock, DNS and immutable image are ready. For a real deployment, follow [setup](../setup.md) first. The deployed console requires an administrator sign-in.
2. **Identity.** Confirm the first administrator, Slack workspace, OIDC callbacks and recovery path. Use [Identity setup](Identity-setup.md) for the live sign-in tests.
3. **Providers.** Try Google Cloud with an empty organization ID. The checklist blocks provider confirmation and hides the download. Deselect Google and choose Tencent and Alibaba. Leave both optional mappings empty. Compare the synthetic effective settings with the draft. Review [provider requirements](../setup.md#provider-onboarding) for AWS, GovCloud, sandbox, Tencent, Alibaba, Google, Oracle and GitHub.
4. **Review.** Compare Conservative and Recommended, then inspect the JSON. The latter blocks recent identical grants, refuses permanent roles and retains scheduled removal after decline. Selecting role sync separately gives the sync process control of both Tencent and Alibaba catalogs. Review existing mappings first. Terraform owns durable deployment settings. Merge maps and lists carefully before reviewing a private plan.
5. **Verify.** Confirm the remaining steps only against evidence in a real pilot. Changing the draft clears provider, review and verification confirmations. The counter cannot establish live readiness.

![Synthetic Tencent and Alibaba provider options with optional role mappings](../images/provider-draft.png)

## Operate a pilot

- Use [platform_admin.py](../../scripts/platform_admin.py) for targeted live reads. The [pilot instructions](../setup.md#verify-the-pilot) explain the separate confirmation for sync across enabled providers. Test real removal at expiry and preserve preexisting access.
- Follow [release review](../release.md) before enabling the manual [release workflow](../../.github/workflows/release.yml). GitHub workers follow the shared image unless pinned. Their independent release checks for unrelated changes and has no canary. Use the protected [recovery workflow](../../.github/workflows/recovery.yml) for alias rollback or an authorized broken-hook emergency.
- Use [operations.py](../../scripts/operations.py) for health and backup evidence. Unknown results require investigation. Follow the [runbook](../runbooks/operations.md) for throttling, partial failures, emergency switches and restore planning. Restore only to isolated tables. Live integration and disaster recovery still require rehearsal.

For headless verification run `npx playwright test setup --workers=1 --retries=0` from `web`. Prefix with `CAPTURE_SCREENSHOTS=1` to refresh the two synthetic images in `docs/images`.
