# Provider sync

* `sync-listing-failed` counts `sync.run_listing_failed` once per failed run. Two consecutive five-hour periods with failures trigger the alarm. In revoke logs inspect the provider, account or user stage and error class. Treat “user not found” as inconclusive while directory data is stale.
* `sync-run-budget` triggers within an hourly window on `sync.deadline_skipped` or `sync.run_slow`. Check provider durations, throttles, page counts and executor concurrency. Identify skipped providers before repeating work. Missing data can leave both alarms quiet.

Compare latest successful audit events and picker publication against the [operations schedule](operations.md). Preserve the last complete catalog. Verify the target partition or tenant, list permissions, role trust, credential validity and SSM or Secrets Manager references. Rotate Slack and cloud credentials through the approved secret store, verify refresh on warm workers with a bounded read and retire old credentials after validation. Keep values out of logs and Terraform. Check App installation and organization routing separately for GitHub.

After remediation queue one approved **Sync now** or `POST /v1/admin/account-sync`. Check `GET /v1/admin/account-sync` for cooldown and stage outcomes. Confirm complete listings and picker results, including unaffected peers. Check role ownership before enabling `flag_sync_provider_role_catalogs` and verify each changed role against policy.
