# AWS sandbox integration

Keep sandbox events disabled until a pilot account and the lease worker are ready.

## Settings

Set these in `provider_settings`, each value JSON encoded as a Terraform string. For rows already in the config table, [import them first](../setup.md#settings-already-written-to-the-config-table).

| Setting | Value |
| --- | --- |
| `sandbox_keep_permission_set_arns` | Required. The permission sets cleanup must never remove from a pool account, including the ones ISB assigns. Each entry is a permission set ARN, kept for any principal, or an object with `permission_set_arn`, `principal_type` (`USER` or `GROUP`) and `principal_id`, kept only for that principal. A lease does not open without this list. |
| `sandbox_pool_roles` | Optional. Names of the permission sets a lease holder can request, in order of preference; the console preselects the first. Default `["DevAdminAccess", "ReadOnlyAccess"]`. Names that are not synced permission sets are dropped, so set this if yours differ. |
| `sandbox_idle_check_mode` | Optional. `"report"` (default) reports access on a pool account that nothing owns. `"enforce"` also removes it. Review the reports before enforcing. |

```hcl
provider_settings = {
  sandbox_keep_permission_set_arns = "[\"arn:aws:sso:::permissionSet/ssoins-EXAMPLE/ps-EXAMPLE\"]"
  sandbox_pool_roles               = "[\"DevAdminAccess\",\"ReadOnlyAccess\"]"
  sandbox_idle_check_mode          = "\"report\""
}
```

Merge these with your other `provider_settings` entries.

### The ISB event transport

The rule and execution role in the sender account are owned by whoever deploys ISB. Coordinate region, queue policy and billing with that operator. Set isb_hub_account_id and isb_event_rule_arn from the reviewed sender configuration.

For option A, route the ISBEventBus rule directly to the receiving queue if supported in the deployment. For option B, grant the sender execution role events:PutEvents on the receiving default event bus and route matching events to the queue there. Do not add an input transformer. Preserve the event envelope and restrict the sender and source rule to the approved accounts.

**Order.** With the default prefix, confirm cloud-access-bot-sandbox-isb-events, cloud-access-bot-sandbox-isb-events-dlq and the cloud-access-bot-sandbox-events-dlq-depth alarm exist. Enable event consumption only after the work queue's mapping is on.

**Verification (V5).** In an isolated pilot, collect evidence for each check.

- Real event reaches the queue from the configured source.
- Real event consumed and corresponding lease state reconciled.
- Foreign sender is ignored with no lease change.
- Poison event reaches the dead-letter queue and fires the alarm. Use malformed input such as 'not json' in the test queue. A well-formed unknown event is **not** a poison event.

**Rollback.** Turn the events mapping off first. Disable the sender, inspect messages and drain outstanding work. Preserve scheduled cleanup until the last lease closes.

## Sandbox alerts

When `sandbox_account_needs_admin` fires, check the private administrator message for the affected account and event. Confirm the account is out of circulation, then review failed cleanup, quarantine or drift in ISB. Verify that prior access has ended and cleanup has succeeded before returning the account to the pool. Keep account identifiers and user details out of shared channels.

## Evidence

Record sanitized timestamps, delivery counts and observed outcomes. No pilot results are implied by this guide.
