# Operations and troubleshooting

[Wiki home](Home.md) · [Providers](Providers.md) · [Security reporting](../../SECURITY.md)

[Upgrade and restore](../runbooks/upgrades.md) · [Provider checks](../runbooks/validation.md) · [Health and maintenance](../runbooks/operations.md)

## First pilot checklist

Use an isolated account and two synthetic users. Start with a single low-privilege role. Record the target's existing assignments so you can distinguish temporary access from permissions that were already present.

- [ ] Sign in as an ordinary requester. Confirm administrator controls are unavailable.
- [ ] Try a role outside the eligibility rule and verify that no grant appears.
- [ ] Submit an eligible request. Deny it as the reviewer and verify the reason is recorded.
- [ ] Submit a new request and approve it with the separate reviewer. Verify the provider assignment and the expiry time.
- [ ] Exercise early removal. Repeat with natural expiry, pausing new requests while the grant is active.
- [ ] Verify removal in the provider and confirm existing permissions survived. Correlate request, decision and removal in the audit trail.

## Diagnose a request

| Symptom | First check | Next action |
| --- | --- | --- |
| Sign-in fails | Issuer, callback URL, verified email claim and broker secret reference | Verify the configured API and console domains against the registered clients. |
| Provider missing | Intake switch, directory match and catalog sync | Check setup for that specific provider before changing any policy. |
| Role missing | Target account and permission mapping | Compare the synced catalog with the provider assignment options. |
| Request denied | First matching rule, group membership and default action | Check earlier matching rules before widening access. |
| Approval conflicts | Current request state and most recent decision | Refresh before taking action. Another reviewer may have acted. |
| Approved but missing at the provider | Worker result, provider audit and failed messages | Reconcile actual provider state before retrying. |
| Access remains after expiry | Scheduled invocation, revoke worker, credentials and dead-letter queue | Escalate privately and verify the provider-side assignment directly. |

## Pause new access

Disable intake for the affected provider. Keep workers, provider credentials, schedules and queues available while grants are outstanding. For Google and Oracle, keep the executor provisioned. For GitHub, keep the App installation and workers available. For leased AWS accounts, use the [sandbox runbook](../runbooks/aws-sandbox-isb.md).

Before rollback or teardown, reconcile pending actions, confirm removals and retain required audit evidence. See [Recovery and removal](../setup.md#recovery-and-removal).

## Share a reproducible issue

Include the release revision, provider type, sanitized steps and expected result. Replace request IDs, account numbers, group names and email addresses with synthetic values. Never attach state files, saved plans, full log exports or tokens. Use a private channel for security reports.
