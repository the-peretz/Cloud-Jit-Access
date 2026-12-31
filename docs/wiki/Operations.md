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

## Review existing grants

Scheduled reviews are off by default. Before enabling [`access_reviews`](../../infrastructure/terraform/access_reviews.tf), bind each human to a dedicated IAM role and verified email and Slack ID. Allow invocation only on that role’s matching Lambda alias from `access_review_aliases`. Wildcard invoke rights allow reviewer impersonation. Reserve unqualified invocation for EventBridge and restrict table writes and alias changes.

Choose an interval shorter than the grants. The scan can miss short grants and provider drift. GitHub authority records, agent sessions and `grant_pending` are excluded. A pending grant may already confer access. Check the provider immediately and keep reconciliation and expiry running.

As an independent reviewer, use your dedicated AWS profile and deployment region. Set `ALIAS_ARN` to your alias. Inspect the private list and flag a review only after confirming the need has ended.

```sh
python -m scripts.access_review --alias "$ALIAS_ARN" list
python -m scripts.access_review --alias "$ALIAS_ARN" flag-for-revocation "$REVIEW_ID" --reason "DEMO-42 closed"
```

**A flag does not revoke access.** Immediately send the request ID, review ID and reason privately to an administrator with `approvals:write`. The administrator must call `POST /v1/grants/{request_id}/revoke` with a reason referencing the review and verify terminal status, provider removal and audit evidence. Certification never extends access. See [scheduled access reviews](../access-reviews.md) for certification, deadlines and retention.

## Send redacted events to a SIEM

Export defaults to off. Configure one or two HTTPS webhooks in [`siem_destinations`](../../infrastructure/terraform/siem.tf). Supply the trusted host and secret ARN only. Store the URL and authorization header in Secrets Manager outside Terraform. Keep both out of logs and shell history.

Each webhook sends only `event_id`, `event_time`, `action` and an optional recognized `provider`. Actor, account, request and details stay out of the payload. Restrict stream access because the source images contain full records. Persist and deduplicate by `event_id` (also the `Idempotency-Key` header) before returning a 2xx response. A timeout can cause duplicate delivery.

Watch iterator age and each destination’s failure queue. The queue holds metadata only. Follow [SIEM recovery](../siem.md#delivery-and-recovery) promptly while stream records remain available.

## Pause new access

Disable intake for the affected provider. Keep workers, provider credentials, schedules and queues available while grants are outstanding. For Google and Oracle, keep the executor provisioned. For GitHub, keep the App installation and workers available. For leased AWS accounts, use the [sandbox runbook](../runbooks/aws-sandbox-isb.md).

Before rollback or teardown, reconcile pending actions, confirm removals and retain required audit evidence. See [Recovery and removal](../setup.md#recovery-and-removal).

## GitHub repository grants paused for cleanup

An approved repository request that waits with `last_reason` `cleanup_behind` (log `github_jit.authority.cleanup_unhealthy`) means the five-minute reconciliation sweep has not reported for ten minutes, has not run yet after a first install, or reported three or more stalled removals. A removal is stalled when it is more than 30 minutes late. For its first 24 hours it counts whether or not it is held for manual review or being retried, because every failed attempt sets that hold. After 24 hours a removal held for review no longer counts; one that is not held still does. A grant answered with an invitation does not count while it is held for review. Fewer than three stalled removals pause only new grants for their own person and repository, and so does each older held one. Removal keeps running. Check the sweep's `github_jit.reconcile.sweep_alert` and `pass_degraded` log lines, and clear what they name. The request is tried again every five minutes and expires 24 hours after approval; nobody needs to submit it again. A removal whose access is already gone is closed with [this runbook](../runbooks/github-jit-resolve.md). Team requests are not gated by this status.

## Share a reproducible issue

Include the release revision, provider type, sanitized steps and expected result. Replace request IDs, account numbers, group names and email addresses with synthetic values. Never attach state files, saved plans, full log exports or tokens. Use a private channel for security reports.

## Respond to alarms

* Check [alert delivery and weekly canary](../runbooks/alert-delivery.md) and [sync failures and credentials](../runbooks/provider-sync.md).
* Investigate [expiry and async failures](../runbooks/expiry-backstop.md) and [access drift](../runbooks/access-drift.md) before closing a grant.
* For GitHub inspect [snapshot retention](../runbooks/github-catalog-retention.md) and follow [repository unfreeze](../runbooks/github-jit-unfreeze.md) only after reconciling the direct role. Close a grant whose access is already gone with [resolve](../runbooks/github-jit-resolve.md).
