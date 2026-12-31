# Scheduled access reviews

Reviews are off by default. Enable them through the existing Terraform root only after verifying identity bindings. The following example assumes an existing dedicated IAM role in the deployment account.

```hcl
access_reviews = {
  schedule = "rate(15 minutes)"
  reviewers = {
    ReviewAlice = { email = "alice@example.org", slack_id = "U01ABCDEFGH" }
  }
}
```

Use one role per human, with a trust policy limited to that person's federated identity. Verify both identifiers against the directory. Terraform resolves the dedicated IAM role ARN and grants that principal permission to invoke only its matching Lambda alias. The worker trusts the alias from Lambda's invocation context. **Anyone with wildcard invoke rights can impersonate a reviewer.** Before enabling, check effective permissions across the account. Restrict each reviewer to their alias, reserve unqualified invocation for EventBridge, and exclude direct review table access, alias administration and role changes. Never share or reassign roles. Remove a departing reviewer's role access immediately, then remove the mapping. Protect the Terraform state and Lambda configuration as directory data.

## Scope and timing

Choose an interval shorter than the grants you need to catch. The default schedule when configured is daily. Each UTC EventBridge delivery scans the access requests table using projected, strongly consistent pages. A grant must be in approved, granted or finalizing status with a recorded grant time at or before the scheduled instant, a future expiry and complete requester, approver and permission details. Retiring, revoked, malformed, pending, GitHub authority and agent session records are excluded. This is a review of broker records. It cannot detect provider drift or grants that start and end between runs.

A `grant_pending` request may already confer access. The [revocation and listing contract](../src/core/grants.py) includes it in `ACTIVE_GRANT_STATUSES` so administrators can find and revoke potential access while the provider operation is unresolved. Even with `granted_at` and `expires_at`, the timestamps alone cannot confirm that the assignment succeeded. [Grant reconciliation](../src/services/grant_reconciliation.py) can still be waiting for provider confirmation or propagation. Only a confirmed status can enter a review.

For a stuck or unexpected pending request, check reconciliation alerts and the provider assignment against the request ID, principal, account and permission. Keep reconciliation and expiry active. Never edit the status or replay the grant to force a review. Escalate uncertainty through [operations](runbooks/operations.md). If access must end, have an administrator use the revoke operation below immediately with the request ID and incident reference, then verify removal after any in-flight operation settles. Do not wait for a campaign. Otherwise the next campaign can capture the grant if confirmed and still unexpired.

The worker writes one review per scheduled instant and request ID. Retries within 24 hours preserve existing decisions. A scan is not an atomic point-in-time snapshot. Monitor EventBridge failed invocations and Lambda errors, duration and throttles. Each run reads the full table and must finish within five minutes. Investigate partial campaigns before relying on them.

## Operator procedure

Use the AWS profile for your dedicated role and the deployment region. Obtain your alias ARN from Terraform output `access_review_aliases`. Run from the repository root. The list command streams JSON lines across pages. Treat the output as sensitive.

```sh
python -m scripts.access_review --alias "$ALIAS_ARN" list
python -m scripts.access_review --alias "$ALIAS_ARN" certify "$REVIEW_ID" --reason "Ticket 123 still requires Reader"
python -m scripts.access_review --alias "$ALIAS_ARN" flag-for-revocation "$OTHER_REVIEW_ID" --reason "Ticket 456 closed"
```

Assign each campaign to a reviewer independent of both requester and approver. Check the current business need, account, provider, permission and expiry. Prioritize open rows with `overdue=true`. Reviews are due halfway to expiry or after 24 hours, whichever comes first. An undecided review has `overdue=true` from `due_at` up to but excluding `expires`. At grant expiry the row remains available as evidence with `expired=true` and `overdue=false`. A decision clears the overdue flag immediately. Times other than the original ISO timestamps are Unix seconds. Changed, revoked, expired and already-decided grants reject decisions. Certification never extends access.

**A flag requires manual follow-up.** Immediately hand the request ID, review ID and reason to an authorized administrator. Use the [existing admin revoke operation](../src/api/routers/admin_actions.py) with admin authentication and `approvals:write`, sending `POST /v1/grants/{request_id}/revoke` with a JSON reason referencing the review. Verify terminal status, provider removal and audit evidence. Escalate failures through [operations](runbooks/operations.md). Record closure in the ticket. Neither decision modifies the grant.

Keep credentials and sensitive ticket contents out of reasons. Each review retains one decision, reason, role, mapped identity and timestamp. The worker hides records after 90 days from campaign start. DynamoDB TTL removes them asynchronously and backups follow their own retention. Preserve required evidence before disabling the feature, which plans destruction of the review table.
