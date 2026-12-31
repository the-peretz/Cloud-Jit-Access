# Expiry backstop

Match request ID, approval, expiry, schedule and effective access. Keep executors, credentials and expiry schedules available. Investigate stale retries, pending deletions and status-write failures separately. For AWS and GovCloud permit `sso:DescribeAccountAssignmentDeletionStatus` and test `flag_revoke_aws_confirm_deletion` so pending and failed deletions remain visible. Compare provider state before any retry. Verify overlapping and preexisting access first.

A permanent grant has no expiry, so the sweep reports each one still open once a day. To stop new ones, review and enable `flag_grants_refuse_permanent_roles` per [access drift](access-drift.md).

Review `flag_revoke_expiry_verify_close` and `flag_revoke_expiry_retry` in isolation. The `<project>-sweep-grant-invariants` schedule invokes the sweep every 15 minutes on the revoke live alias. It exists in every installation and does nothing while `flag_revoke_expiry_sweep` is off. Start with `flag_revoke_expiry_sweep` for observation. Inspect overdue approved grants before enabling bounded automatic retries with `flag_revoke_expiry_sweep_auto_revoke`. Both runtime flags `revoke.expiry_sweep` and `revoke.expiry_sweep_auto_revoke` must be active for automatic action. Disable automatic action first if results diverge.

## Revoke async-failure queue

The live alias sends exhausted asynchronous invocations to `<project>-revoke-async-failures` after up to two retries or six hours of event age. Any visible message within five minutes triggers the depth alarm. Triage before the 14-day retention limit. Use a restricted terminal with access only to this queue. Payloads may contain user_email. Keep output private and track the incident and message ID.

```sh
aws sqs receive-message --queue-url "$QUEUE_URL" --max-number-of-messages 1 --wait-time-seconds 10 --visibility-timeout 300
```

Inspect requestPayload and failure context. For expiry, inspect the grant and use authorized console revocation if still due. For SCIM, rerun the approved deprovisioning flow and verify key and grant removal. For sync, idle checks, sweeps and drift reports verify the last successful run and rerun the affected task after correcting the cause. Never replay the entire failure envelope. Record the outcome and confirm it independently. Delete only the handled message with its current receipt handle.

```sh
aws sqs delete-message --queue-url "$QUEUE_URL" --receipt-handle "$RECEIPT_HANDLE"
```

Confirm no visible, delayed or in-flight messages remain and check the next scheduled execution. As a last resort only, consider `aws sqs purge-queue` after every message has been recorded and resolved, producers are quiescent and the incident owner approves irreversible removal.
