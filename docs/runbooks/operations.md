# Operations and recovery

## Triage

From the checkout root, activate the project environment. Verify the approved AWS profile, account and region against the incident record. Set `AWS_PROFILE` and `AWS_DEFAULT_REGION`. Check table overrides. Use local names only. Emergency changes reject ARN overrides for the switch and announcement configuration tables. Restore planning rejects ARNs throughout the active inventory.

For custom deployments, export `JIT_RELEASE_PROJECT` and `JIT_RELEASE_MAIN` matching Terraform's `project_name` and `main_lambda_function_name` independently. Each falls back to its corresponding `TF_VAR_project_name` or `TF_VAR_main_lambda_function_name` environment variable, then the Terraform default. Local tfvars files are not read. The project also sets the default boundary API keys table name. Both health and the observer resolve the same six live aliases from this environment. If specifying the observer targets explicitly, supply all six because any `--function` replaces the defaults.

```sh
python -m scripts.observe_kill_switch --expect false \
  --function "$JIT_RELEASE_MAIN" --function "$JIT_RELEASE_PROJECT-revoke" \
  --function "$JIT_RELEASE_PROJECT-api" --function "$JIT_RELEASE_PROJECT-agent-vend" \
  --function "$JIT_RELEASE_PROJECT-grant-worker" --function "$JIT_RELEASE_PROJECT-slack-boundary"
```

Use this observation only during the approved self-test below. Change `--expect` to `true` after restoration. Use a read-only role with DynamoDB Query on audit, GetItem on GitHub catalog, Scan on kill switches, DescribeTable and DescribeContinuousBackups on application tables, and InvokeFunction limited to the readiness-capable live aliases.

```sh
python -m scripts.operations health
python -m scripts.operations backups
```

Health is the default. It invokes the six standard live aliases with the readiness action. Exit zero means the report was produced. Inspect individual results.

* Sync covers Tencent, Alibaba Cloud, AWS, AWS GovCloud, OCI, GCP and each Azure slot. Compare the latest audited outcome with the six-hour schedule at 02/08/14/20 UTC. More than seven hours is stale. Check the last outcome even when stale. The audit lookup covers 24 hours with a page cap.
* Set `GITHUB_ORGANIZATIONS` to the deployed comma-separated `id:login` pairs in order and `GITHUB_TEAM_ORGANIZATION_ID` to the designated ID if configured. Without organizations GitHub health is unknown. Catalog and identity each show the oldest publication across organizations. Check team freshness separately. Investigate after three missed five-minute intervals. Check GitHub sync partial-failure alarms and rate limits.
* Active storage only verifies table availability. Check Slack delivery and directory refresh, SCIM push history and sandbox lease reconciliation separately. Confirm a sandbox assignment with ISB before retrying any ambiguous operation.
* Unknown includes absent, disabled, inaccessible or malformed evidence. Check region, IAM, deployed names, scheduler and logs. A successful sync or readiness response cannot prove a grant or revocation succeeded. Verify provider state, expiry queues and failed cleanup before reopening intake. Share only status, UTC times and logical names.

## Sync and offline drills

After approval, an authorized console operator can queue one account sync via the console (`POST /v1/admin/account-sync`). Check `GET /v1/admin/account-sync` for cooldown and outcomes. Wait at least five minutes before another request. Check each affected stage and picker publication. Preserve last good data on incomplete fetches. Respect retry guidance and investigate the failing stage before repeating a write.

Run the synthetic suite without cloud credentials or network dependencies.

```sh
AWS_EC2_METADATA_DISABLED=true AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1 \
  python -m pytest -q tests/test_operations.py tests/github_jit/test_client.py tests/services/test_isb_client.py
```

Nine provider fixtures exercise successful sync, throttling during discovery and a persistence timeout after discovery. Expect one failed audit outcome, skipped publication and continued healthy peers on each fault. The GitHub and ISB client suites exercise validation, throttling and incomplete pages. Verify ambiguous writes stay unresolved until reconciled.

## Emergency controls and rollback

Get approval for each change and its Slack announcement. Set `EXPECTED_ACCOUNT` and `EXPECTED_REGION` independently from the incident record. Verify the existing switch snapshot. Check the flag in `src/core/flags.py` and its consumers. Preserve revocation and cleanup. A worker routing flag may change execution paths without stopping grants.

The following drill uses only the registered self-test. Run each write separately after approval. Use a non-sensitive incident reference for the reason.

```sh
python -m scripts.operations kill platform.kill_switch_selftest --reason "$INCIDENT" \
  --account "$EXPECTED_ACCOUNT" --region "$EXPECTED_REGION" --confirm kill:platform.kill_switch_selftest
python -m scripts.observe_kill_switch --expect false
python -m scripts.operations health
```

A false self-test can also mean the switch cache failed to load. Confirm the stored kill, check read errors and compare the pre-drill baseline. The observer targets 60 seconds with a 90-second timeout. A write can succeed despite NOT ANNOUNCED. Notify operations manually in that case. Keep raw observer errors private.

```sh
python -m scripts.operations unkill platform.kill_switch_selftest \
  --account "$EXPECTED_ACCOUNT" --region "$EXPECTED_REGION" --confirm unkill:platform.kill_switch_selftest
python -m scripts.observe_kill_switch --expect true
```

For a real incident select the approved registered flag and match the confirmation exactly. Verify the specific affected operation independently. The observer covers only the self-test. Unkill restores the Terraform rollout value. For a release regression, hold intake, identify the last known good revision, follow [release procedures](../release.md) with a reviewed rollback plan, verify live readiness and queued work, then separately authorize reopening. Reconcile in-flight grants and revocations against provider state.

## Backup and isolated recovery

For [access reviews](../access-reviews.md), set `ACCESS_REVIEWS_TABLE` to the deployed table name (`<project_name>-access-reviews`) before running backups, restore planning or upgrade restore verification. A non-null `TF_VAR_access_reviews` already selects this table using the project name above. The explicit table name takes precedence. Local tfvars files are not read. Confirm that `access_reviews` appears in the backup report whenever enabled. For disabled deployments leave both variables unset. Supply local names only. The SIEM exporter shares the audit log table and adds no separate table.

Terraform enables point-in-time recovery (PITR) on all application DynamoDB tables. The additional 11 tables include requests, accounts, configuration, identity caches, deprovision markers and baselines. Review the plan for in-place changes and check regional continuous backup storage charges before applying. Stop on unexpected replacement. Protection begins after enablement. It cannot recover earlier data. Restores incur restoration and ongoing table storage costs. Check the backup inventory after apply and before recovery. Investigate disabled or unknown coverage. The bootstrap lock table is outside this inventory.

Select a known good UTC time inside every required window. Set `RESTORE_AT` to an ISO timestamp with timezone and `TARGET` to a unique unused `recovery-` name with a lowercase incident suffix. Limit access to recovery operators and exclude the prefix from all application roles, automation, streams and event consumers before creation.

```sh
python -m scripts.operations restore-plan access_requests "$TARGET" "$RESTORE_AT" \
  --account "$EXPECTED_ACCOUNT" --region "$EXPECTED_REGION"
```

Review the printed AWS CLI command. It only plans a restore. Verify account and region again, confirm the target is absent with DescribeTable (only ResourceNotFound is evidence of absence), and obtain separate approval before running that exact command. Never pipe output to a shell. DynamoDB restores to a new table. Never delete an existing target, change application configuration, import the copy over a managed resource or replay restored requests.

```sh
aws dynamodb wait table-exists --table-name "$TARGET" --region "$EXPECTED_REGION"
aws dynamodb describe-table --table-name "$TARGET" --region "$EXPECTED_REGION" \
  --query 'Table.{State:TableStatus,Restoring:RestoreSummary.RestoreInProgress,Keys:KeySchema,Indexes:GlobalSecondaryIndexes[].IndexStatus}'
```

Verify ACTIVE, restore complete, source and time, encryption, index schemas, restricted access, TTL and backup settings. Compare aggregate counts and sampled records with historical audit evidence in the isolated environment. Check related tables for consistency, current revocations, tombstones, expiry and deprovision markers. Never resurrect credentials or grants. Record discrepancies, elapsed recovery time and data gap. Require a separate reviewed repair plan and approval for any production change. After retention review, obtain cleanup approval and verify deletion of the isolated copy only.
