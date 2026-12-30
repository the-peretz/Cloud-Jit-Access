# GitHub repository unfreeze

Use only for a repository entitlement frozen for `pre_write_state_drifted`. Verify organization, repository and user numeric IDs against the incident. Confirm the target AWS account, table overrides and sync broker name in [the CLI](../../scripts/github_jit_unfreeze.py). With a custom Terraform `project_name`, set `JIT_RELEASE_PROJECT` or `TF_VAR_project_name` to it so the command calls that deployment's sync broker. Use an approved operator identity with STS caller identity, broker invocation and scoped DynamoDB access for inspection and the audited transaction. The broker token must be read-only. No GitHub role is changed by this command.

1. Resolve outstanding operations and grants. Wait at least 15 minutes after the last change. Inspect the stored and observed direct role in a private dry run.
2. Verify any difference with the repository owner. Confirm only the fingerprint returned by that run. Add `--accept-role-change` only after explicit approval to record a changed baseline.

```sh
python -m scripts.github_jit_unfreeze --key "$ORG_ID/$REPO_ID/$USER_ID" --reason "$INCIDENT_REASON"
```

```sh
python -m scripts.github_jit_unfreeze --key "$ORG_ID/$REPO_ID/$USER_ID" --reason "$INCIDENT_REASON" --confirm "$FINGERPRINT"
```

Confirm a successful audit record and compare effective access again. Exit 2 indicates a refusal. Exit 1 means investigate the unexpected failure before retrying. Keep output private.

| Refusal | Response |
| --- | --- |
| `reason_required`, `actor_and_reason_required` | Check incident justification and operator identity. |
| `team_key_has_no_freeze`, `invalid_entitlement_key`, `entitlement_not_found` | Verify repository key and deployment. Team memberships use separate reconciliation. |
| `not_frozen`, `unsupported_freeze_reason` | Stop and inspect the actual state with the owner. |
| `operation_active`, `grant_active`, `recently_changed` | Wait for settlement and a fresh observation. |
| `baseline_missing`, `baseline_unresolved`, `live_role_unresolved` | Reconcile the baseline and permissions independently. |
| `token_unavailable`, `token_not_read_only` | Repair sync broker access and permission narrowing. |
| `repository_unresolved`, `user_unresolved` | Verify installation access and identity mapping. |
| `plan_changed`, `role_change_not_accepted` | Rerun the dry run and repeat review before confirmation. |
