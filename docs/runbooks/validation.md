# Provider validation and SCIM troubleshooting

## Offline drills

From the project root with Python dependencies installed, run `python -m scripts.validation`. This requires no credentials. Exit 0 means every invariant held. Exit 1 means at least one failed.

* OCI reserves three slots, GCP ten and Azure five. With all slots modeled as occupied, the production hold path must return false on a synthetic throttle while the other lane still answers. With one slot free, inject a read timeout and then require recovery. Expect six synthetic warning logs and all boolean checks true. The drill checks one synchronous invoke, no retries, a six-second payload deadline with ten seconds remaining and a bounded SDK timeout. It does not measure deployed throughput.
* The script reads literal reservations, defaults and upper bounds from Terraform. API defaults to five provisioned slots and main to two. During a version shift, add all old and new allocations for each function. Maximum overlaps of 34 and 48 must stay below reservations of 35 and 50 respectively. Review actual version allocations, extra retained versions, regional quota and concurrent demand separately before a release.

On failure hold rollout. Check lane routing, time limits, throttles, spillover and pending work. Check for stale version allocations and reconcile through the release procedure. Change durable limits through Terraform review. Repeat both directions after remediation.

## Operator-only reads

Use an approved existing read-only session. Confirm the target environment, provider configuration, table overrides and region independently. No grants, account synchronization, token creation, agent vending or writes are requested. Normal SDK and lane authentication still apply. Keep identifiers out of shared logs and shell history. Pass no secrets on the command line.

Run only selected rows. Repeat `--target` for compatible targets sharing the same session. For example, with local variables set by the operator in a trusted shell,

```sh
python -m scripts.validation --live --confirm --timeout 30 \
  --target "gcp:${DEPLOYMENT_ACCOUNT}" --target "agent:${DEPLOYMENT_ACCOUNT}"
```

The account suffix must match the current 12-digit STS caller account. For AWS use the actual Organizations reader account in the selected partition. For other cloud and agent checks use the deployment account in us-east-1. Set `JIT_RELEASE_PROJECT` or `TF_VAR_project_name` to match Terraform for custom function names. Set `CONFIG_TABLE` if overridden.

| Target prefix | Read and prerequisites |
| --- | --- |
| aws | Active Organizations accounts via ListAccounts with an existing commercial session in us-east-1. |
| aws-gov | Run separately with an existing GovCloud Organizations reader in us-gov-west-1. |
| alicloud | Configured Resource Directory reader with ListAccounts and GetResourceDirectory. |
| tencent | Configured Organization reader with DescribeOrganizationMembers. |
| gcp | Read exclusions from Config and list projects through the enabled GCP lane live alias. |
| azure-primary, azure-dev, azure-research | Verify subscription discovery separately for each enabled tenant through the shared Azure lane live alias. |
| oci | Read configured tenancies from Config and enumerate directory users through the enabled OCI lane live alias. No configured tenancy can yield empty evidence. |
| github | Experimental. Use a positive numeric organization ID instead of the account. Resolve its login with the existing read-only GitHub probe token configured through `SSM_GITHUB_JIT_PROBE_TOKEN_<ORG_ID>`. Check for unintended fallback to unsuffixed credentials before the probe. |
| agent | Read GetFunctionConfiguration on the agent-vend live alias. Run shared readiness locally against its manifest and deployed variable names with operator Scan access to the kill-switch table. |

Lane checks need GetItem and narrowly scoped InvokeFunction. Tencent and Alicloud need their configured SDK credentials, including read/decrypt permission if supplied via SSM. The agent check skips optional role-assumption probes. It verifies configuration and flag readability under the operator identity. It cannot certify runtime IAM, deployed code parity, grant policy, credential delivery or revocation.

Each row runs in a quiet subprocess for 1–120 seconds (default 30). Output follows target order. Only `success` counts as verified. Exit 1 indicates at least one other result. Exit 2 indicates invalid arguments.

* `empty` means no qualifying evidence. Check scope, filters and tenancy configuration.
* `inconclusive` means an empty Tencent or Alicloud result could mask SDK failure. Verify permissions and provider health independently.
* `unavailable` means missing evidence, timeout or worker launch failure. Check prerequisites and connectivity.
* `failed` means a rejected, malformed or unsuccessful check. Verify caller account, read authorization and alias health before retrying.

## SCIM diagnostics

Inspect the trusted directory boundary logger `src.api.scim.wirelog.outcome` at INFO. A record such as `scim PATCH Groups 4xx` includes only a method, resource family and status class. `Other` covers unmatched labels and failures before routing. Existing mutation records have no status. Keep bodies, paths, headers, errors and personal identifiers out of incident notes.

For 4xx verify connector authorization, schema and supported patch operations using synthetic data. For 5xx check protected table access, Lambda health and throttling. A 2xx response can coexist with an enqueue failure. Check static enqueue errors, revoke backlog and the authorized audit trail before concluding deprovisioning succeeded.

## Separately approved end-to-end canary

1. Record authorization, owner, test identity, allowed target, minimum permission, expiration, rollback and stop conditions. Capture baseline access.
2. Submit through the normal requester workflow. Verify denial before approval and have an independent approver check the exact scope. For agents confirm the scoped client, subject, session limit and provider support. For experimental GitHub verify installation scope and direct baseline.
3. After approval perform one permitted harmless read and verify a forbidden operation remains denied using policy simulation. Keep any agent credential in the approved client only. Check issuance audit without copying secrets.
4. Revoke or expire access, verify return to baseline and denial of renewal, and confirm cleanup, audit and notifications. Account for existing session lifetime. If access persists, stop further canaries, contain through the [operations runbook](operations.md) and escalate to the owner.
