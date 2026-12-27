# Release review

**Status — local development preview. For evaluation in isolated accounts.** No GitHub remote, cloud rollout, live grants or Slack deliveries were used for this migration.

## Capability inventory

| Area | Included | Verification required before production use |
| --- | --- | --- |
| Slack, console, API | Modal, catalog, roles, requests, approval, denial and audit | Workspace installation, browser sign-in and independent approver |
| Identity | JumpCloud, configurable OIDC broker, OAuth, directory and SCIM handlers | Provider interoperability, provisioning and failure recovery |
| AWS and GovCloud | Identity Center adapter and partition-specific controls | Permission sets, partition separation and end-to-end expiry |
| Tencent and Alibaba Cloud | CAM and Cloud SSO adapters | Account sync, grants and provider-side removal |
| GCP and OCI | Optional isolated executors, drift and cleanup | Federation, tenancy configuration, disable intake during active leases |
| GitHub JIT | Experimental authority, broker, sync, grant, revoke and reconciliation | Shared deployment and privilege review, pilot, rollback |
| Agents and sandbox | API keys, temporary credentials, confirmation and lease workers | Scope ceilings, identity binding and deprovisioning |
| Operations | Terraform, Lambda image, hook, queues, alarms and scheduler | Fresh account install, backup, rollback and teardown |

All live integrations in this edition are experimental. The export deliberately leaves behind private state, deployment values, organization workflows, account seeds, one-off migrations, operator drills, original artwork and fonts. Public tests replace private deployment contracts with checks for opt-in configuration and read-only CI. References in inherited comments to private operations documents or build targets are historical context. Follow [the public setup guide](setup.md).

## Release checks

- Run the read-only [CI workflow](../.github/workflows/checks.yml) on a clean checkout. Review failures and skipped tests before tagging.
- Scan the exact release tree, reachable Git history and built assets with Gitleaks. Inspect ignored files and third-party notices. Never upload a working directory containing local state or credentials.
- Configure branch protection, required checks and private vulnerability reporting before inviting contributors.
- Before production use, rehearse installation, administrator recovery, provider-specific revocation, rollback and teardown in a dedicated pilot.
