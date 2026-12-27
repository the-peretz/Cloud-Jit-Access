---
name: cloud-jit-operations
description: Triage Cloud JIT Access sync, readiness, kill switches and DynamoDB recovery, and rehearse incidents offline.
---

Work from the checkout root. Read `docs/runbooks/operations.md`. Start offline. Run the mocked drills there when live evidence is unavailable. Never infer live status from tests.

For authorized read access, check the approved profile, account, region and table overrides. Use `python -m scripts.operations health` for readiness and integration evidence, and `python -m scripts.operations backups` for restore windows. Health invokes live readiness and reads metadata and audit records. Report only logical names, statuses and UTC times. Distinguish stale evidence and unavailable checks. Omit raw errors, rows, credentials, identities and account identifiers.

Before any mutation, obtain explicit approval for that action, environment and scope. Confirm the incident reference, impact, rollback and verification. This includes sync, killing or restoring a flag, announcements, deployment rollback, Terraform apply, isolated restore, data repair and cleanup. A kill can also post to Slack. Never enable a flag to test it, bypass the CLI confirmation or replay a grant after an ambiguous result.

Produce a restore plan for review only. Require a separate approved execution with a fresh isolated target, restricted access and a verified UTC window. Never overwrite an active table or repoint a service. Keep durable changes in Terraform. Record remaining unknowns and the next verification step.
