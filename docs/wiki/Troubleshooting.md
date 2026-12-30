# Installation troubleshooting

[Home](Home.md) · [Installation](../setup.md) · [Operations](Operations.md)

Start in a clean checkout. Use synthetic examples in issues and keep credentials,
logs, plans, state and production data private. For a suspected vulnerability,
follow [SECURITY.md](../../SECURITY.md).

## A prerequisite or provider installation fails

From the repository root, check Python 3.11, Node.js 22.x (22.22.2+), 24.x (24.15.0+) or 26+, Terraform 1.9+
within 1.x and the tools below. Follow the [quickstart](../../README.md) to
create the virtual environment. Provider installation needs network access.

```sh
git --version
uv --version
.venv/bin/python --version
node --version
npm --version
terraform version
aws --version
docker --version
jq --version
terraform -chdir=infrastructure/terraform init -backend=false -lockfile=readonly -input=false &&
  terraform -chdir=infrastructure/terraform validate
```

For a checksum mismatch, compare the root's committed `.terraform.lock.hcl`
against the reviewed revision. Check OS, architecture and mirror configuration.
Have maintainers review missing platform hashes before updating locks. For a
remote state lock, identify the active writer and wait for it to finish. Verify
the backend key and account with the operator before investigating stale locks.
Keep locking enabled and use separate keys for [vendor roots](../../infrastructure/vendors).

## The first apply stops on Lambda concurrency

An error saying a function's reserved concurrency "decreases account's UnreservedConcurrentExecution below its minimum value" means the account's Lambda concurrency limit is too low. [Check and raise the limit](../setup.md#check-the-lambda-concurrency-limit), then plan and apply again.

## A provider or role is missing

```sh
.venv/bin/python -m pytest -q tests/core/test_public_providers.py tests/api/test_public_oidc.py
```

Check [provider onboarding](../setup.md#provider-onboarding). Intake starts closed.
Review `jit_providers` for AWS, Tencent and Alibaba, then directory membership,
account mappings, role catalog and access rules. GovCloud has its own switch.
Provision Google, Oracle and Azure lanes before enabling intake. For Azure check
the selected tenant, trusted source domain, federation subject, role definition
and duration ceiling. Follow [provider sync](../runbooks/provider-sync.md) for
a stale subscription list. For GitHub check each App installation, catalog,
workers and grant flags separately. Verify the designated team organization,
blocked parents and matching [team rule](Policy-and-identity.md#team-membership-policy).
Check the web or MCP switch if the target appears only in Slack.
A public distribution variable cannot open role intake.

## Slack fails URL verification or requests return 401

In the authorized deployment account, compare SecureString names, region,
key permissions and app ownership privately. Check both Slack parameters and
the broker secret reference. Never print secret values. From initialized state
compare the endpoint below with all four callbacks in the deployed manifest.

```sh
terraform -chdir=infrastructure/terraform output -raw slack_events_url
.venv/bin/python -m pytest -q tests/test_slack_manifest.py tests/security/test_slack_boundary.py
```

Follow [Slack setup](Slack-setup.md) to validate the exported manifest, check
`/Prod/slack/events` case and confirm Event Subscriptions verification. Check
the signing secret and timestamp validation. Keep signature checks enabled.

## A Slack form fails and the application logs nothing

The Slack endpoint's web ACL may have blocked the request before it reached the
application. Check the blocked entries in the `aws-waf-logs-<project_name>` log
group and note the rule that matched. Request body rules of the common rule set
only count; other rules block.

## OIDC sign-in or SCIM sync fails

Follow [Identity setup](Identity-setup.md). Compare the exact issuer, allowed
endpoint hosts and API callback `/oauth/callback`. Check the verified email
claim and run **Start sign-in test** before activation. Keep an administrator
session open for **Restore Terraform sign-in**. For SCIM check the base URL
ending in `/scim/v2`, bearer token and assigned pilot group. Push from the
identity provider, refresh the directory and inspect provisioning events.

## GitHub gates block a release

Maintainers can run `make github-check` locally. For a skipped publication
inspect `DISTRIBUTION_ENABLED`, protected main, the latest push checks on the
reviewed SHA and the independent environment approval. For signature or digest
errors stop and repeat [distribution verification](Distribution.md) in a fresh
directory with the trusted signer. For AWS promotion gates use the separate
[release guide](../release.md).

## Recovery after a failed change

Pause intake while preserving expiry workers, queues and provider credentials.
Reconcile ambiguous assignments directly before retrying. In a reviewed operator
session follow the [operations runbook](../runbooks/operations.md) for
`python -m scripts.operations health` and `python -m scripts.operations backups`.
Use the [upgrade runbook](../runbooks/upgrades.md) to rehearse isolated restore
and [alias recovery](../release.md#recover-one-alias) for a compatible version.
Confirm provider removals before reopening intake.
