# Cloud JIT Access

[![Offline checks](https://github.com/the-peretz/Cloud-Jit-Access/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/the-peretz/Cloud-Jit-Access/actions/workflows/checks.yml)
[![License Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-3454a4)](LICENSE)

**Give people and agents temporary access to cloud resources.** Request a role from Slack or the web console, decide who can approve it, and track the grant through expiry and removal. You host the platform in your AWS account.

[Interactive demo](https://the-peretz.github.io/Cloud-Jit-Access/) · [Platform wiki](docs/wiki/Home.md) · [Try it locally](#try-it-without-a-cloud-account) · [Terraform installation](docs/setup.md) · [Slack setup](docs/wiki/Slack-setup.md) · [Security](SECURITY.md)

Choose **Walkthrough** in the browser demo to request, approve and expire a fictional grant. This standalone simulation uses synthetic data and resets on reload. It never connects to your identity provider or cloud accounts.

> **Development preview.** The automated checks use simulated services. Live cloud grants, identity integrations and recovery still need an isolated pilot. [Review the verification checklist](docs/release.md).

![Cloud JIT Access dashboard showing an active AWS role, its expiry and a recently ended grant](docs/images/access-dashboard.png)

*The console shows what you can use now, when access ends and which roles you can request again. Both screenshots use synthetic accounts and identities.*

## From request to removal

Imagine a developer needs to inspect a failed deployment in a staging account. They can use a read-only role for the investigation and let the grant expire when the work is done.

1. **Request.** Open **Requests → New request** or type `/cloudaccess request` in Slack. Select the provider, account and role, then explain the task.
2. **Decide.** Ordered access rules determine eligibility. An authorized reviewer can approve or deny the request. Administrators can also configure automatic approval for eligible requests.
3. **Grant.** A provider worker applies the assignment. The requester can check **Your access** for the active grant and its expiry.
4. **Remove and verify.** Scheduled or early revocation removes temporary access. Operators use the audit log and provider records to investigate failed or uncertain outcomes.

![New request dialog showing provider, account, role and justification in dark mode](docs/images/new-request.png)

[Walk through a request](docs/wiki/Request-and-review.md) · [Understand rule order](docs/wiki/Policy-and-identity.md) · [Troubleshoot removal](docs/wiki/Operations.md)

## Identity and directory management

Administrators can use **Identity & access** to test an approved OIDC provider before activating it, issue and revoke SCIM tokens, and search synchronized users and group memberships. Delegate [eight console areas](docs/wiki/Policy-and-identity.md#delegate-console-access) independently and [rotate API keys](docs/wiki/Agents-and-API.md#api-key-rotation) within 90 days. Terraform provides the initial sign-in configuration and controls which issuers the console can use.

[Connect your identity provider](docs/wiki/Identity-setup.md) · [Review policy rules](docs/wiki/Policy-and-identity.md)

## What you can connect

| Integration | What it manages |
| --- | --- |
| AWS and AWS GovCloud | Identity Center assignments with separate partition configuration |
| Tencent Cloud and Alibaba Cloud | Workforce access through CAM and Cloud SSO, plus optional agent roles |
| Google Cloud and Oracle Cloud | Dedicated provider workers using Google federation and Oracle identity groups |
| Microsoft Azure | Subscription roles for Primary, Dev and Research through one federated executor |
| GitHub, experimental | Multi-organization repository roles and temporary team membership through GitHub Apps |
| AWS sandbox | Account leases with a separate cleanup lifecycle |
| REST API and Model Context Protocol (MCP) | Account and role discovery, requests, status checks and scoped agent access |

The platform starts with provider intake disabled and a deny-by-default access policy. Choose the integrations you need using the [provider guide](docs/wiki/Providers.md). See the [Azure federation guide](infrastructure/vendors/azure/README.md), [GitHub rollout](docs/wiki/Providers.md#github-repository-and-team-access) and [tenant and team walkthroughs](docs/wiki/Request-and-review.md#try-a-tenant-or-organization-request).

## Architecture

```mermaid
flowchart LR
    Slack[Slack] --> Entry[Request handlers]
    Web[React console] --> API[API Gateway]
    Client[REST and MCP clients] --> API
    API --> Entry
    Entry --> Policy{Eligible?}
    Policy -->|No| Deny[Record denial]
    Policy -->|Yes| Review[Approval decision]
    Review -->|Approved| Grant[Grant worker]
    Review -->|Denied| Deny
    Grant --> Target[Cloud provider]
    Grant --> Expiry[Scheduled cleanup]
    Expiry --> Revoke[Revoke worker]
    Revoke --> Target
```

Terraform provisions the AWS hosting stack. Python Lambda functions process requests and provider operations. DynamoDB stores configuration, requests and audit records. CloudFront serves the React console. The diagram follows a typical cloud request. [Explore the architecture](docs/wiki/Architecture.md) for identity boundaries, GitHub access and deployment details.

## Try it without a cloud account

Use Git, Python 3.11 and uv. From a new checkout, run these tests with synthetic identities and mocked services.

```sh
git clone https://github.com/the-peretz/Cloud-Jit-Access.git
cd Cloud-Jit-Access
uv venv --python 3.11
uv pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q tests/test_public_export.py tests/core/test_public_providers.py tests/api/test_public_oidc.py
.venv/bin/python -m pytest -q tests/core/test_approvals.py tests/core/test_approvals_provider_disabled_e2e.py tests/services/test_scheduler.py
```

To try the interactive first install, use a desktop with Chromium, npm and Node.js 22.x (22.22.2+), 24.x (24.15.0+) or 26+. Dependency downloads need network access.

```sh
cd web
npm ci
npx playwright install chromium
npm run demo
```

Playwright opens an offline browser with synthetic administrator data at a loopback address. Close the window to exit. Follow [First install](docs/wiki/First-install.md) from bootstrap and identity through provider drafts, Terraform review and verification. Use synthetic inputs only. The checklist records manual confirmations in memory. See [Getting started](docs/wiki/Getting-started.md) for headless tests and Terraform validation.

Run `make doctor` for an offline installation preflight with synthetic inputs. Check a private console export with `python3 -m scripts.doctor --config platform.tfvars.json --json`. A draft alone will flag missing deployment inputs. See [First install](docs/wiki/First-install.md#run-the-offline-preflight) for remediation and separate live checks.

## Operate and contribute

- [Troubleshooting](docs/wiki/Troubleshooting.md) covers installation and recovery.
- [Signed distribution](docs/wiki/Distribution.md) explains how to verify release artifacts when available. Publication is opt-in and separate from AWS deployment.
- [Platform setup](docs/setup.md#guided-first-install) covers profiles, live connection checks and catalog ownership.
- [Upgrade runbook](docs/runbooks/upgrades.md) covers release notes, preflight, smoke checks and isolated recovery.
- [Release guide](docs/release.md) covers protected manual releases, independent GitHub workers, rollback and emergency promotion.
- [Operations runbook](docs/runbooks/operations.md) covers health evidence, emergency controls, backup inventory and isolated restore.
- [Installation guide](docs/setup.md) covers hosting, deployment, secret references and teardown.
- [Agent guide](docs/wiki/Agents-and-API.md) explains how to separate human requests from agent credentials.
- [Contributing](CONTRIBUTING.md) describes the repository and test commands.
- [Security policy](SECURITY.md) explains how to report a concern privately.

Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party materials](NOTICE.md).
