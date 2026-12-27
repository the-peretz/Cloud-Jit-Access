# Cloud JIT Access

Request a temporary cloud role from Slack or a web console, route the request to an approver, and record when access ends. Operators host the service in their own AWS account.

**Development preview.** Deploy with [Terraform](docs/setup.md) in a dedicated AWS account. No live deployment or provider grant has been verified in this edition. [Release checks and support matrix](docs/release.md)

## How access works

1. A user opens the request form with `/cloudaccess request` or signs into the console.
2. The service matches the identity to the directory, evaluates policy and records the requested account, role and duration.
3. An authorized approver accepts or denies the request. Provider workers apply approved grants and track expiry.
4. Revocation and reconciliation handle expiry, early removal and uncertain provider responses. Administrators can inspect the audit trail.

The API also supports agent workflows, temporary credentials, API keys and directory provisioning. AWS sandbox leases and experimental GitHub repository roles have separate lifecycles. GitHub workers use dedicated credentials and share the platform Terraform state and image.

## Try it without a cloud account

Use Python 3.11, uv and Git. Run these commands from a checkout. The tests below use synthetic identities and mocked services.

```sh
uv venv --python 3.11
uv pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q tests/test_public_export.py tests/core/test_public_providers.py tests/api/test_public_oidc.py
.venv/bin/python -m pytest -q tests/core/test_approvals.py tests/core/test_approvals_provider_disabled_e2e.py tests/services/test_scheduler.py
```

The second command group exercises approval, denial, retries, and revocation after a provider is disabled. To see the browser flows, use Node.js 22.12+ and npm.

```sh
cd web
npm ci
npm run test:run -- --maxWorkers=1
npx playwright install chromium
npx playwright test e2e/smoke.spec.ts --workers=1
```

Playwright builds the console and serves it on loopback with mocked API responses. The default development configuration expects a local API on port 8000 for interactive use.

## Operate and contribute

- [Installation and configuration](docs/setup.md) covers hosting, identity, provider onboarding and teardown.
- [Contribution guide](CONTRIBUTING.md) describes the offline checks and repository layout.
- [Security reporting](SECURITY.md) explains how to report a concern privately.
- [Apache License 2.0](LICENSE) applies to this project. See [NOTICE](NOTICE) and [third-party materials](NOTICE.md).
