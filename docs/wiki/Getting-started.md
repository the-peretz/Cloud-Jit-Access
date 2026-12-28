# Getting started

[Wiki home](Home.md) · [Architecture](Architecture.md)

## Choose an evaluation path

| Path | Requirements | What you can verify |
| --- | --- | --- |
| Browser | Node.js 22.x (22.22.2+), 24.x (24.15.0+) or 26+, npm, Chromium | Submit a request, try approval and inspect role visibility |
| Python | Python 3.11 and uv | Exercise policy, provider selection, approval and expiry against mocks |
| Terraform | Terraform 1.9+ and a compiled console | Check configuration and run simulated AWS plans |

Start from a [checkout of the repository](https://github.com/the-peretz/Cloud-Jit-Access). Run each command block from the repository root. Dependency installation requires network access. These checks need no live credentials.

For a hands-on session, follow [First install](First-install.md). The demo opens an isolated browser and waits until you close it.

## Explore the browser flows

```sh
cd web
npm ci
npx playwright install chromium
npx playwright test e2e/smoke.spec.ts e2e/create-request.spec.ts e2e/admin-approve.spec.ts --workers=1
```

Playwright supplies synthetic authentication and API responses. Add `--headed` on a desktop to watch Chromium. The new request case verifies the submission includes an idempotency key and the request appears after a refresh. The approval case also exercises a conflicting decision.

To generate light and dark screenshots locally, run the following from the repository root.

```sh
cd web
CAPTURE_SCREENSHOTS=1 npx playwright test e2e/screenshots.spec.ts --workers=1
```

Look under `web/screenshots/`. Inspect images before sharing them. Keep real tenant names, email addresses, request reasons and tokens out of documentation.

## Exercise the policy and provider logic

```sh
uv venv --python 3.11
uv pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q tests/core/test_public_providers.py tests/core/test_provider_surfaces_registry.py tests/core/test_approvals_provider_disabled_e2e.py
```

These cases check which providers appear and what happens when an operator disables a provider during a request.

## Validate infrastructure

```sh
(cd web && npm ci && npm run build)
terraform fmt -check -recursive infrastructure
terraform -chdir=infrastructure/terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=infrastructure/terraform validate
terraform -chdir=infrastructure/terraform test
```

The [mock plans](../../infrastructure/terraform/tests/public.tftest.hcl) cover private defaults, rejection of an empty administrator list and coexistence of all vendor options. They cannot verify a live provider's permissions or federation.

For an authorized pilot, follow [Terraform installation](../setup.md). The state bootstrap and deployment sections create billable resources.
