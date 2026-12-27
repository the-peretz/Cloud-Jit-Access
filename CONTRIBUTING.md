# Contributing

Start with the [offline quickstart](README.md). Use synthetic fixtures. Include a regression test for each changed permission, expiry or recovery path. Explain what happens when a request is retried, denied or revoked. Keep logs, credentials, workspace identifiers, state, plans and local configuration out of patches.

| Path | Responsibility |
| --- | --- |
| src/core | Policies, approvals, provider catalog and grants |
| src/security | Identity evidence, authorization and protected policy |
| src/api and src/handlers | HTTP and Slack entry points |
| src/services and src/lanes | Provider operations, scheduling and cleanup |
| src/github_jit | Experimental GitHub authority and worker logic |
| web | React console, unit tests and Playwright flows |
| infrastructure/terraform and deploy/hook | Hosting and release resources |

Run the full Python suite with `.venv/bin/python -m pytest -q`. In web, use `npm run build` and the tests in the quickstart. For infrastructure, run `terraform fmt -check`, `terraform init -backend=false` and `terraform validate` in infrastructure/terraform. Scan with `gitleaks dir . --redact` and inspect the staged diff before committing.

Submit focused pull requests with the commands run, observed results, remaining gaps, and rollback considerations. Never run an untrusted pull request with deployment credentials. Follow the [code of conduct](CODE_OF_CONDUCT.md).
