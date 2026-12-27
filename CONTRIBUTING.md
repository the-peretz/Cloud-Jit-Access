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

## Getting help

Follow [Troubleshooting](docs/wiki/Troubleshooting.md) before filing a bug. Use the issue forms for synthetic reproductions and proposals. Review is voluntary. Report suspected vulnerabilities privately per [SECURITY.md](SECURITY.md).

On forks, update the issue and pull request templates to point at your own reporting instructions and review the README badge. Run Offline checks before considering [distribution](docs/wiki/Distribution.md). Keep publication and deployment variables unset until independent reviewers and protections are in place. A contributor needs neither deployment credentials nor release permissions.
