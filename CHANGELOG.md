# Changelog

## Unreleased

- Added an [offline installation preflight](docs/wiki/First-install.md), deferred console page loading, aggregate request exports and approval timing from paired audit events.
- Added optional Terraform settings for [independent access reviews](docs/access-reviews.md), [sensitive role approvals](docs/risk-approvals.md) and [SIEM delivery](docs/siem.md).
- Reduced sensitive operational logging, added [solo-maintainer protection](infrastructure/github/README.md) and required pilot evidence for stable publication. See the [implementation notes](docs/superpowers/specs/2026-12-28-roadmap.md) for scope and limits.

- Updated the Lambda image to Python 3.15 on Amazon Linux 2023. CI retains the Python 3.11 suite for development and adds adapter checks on 3.15.
- Updated React, React Router and the web test tools. Use Node.js 22.x (22.22.2+), 24.x (24.15.0+) or 26+ and run `npm ci` and `npx playwright install chromium` in `web`.
- Updated the AWS, Google, Alibaba and Random Terraform providers. Read the [upgrade notes](docs/runbooks/upgrades.md#dependency-upgrade-checks) before changing existing infrastructure.
- Added opt-in [signed distribution](docs/wiki/Distribution.md), optional GitHub controls, issue forms and [installation diagnostics](docs/wiki/Troubleshooting.md). Existing operators can keep publication disabled and follow the [upgrade runbook](docs/runbooks/upgrades.md).
- Added manual image publication with persistent SHA reservations and Terraform-managed initial account seeding.
- Added offline provider drills, opt-in integration checks, Terraform lint targets and SCIM status logging that omits directory identifiers.
- Added local release notes, platform upgrade checks and isolated DynamoDB restore verification.
- Initial self-hosted export with Slack, web, API, agent workflows and cloud access workers.
- Opt-in provider selection and configurable OIDC broker settings.
- Experimental GitHub repository access with separate authority and workers.
- Example configuration and an offline verification workflow.
