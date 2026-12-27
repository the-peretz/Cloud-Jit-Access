# Changelog

## Unreleased

- Added opt-in [signed distribution](docs/wiki/Distribution.md), optional GitHub controls, issue forms and [installation diagnostics](docs/wiki/Troubleshooting.md). Existing operators can keep publication disabled and follow the [upgrade runbook](docs/runbooks/upgrades.md).
- Added manual image publication with persistent SHA reservations and Terraform-managed initial account seeding.
- Added offline provider drills, opt-in integration checks, Terraform lint targets and SCIM status logging that omits directory identifiers.
- Added local release notes, platform upgrade checks and isolated DynamoDB restore verification.
- Initial self-hosted export with Slack, web, API, agent workflows and cloud access workers.
- Opt-in provider selection and configurable OIDC broker settings.
- Experimental GitHub repository access with separate authority and workers.
- Example configuration and an offline verification workflow.
