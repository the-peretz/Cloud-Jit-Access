# Reporting a security issue

Use the repository’s private vulnerability reporting form under Security → Report a vulnerability when available. If the form is unavailable, request a private channel from the maintainer without disclosing the issue publicly. Do not include live credentials, customer data, or access logs.

Include the affected revision, prerequisites, affected access boundary, impact and a minimal reproduction using fake accounts. Please allow maintainers to investigate privately before disclosure. No release has been designated for production support.

## Operational privacy

Use synthetic records when reporting problems. SCIM mutation diagnostics record only operation and resource labels. Other service logs, directory tables, request histories, policy provenance and provider audit events may identify users, accounts and repositories. Limit access, define retention before onboarding, and review exports for personal data. Treat saved plans, state and backups as confidential. Keep application credentials in the designated secret stores. Revoke any exposed credential before cleaning up copies.

For signature mismatches, stop installation. Compare the expected repository, version and commit with [distribution verification](docs/wiki/Distribution.md). Report suspected tampering privately with the public artifact name and verification step that failed. Exclude state, plans and production data. For routine configuration errors see [Troubleshooting](docs/wiki/Troubleshooting.md).
