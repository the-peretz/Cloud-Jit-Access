# Public platform parity

Port the reviewed feature delta into the standalone public deployment. Exclude deployment values, organization identities, secrets and operational records. Preserve all existing public features, manual release gates and disabled vendor defaults. No live deployment.

16. Revocation reliability — Poll AWS deletion until confirmed, retain pending and failed grants. Add bounded overdue sweeps with distinct observation and automatic revocation flags, stale retry paging, async queue and alarms.
17. Credentials and API keys — Expire keys after at most 90 days. Canonicalize boundary paths. Gate offboarding revocation separately. Refresh rotated Slack and cloud credentials without logging values.
18. Catalog and drift protection — Reject unsafe permanent roles, preserve eligible roles, reject incomplete listings and truncated coverage, reconcile quotas, added roles, expired sessions and GCP bindings.
19. Azure multi-tenant access — Share isolated lane infrastructure across configurable tenant slots with federated identity, subscription catalogs, explicit time limits for elevated roles, human approvals, drift checks and Slack and web selection. Keep all tenants disabled by default.
20. GitHub organizations — Use per-organization routing, installation credentials, picker and isolated snapshots. Update API version, bound catalog growth, parallelize orphan scans and require explicit operator confirmation for recovery.
21. GitHub web and MCP — Gate web and MCP independently, require authenticated human identity and immutable authority records, reject nested request input, monitor tool failures and display request status.
22. GitHub team membership — Filter eligible teams by access rules across Slack, web and MCP. Bind approval to exact target, preserve existing membership, schedule expiration and reconcile failures with dedicated workers.
23. Console authorization — Support none, read and edit for eight areas. Enforce API routes, prevent privilege escalation and preserve existing roles, including public analytics and review controls.
24. Operational resilience — Add delivery, canary, drift, sync and certificate alarms. Bound Slack retries and request reads. Expose WAF and API capacity, GCP lane capacity and picker monitoring safely through Terraform.
25. Architecture and CI — Break runtime import cycles and guard regressions. Smoke-import the Lambda image before publication and cover deterministic pytest sharding on native runners. Retain public runtime and lockfiles.
26. Distribution verification — Document all provider flags, examples, failure recovery and permissions. Exercise the synthetic interactive demo and Wiki links. Require pilot evidence including Azure for stable releases. Build a new unsigned local RC from the verified commit.
