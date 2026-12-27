# Cloud JIT Access wiki

Cloud JIT Access manages time-limited access from the first request through removal. Pick a guide based on what you need to do.

| I want to… | Start here |
| --- | --- |
| See the console without connecting a cloud account | [Getting started](Getting-started.md) |
| Prepare and verify a pilot deployment | [First install](First-install.md) |
| Request a role or review someone else's request | [Request and review](Request-and-review.md) |
| Understand where identities, policies and credentials are handled | [Architecture](Architecture.md) |
| Install the Slack app and connect the Terraform endpoint | [Slack setup](Slack-setup.md) |
| Set up OIDC sign-in and SCIM directory sync | [Identity setup](Identity-setup.md) |
| Decide who can request a role and when approval is needed | [Policy and identity](Policy-and-identity.md) |
| Connect AWS, GovCloud, Tencent, Alibaba, Google, Oracle or GitHub | [Providers](Providers.md) |
| Connect an MCP client or evaluate temporary agent credentials | [Agents and API](Agents-and-API.md) |
| Investigate a missing role, failed grant or overdue revocation | [Operations](Operations.md) |

![Console showing active and recently ended access](../images/access-dashboard.png)

### Before your first pilot

Start with one non-production target, a read-only role and separate requester and approver identities. Record existing permissions before the test. After expiry, compare the provider's assignments with that baseline. An audit entry alone cannot establish that access ended.

[Terraform installation](../setup.md) · [Release checklist](../release.md) · [Security reporting](../../SECURITY.md)

## Installation and releases

[Diagnose installation problems](Troubleshooting.md) or [verify signed distribution files and images](Distribution.md).
