# Policy and identity

[Wiki home](Home.md) · [Request and review](Request-and-review.md)

## Establish the identity

Use [Identity setup](Identity-setup.md) for the administrator sign-in wizard, SCIM tokens, directory membership and recovery.

Configure the upstream identity provider and verified email claim through `identity` in the [platform inputs](../../infrastructure/terraform/terraform.tfvars.example). The console uses a public OAuth client. A confidential broker handles the upstream exchange. Keep its client secret in the configured SSM SecureString.

Use separate pilot identities for the requester and reviewer. Confirm email and Slack user mappings independently. If using SCIM, test group membership, removal and deactivation before relying on directory groups in rules. The [setup guide](../setup.md) lists the callback URLs and administrator bootstrap steps.

## Evaluate a rule

Rules run from top to bottom. The first match wins. Match criteria include the principal, provider, account, permission and optionally whether an agent initiated the request. The default applies when no rule matches.

Consider this example in evaluation order. These are conceptual rules for a pilot.

| Order | Match | Result |
| --- | --- | --- |
| 1 | A restricted group requests access to staging | Deny |
| 2 | An engineering group requests a read-only role in staging | Require approval |
| Default | Anything else | Deny |

A person in both groups matches rule 1. Moving rule 2 above rule 1 would change the decision. Test overlapping memberships before publishing a ruleset.

## Decide how an eligible request proceeds

Eligibility and approval are separate. The policy engine treats `allow` and `require_approval` as eligible. The approval path evaluates additional controls. A workflow cannot override an eligibility denial.

Start with automatic approval off and no workflows. Test an allowed request, a denial, an overlapping group and an unauthorized self-decision. Before enabling an automatic workflow, review every production account it might match and check behavior for missing group membership and long durations.

## Require human approval

Use the optional [Terraform input](../../infrastructure/terraform/variables.tf) `risk_approvals` to override automatic approval for eligible requests. Any one match is enough, even with a matching automatic workflow.

```hcl
risk_approvals = {
  permissions = ["*Admin*", "write"]
  accounts    = ["123456789"]
  max_hours   = 4
}
```

This sends a GitHub `write` request or any role on repository ID `123456789` to a human. A repository ID is numeric and is shown as `id` on the Repository line of the approval message. GitHub's node IDs (`R_...` or the older `MDEwOlJlcG9zaXRvcnk...` form) never match and are refused. Permission patterns ignore case. Account and repository IDs must match exactly. A five-hour request also needs review even if a workflow shortens it. Four hours alone does not trigger review. Missing cloud duration triggers this check, while GitHub resolves its protected role default first.

GitHub rechecks before execution authorization. If a previously automatic approval now requires a human, GitHub cancels the intent. Submit a new request. Existing grants and issued authorizations remain unaffected. Follow the [deployment and validation guide](../risk-approvals.md) to update all handlers together.

## Change policy safely

The [Terraform baseline](../../infrastructure/terraform/runtime.tf) seeds fresh tables with an explicit administrator inventory and a deny default. Use the protected application interface for later policy changes. If an edit conflicts with another administrator's update, reload and review the new order before saving again.

Review [eligibility logic](../../src/core/policies.py), [workflow matching](../../src/core/workflows.py) and [approval handling](../../src/core/approvals.py) when designing a change.

## Delegate console access

Review existing administrators and preserve recovery access before enabling `flag_console_roles`. Choose `none`, `read` or `edit` independently for eight areas.

| Area | Example permission |
| --- | --- |
| `api_keys` | View keys or issue and revoke scoped keys |
| `rules` | Inspect eligibility or change rules and automatic approval |
| `scim_tokens` | Review provisioning health or manage tokens |
| `account_sync` | Inspect status or queue a sync |
| `audit` | Inspect the audit log |
| `workflows` | View or reorder approval workflows |
| `requests` | Inspect all requests or decide and revoke access |
| `sandboxes` | Inspect or manage sandbox leases |

Treat edit on rules, SCIM tokens, workflows or requests as administrator-equivalent. Assign an auditor only audit read, verify the allowed API route and test denial of an unrelated write. Check existing analytics and access review permissions separately. See [route checks](../../src/security/console_permissions.py).

## Team membership policy

Use the rule-only provider `github-team`, the numeric team ID as account and `member` as permission. For example, allow one test group to request membership of team `100005` in the designated organization for one hour. Review effective repository access through parent teams. Require a different reviewer during the pilot. Teams are blocked by ID through `github_blocked_team_ids` and, only if configured, by the [name settings](Providers.md#github-repository-and-team-access). Verify blocked teams and descendants remain unavailable even with a matching rule. Approve only the exact team and requester presented. Verify existing members retain their membership after cleanup.

The team list records members only for teams with at most 100 direct members. A larger team is still offered, including to someone already in it, and the sync logs `github_jit.sync.team_members_unlisted`. Before adding anyone the broker reads membership from GitHub and refuses an existing direct member, so a temporary request does not end a standing membership. It reads at most 10,000 direct members, and reads them again after adding to confirm the result. Both reads share a 35-second limit: if the time left after the first read is not at least as long as that read took plus five seconds, the request fails without adding anyone. Requests for a very large team can fail this way, or because it exceeds 10,000 direct members.
