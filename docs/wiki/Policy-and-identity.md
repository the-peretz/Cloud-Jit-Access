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

## Change policy safely

The [Terraform baseline](../../infrastructure/terraform/runtime.tf) seeds fresh tables with an explicit administrator inventory and a deny default. Use the protected application interface for later policy changes. If an edit conflicts with another administrator's update, reload and review the new order before saving again.

Review [eligibility logic](../../src/core/policies.py), [workflow matching](../../src/core/workflows.py) and [approval handling](../../src/core/approvals.py) when designing a change.
