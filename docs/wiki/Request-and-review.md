# Request and review access

[Wiki home](Home.md) · [Policy and identity](Policy-and-identity.md) · [Operations](Operations.md)

## Example investigation

A deployment to a staging account failed. The engineer needs to inspect the resources involved. The team has configured a read-only role for that account and requires a second person to approve it.

1. Open **Requests → New request** or use `/cloudaccess request` in Slack.
2. Choose the provider. Search by account name or ID and confirm the target before selecting a role.
3. Pick the narrowest role that covers the task. Check its duration limit. Some roles use a configured default.
4. Give the reviewer a concrete reason, such as “Inspect the failed deployment in staging for ticket DEMO-42.” Keep secrets and customer data out of the reason.
5. Submit once. Use **Requests** to follow the decision. If the browser loses the response, check the list before submitting again.

![The console request form in dark mode](../images/new-request.png)

The screenshot uses an administrator fixture. Ordinary users request for themselves. Administrators may also see a requester field.

## Review a pending request

Confirm the requester's identity, the exact account, the role, the time needed and the reason. If read-only inspection is sufficient, ask for a narrower request instead of approving an administrative role. Use a separate approver. Record an actionable reason when denying a request.

If another reviewer acts first, reload the request and check the current decision. A stale action can return HTTP 409. Avoid repeating it blindly.

## Confirm access and expiry

Approval and successful assignment are separate events. Check **Home → My active access** and the expiry time. If approval succeeded but the role is missing, give the operator the request ID through a private channel.

After expiry, check **Recently ended**. During a pilot, also have an operator confirm removal at the provider. **Request again** starts another request subject to the current rules.

## Other kinds of access

- GitHub requests use a separate repository catalog. A missing repository is a reason to check the App installation and catalog sync.
- An AWS sandbox is a leased account. Check **My sandbox** and use the [sandbox runbook](../runbooks/aws-sandbox-isb.md) for cleanup problems.
- Agent requests use a separate confirmation flow. See [Agents and API](Agents-and-API.md).
