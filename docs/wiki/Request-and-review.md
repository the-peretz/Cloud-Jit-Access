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

Access lasts for the shortest of the role maximum, the time the requester chose and any time set at approval. Some Azure roles are also limited by their access rule. The Slack approval message shows the duration, or “Role maximum (N hours)” when the requester chose none.

If another reviewer acts first, reload the request and check the current decision. A stale action can return HTTP 409. Avoid repeating it blindly.

## Confirm access and expiry

Approval and successful assignment are separate events. Check **Home → My active access** and the expiry time. If approval succeeded but the role is missing, give the operator the request ID through a private channel.

When access to a private GitHub repository ends, directly or through a team, GitHub can delete the person's forks of it. Push work to the original repository or keep a local clone before the access ends.

After expiry, check **Recently ended**. During a pilot, also have an operator confirm removal at the provider. **Request again** starts another request subject to the current rules.

## Interpret console metrics

Apply filters before choosing **Download aggregate CSV**. Only loaded pages count. If the file says `coverage,partial`, load the remaining pages or resolve the fetch error and export again. Even `coverage,filtered` covers only the current filters and visible scope. Keep downloads private.

- **Requests → Access summary** counts unique requests by provider. Granted hours run from grant to scheduled expiry, falling back to approved hours if expiry is absent. Check the missing-duration count. A four-hour grant revoked after one hour can still contribute four hours. This cannot measure actual usage.
- **Audit log → Approval latency** is available to administrators. The median uses one interval per request, from creation to the first subsequent manual or automatic approval. It includes no provisioning time. Filtering to approvals alone drops creation events. Clear the action filter and widen the date range across both events, then check valid and unmatched counts. An empty `median_seconds` means no valid pairs.

See the [summary and CSV calculations](../../web/src/lib/requestAnalytics.ts).

## Other kinds of access

- GitHub requests use a separate repository catalog. A missing repository is a reason to check the App installation and catalog sync.
- An AWS sandbox is a leased account. Check **My sandbox** and use the [sandbox runbook](../runbooks/aws-sandbox-isb.md) for cleanup problems.
- Agent requests use a separate confirmation flow. See [Agents and API](Agents-and-API.md).

## Try a tenant or organization request

* **Azure** — Choose the configured tenant slot in Slack or the console. Confirm the subscription ID, select Reader for one hour and check the reviewer's view of the tenant and role. Compare the assignment with the recorded baseline at expiry.
* **GitHub repository** — Select the organization when prompted, then a repository and `read`. Verify the organization and repository IDs before approving. Check direct access separately from access inherited through teams.
* **GitHub team** — Select an eligible team and request temporary membership. Review the repositories this grants before deciding. Track the request to expiration, then check membership directly. If a target is missing, check [provider settings](Providers.md), catalog freshness and [team policy](Policy-and-identity.md#team-membership-policy).
