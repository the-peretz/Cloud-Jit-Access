# Agents and API

[Wiki home](Home.md) · [Policy and identity](Policy-and-identity.md) · [Providers](Providers.md)

The REST API supports the console and integrations. MCP clients use `POST /mcp` on the API domain. Tool availability depends on the authenticated principal, authorized scopes and enabled providers. Start with discovery using a test identity.

## Sign-in for registered clients

A client registers itself at `POST /oauth/register` and needs no credential to do so. It then acts with the access of whoever signs in through it, so the service asks that person first.

1. `/oauth/authorize` shows a page with the name the client chose and the host that will receive the result of the sign-in. Check both. The name is not verified.
2. **Continue** goes to the identity provider. **Cancel** ends the sign-in and sends nothing to the client.
3. The sign-in must finish in the same browser that pressed **Continue**. Start again from the client if the browser blocks cookies, the link was opened elsewhere or more than ten minutes passed.

The console sign-in does not show this page. Register redirect URIs with a plain host: no user information or percent escapes, and punycode for international domain names. The client must start at the API domain advertised by discovery, because the browser cookies belong to that host.

## Request access for a person

An authorized client can use the following [MCP tools](../../src/api/mcp_tools.py). This example describes a sequence of calls, using synthetic values.

| Step | Tool | What to check |
| --- | --- | --- |
| 1 | `list_accounts` | Find the intended provider and account ID. |
| 2 | `list_roles` | Confirm that the role is offered for that account and check its duration ceiling. |
| 3 | `request_access` | Supply the provider, account, role and a specific reason. Keep the returned request ID. |
| 4 | `get_request_status` | Follow the decision using the same request ID. |
| 5 | `list_my_access` | Check the resulting access and expiry. |

Example arguments for `request_access` after discovery confirms the role and duration are valid:

```json
{
  "provider": "aws",
  "account": "123456789012",
  "role": "ReadOnlyAccess",
  "justification": "Inspect the staging deployment for DEMO-42",
  "duration_hours": 1
}
```

The service derives the requester from the authenticated identity. Console, API, MCP and agent access requests are filed only for the Slack account that carries that address. If a stored match no longer does, Slack is asked again, and the request is refused if the addresses still differ. Approval tools have separate authorization checks. An agent connector cannot use the human approval path to authorize its own work.

## Request a scoped agent session

The [agent tools](../../src/api/mcp_agent_tools.py) require an agent OAuth connector and appropriate scopes. Available catalogs cover AWS, GovCloud, Tencent and Alibaba when configured.

1. Use `list_agent_scopes` to inspect the permitted scope IDs for the target.
2. Call `request_agent_access` with the account, the smallest useful set of scopes and a reason the owner can evaluate. The owner receives a Slack confirmation.
3. Check `get_request_status`. A pending request still needs a decision. Reuse its ID. The access rules are checked again when the owner confirms and when an administrator approves. A deny at either step closes the request with the reason. If the rules cannot be read at administrator approval, nothing is decided and the administrator can try again.
4. Once approved, use `get_agent_session_credentials` only in the intended execution environment. Check expiration before starting a long task.

Keep credential responses out of model transcripts, shell history, logs, screenshots and issue reports. If the client cannot keep credentials private, stop at request status. Test denial and expiry before allowing an agent to run unattended.

Revoking an agent session refuses new credentials at once, but does not recall credentials already issued. They keep working until their own expiry: up to one hour after issue for read access and 30 minutes for write access. For an agent session, the revoke response and the `grant.revoked` audit entry carry `issued_credentials_expire_at`, the latest recorded expiry, which may already be past. It is absent when no issuance is recorded; a failed ledger write or a request still in progress at the moment of revocation is not included. `issued_credentials_unreadable` means the ledger could not be read, so assume the full lifetime.

## API key rotation

API keys expire at most **90 days** after creation. An earlier stored expiry wins. Replace keys with missing or invalid dates. For delegated console issuance limit scopes to `requests:read` and `requests:create`. Provision the replacement privately, test the intended operation, then revoke the old key and confirm rejection. Review `flag_api_keys_revoke_on_offboarding` before enabling SCIM deactivation and deletion revocation. A group unbind can trigger removal and rebinding does not restore keys.

## GitHub over MCP

Use a person's own OAuth session. With [GitHub intake and MCP enabled](Providers.md), call `list_github_repositories` then `request_github_access`, or `list_github_teams` then `request_github_team_access`. Use exact IDs from discovery and flat tool arguments. API keys and agents cannot submit these requests. Team requests over MCP always need another person's approval. Follow status before retrying after a timeout and investigate repeated tool failures in boundary logs.
