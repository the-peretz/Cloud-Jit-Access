# Install the Slack app

[Wiki home](Home.md) · [Terraform installation](../setup.md) · [First install](First-install.md)

Use **one Slack app in one pilot workspace**. Create it before the initial Terraform rollout so the trusted boundary can load its credentials. After rollout, update that same app with its real API Gateway URL. Keep access intake closed until the pilot passes.

## 1. Create and install the app

1. Open [Your Apps](https://api.slack.com/apps) and choose **Create New App → From a manifest**. Select the pilot workspace and the JSON tab.
2. Paste the contents of [slack-app-bootstrap.json](../../slack-app-bootstrap.json). This version has the bot, App Home and required scopes, with no HTTP callbacks. Review the permissions, create the app and install it in that workspace. Obtain administrator approval if required.
3. Record the app ID and workspace ID. Set Terraform’s `slack_workspace_id` to the workspace ID. Set `initial_access.approval_channel` to a private channel ID, invite the bot to that channel and configure the initial administrators.
4. Use your private secret manager workflow to store these AWS Systems Manager Parameter Store **SecureString** values in the deployment account in `us-east-1`.

| Slack app settings | Parameter name |
| --- | --- |
| OAuth & Permissions → Bot User OAuth Token | `/cloud-access-bot/slack-bot-token` |
| Basic Information → App Credentials → Signing Secret | `/cloud-access-bot/slack-signing-secret` |

Never paste either value into a manifest, Terraform input, GitHub issue or CLI argument. If the app already exists, export its current manifest privately, verify its identity and review any customizations before updating. Skip bootstrap for existing installations.

## 2. Connect the deployed endpoint

Finish the reviewed [Terraform rollout](../setup.md#build-and-deploy). From the repository root, select the correct initialized state, then run the following read-only commands in Bash.

```sh
umask 077
SLACK_DIR="$(mktemp -d)" || exit 1
export SLACK_MANIFEST_FILE="$SLACK_DIR/manifest.json"
terraform -chdir=infrastructure/terraform output -raw slack_app_manifest > "$SLACK_MANIFEST_FILE" &&
  python3 scripts/slack_manifest.py
terraform -chdir=infrastructure/terraform output -raw slack_events_url
```

Stop on any error. Compare all four callback URLs in the checked JSON to the last command’s output. They must share the exact gateway ID and case-sensitive `/Prod/slack/events` path. The [source template](../../slack-app-manifest.json) contains a placeholder. Never import it directly.

Open **App Manifest** in the original app, paste the checked JSON, inspect the diff and save. Confirm **Event Subscriptions** reports a verified URL. Reinstall if Slack requests it, then confirm the stored bot token is current. The bot needs no Socket Mode token. Remove the temporary file when finished.

## Update an existing installation

An app installed without `groups:history` must be updated and reinstalled: apply the checked manifest as in step 2, choose **Reinstall to Workspace**, approve the new permission and confirm that the stored bot token is current. Until then a GitHub approval prompt whose first post failed cannot be recovered. A prompt already marked for an operator stays that way until you follow the [recovery runbook](../runbooks/github-jit-approval-post.md). The approval channel must be private.

## Optional Slack CLI checks

The [get-manifest hook](../../.slack/hooks.json) runs a Python standard-library checker. It reads only the selected manifest. Run these commands at the repository root with the [Slack CLI](https://docs.slack.dev/tools/slack-cli/) installed.

```sh
# Before rollout, preview the initial app without signing in.
SLACK_MANIFEST_FILE=slack-app-bootstrap.json slack manifest info --source local --skip-update

# After step 2, use the exported file in the same shell.
slack manifest info --source local --skip-update
```

The hook rejects a missing selection, placeholder URLs, mixed endpoints and changes to the expected scopes or configuration. It cannot establish ownership of a gateway. Compare against the trusted Terraform state before saving.

For [Slack-side validation](https://docs.slack.dev/tools/slack-cli/reference/commands/slack_manifest_validate/), sign in to the intended workspace with `slack login`, then run `slack manifest validate` with the file still selected. Confirm the target if prompted. Validation sends the manifest to Slack. Apply reviewed changes through the app settings above. Terraform hosts the Lambda code. No Slack-hosted deployment is needed.

```sh
rm -f -- "${SLACK_DIR:?}/manifest.json"
rmdir "$SLACK_DIR"
unset SLACK_MANIFEST_FILE SLACK_DIR
```

## Pilot and troubleshooting

| Capability | What to check |
| --- | --- |
| `commands` | Run `/cloudaccess request` and confirm the picker opens. Test search and interactive buttons. |
| `chat:write` | Confirm a test message reaches the private approval channel and an approver can update it. |
| `users:read` and `users:read.email` | Verify directory lookup for a pilot user. |
| `im:history` and `message.im` | Send a direct message to the bot and check the help response. |
| `groups:history` | Lets the bot find a GitHub approval prompt in the private approval channel before posting again. See [approval prompt recovery](../runbooks/github-jit-approval-post.md). |
| `app_home_opened` | Open the app’s Home tab and verify the dashboard appears. |

If verification fails, compare the gateway URL and stage, then check that both parameters exist and the signing secret belongs to the same app. The boundary verifies Slack’s signature and timestamp before returning the [URL challenge](https://docs.slack.dev/apis/events-api/using-http-request-urls/). A 401 indicates a rejected request. Keep signature checks enabled. Investigate timeouts through gateway and boundary metrics without logging the request body or credentials. If the slash command is missing, check the full manifest, app installation and workspace. For channel errors, verify membership and the configured channel ID.

Run `python -m pytest -q tests/test_slack_manifest.py tests/security/test_slack_boundary.py` to exercise the Terraform rendering expression, CLI hook and signed requests with synthetic data.
