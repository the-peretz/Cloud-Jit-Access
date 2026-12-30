# GitHub approval prompt recovery

Use when operators are told that a GitHub approval prompt could not be posted or confirmed (`pending_approval_post_missing`), or when approvers click a prompt and are refused because the bot does not recognise the message. GitHub requests can only be decided from that prompt. An unapproved request expires 48 hours after submission, so act within that time.

In the alert, `grant_id` is the request's intent ID. The sweep raises it when a request waiting for approval has had no recorded prompt for ten minutes.

## Fix the cause

* The bot has the `chat:write` and `groups:history` scopes and was reinstalled after any scope change. See [Slack setup](../wiki/Slack-setup.md#update-an-existing-installation).
* The configured approval channel is private and the bot is a member of it.
* The stored bot token is current.

## Inspect the post claim

The bot records each prompt attempt in the `CloudAccess-EvidenceReplay` table. This read changes nothing.

```sh
aws dynamodb get-item --region "$AWS_REGION" --table-name CloudAccess-EvidenceReplay \
  --consistent-read --key "{\"replay_key\":{\"S\":\"APPROVAL_POST#$INTENT_ID\"}}"
```

| Claim | Meaning |
| --- | --- |
| `unresolved` is true | The bot stopped trying. Use one of the two actions below. |
| `state` is `pending` without `unresolved` | The bot will try again by itself. Wait for the next five-minute sweep. |
| `state` is `complete` | A prompt is recorded. Nothing to do. |
| No item | No attempt was claimed. Check the configured channel and the boundary logs for `github_jit.followup.approval_channel_invalid`. |

## Run one action

Both are direct invocations of the trusted boundary function (`<project_name>-slack-boundary`, alias `live`) by an operator allowed to call `lambda:InvokeFunction` on it. Search the approval channel first to see whether a prompt for this request is there.

**The prompt is in the channel.** Record it. Take the message timestamp from **Copy link**: `p1712345678123456` in the link is `1712345678.123456`.

```sh
aws lambda invoke --region "$AWS_REGION" --function-name "$PROJECT_NAME-slack-boundary" --qualifier live \
  --cli-binary-format raw-in-base64-out \
  --payload "{\"action\":\"github_jit_resolve_approval_post\",\"intent_id\":\"$INTENT_ID\",\"ts\":\"$MESSAGE_TS\"}" \
  /dev/stdout
```

**No prompt is in the channel.** Allow one more post. The bot searches the history again first and records an existing prompt instead of posting a second one.

```sh
aws lambda invoke --region "$AWS_REGION" --function-name "$PROJECT_NAME-slack-boundary" --qualifier live \
  --cli-binary-format raw-in-base64-out \
  --payload "{\"action\":\"github_jit_authorize_repost\",\"intent_id\":\"$INTENT_ID\"}" \
  /dev/stdout
```

## Read the answer

`statusCode` 400 means the request was malformed and nothing was read or written. Otherwise check `outcome`.

| `outcome` | Response |
| --- | --- |
| `resolved` | The message is recorded. An approver can use it. |
| An object with `intent_id` and `status` | The follow-up ran after a repost was allowed. Check the channel for the prompt and inspect the claim again. |
| `not_unresolved` | No claim is waiting for an operator. Inspect it as above. |
| `not_our_approval_post` | That message is not this request's prompt from this bot. Check the timestamp and channel. |
| `missing_scope` | Slack refused the history read. Fix the scope or membership, then run the action again. |
| `no_channel` | Configure a valid approval channel. |
| `unsupported` | This release cannot follow up that kind of request. |
| `retry`, `busy` | Another writer moved first. Inspect the claim, then run the action again. |

`missing_scope` is only returned by the record action. After a repost, a refused history read leaves the claim `unresolved` again.

Confirm that the prompt shows in the channel and that the request leaves the waiting state once decided. If the request has already expired, ask the requester to submit again.
