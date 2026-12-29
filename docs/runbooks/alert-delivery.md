# Alert delivery

## 1. Confirm recipients

Confirm the SNS subscription for `ops_email`. If using AWS Chatbot, check both `ops_chatbot_slack_team_id` and `ops_chatbot_slack_channel_id`. Verify each alarm's actual actions. Some alarms send email only and have no OK notification.

## 2. No recipient

For `ops-alert-undelivered`, locate `cloud_access.ops_alert.undelivered`, contact the on-call owner through an independent channel and recover the underlying incident. Verify Slack installation, token refresh, workspace, admin IDs and DM access. Respect rate limits. Confirm receipt of the full alert after repair.

## 3. Partial delivery

For `ops-alert-partial` check `cloud_access.ops_alert.partial` and identify the failed destination. Verify the current `admin_users` roster independently before changing it. Confirm another operator received the incident and reconcile suppressed duplicates.

## 4. Capacity

Compare WAF blocks, API Gateway throttles and 429s with Lambda throttles, concurrency, duration and picker item size. Check route-specific limits before increasing capacity. Investigate projection items above 240 KB before reaching 300 KB. Inspect approved projection data for excess fields and test any compression or sharding change offline.

## 5. Certificate expiry

For `acm-platform-days-to-expiry` below 30 days check ACM renewal status and DNS validation CNAMEs for the site and API. Involve the zone owner, verify renewed certificate association and test HTTPS on both endpoints.

## 6. Weekly canary

Expect `ops-alert-canary` Monday at 08:00 UTC. Confirm receipt on each configured channel. If missing or arriving unexpectedly, inspect scheduler execution, SetAlarmState permission, alarm history, SNS delivery failures and channel configuration. Check the return to OK in CloudWatch and repeat the delivery check after repair.
