# Export audit events to a SIEM

Export is off by default. In the root Terraform module, set `siem_destinations` to a map of one or two destinations. Each consumes the audit table's DynamoDB stream independently. Reserve a stream reader for each destination. Account for other consumers before enabling both.

```hcl
siem_destinations = {
  security = {
    host       = "logs.example.org"
    secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:siem/security-ABCDEF"
  }
}
```

Create the secret outside Terraform in the stack account and region using the default Secrets Manager key. Its SecretString is a JSON object with `url` and `authorization` strings. For example, use `https://logs.example.org/events` and the full header value `Bearer <token>`. Keep both values out of Terraform, logs and shell history. Grant secret updates only to trusted operators. Use a public DNS name you trust and control. The URL must use HTTPS, exactly the configured lowercase hostname, no explicit port, user info or fragment, and a properly encoded path and query. The worker connects directly with certificate verification, follows no redirects, and reads the current secret for every attempt. Rotate it in Secrets Manager.

The worker posts one JSON object per INSERT. For example,

```json
{"event_id":"448abffa-a902-4d4e-86b7-ab8374ba2993","event_time":"2026-12-27T14:20:32.111222+00:00","action":"grant.created","provider":"aws"}
```

Only the original UUIDv4, UTC event time, recognized audit action and optional recognized provider leave the worker. Actor, details, account, session and request information are excluded. Keep the standalone action list synchronized with the audit writer when adding actions. The stream itself contains full new images. Restrict stream read and function invocation permissions accordingly.

## Delivery and recovery

Each destination has its own Lambda, execution role, mapping, and encrypted SQS failure queue. A new mapping starts at the earliest available stream record, which can replay up to 24 hours on an existing stream. Enabling a new stream does not export historical table rows. Accept any 2xx as success. The receiver should persist and deduplicate by `event_id` (also sent as `Idempotency-Key`) before acknowledging. Keep deduplication history through the entire manual replay window. A timeout after acceptance can cause duplicates.

Each invocation has a 25-second deadline and a four-second HTTP socket timeout. Secrets Manager has two attempts with two-second connect and three-second read timeouts. On function failure, the mapping retries up to three times with a 24-hour record age limit. Unavailable workers or slow receivers can build up shard lag. Monitor Lambda Errors, IteratorAge, DestinationDeliveryFailures and SQS visible messages for each destination. Investigate before stream retention expires.

1. Inspect the affected `<project>-siem-<name>-failed` queue. SQS retains failure metadata for 14 days, without the original audit image. Fix authorization, endpoint availability or schema problems first.
2. With a restricted operator role, use the failure metadata's stream ARN, shard and sequence number to fetch the original INSERT while retained. If expired, query the audit table by UTC date and timestamp range around the outage and reconcile event IDs with the receiver. Widen the window if delivery was delayed. Do not log raw records.
3. Invoke only the affected Lambda synchronously with one record at a time, using `{"Records":[{"eventName":"INSERT","dynamodb":{"NewImage": ITEM}}]}`. Replace `ITEM` with the original DynamoDB AttributeValue map. Preserve event IDs. Check for function errors and confirm receipt at the SIEM before deleting the queue message. Direct invocations bypass mapping retries.
4. Drain queues before removing destinations. Setting the map to `{}` removes the export resources including queues and disables the stream. Reconcile any gap against the retained audit table.
