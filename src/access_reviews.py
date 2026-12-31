"""Standalone scheduled review worker. Only the invocation ARN identifies a reviewer."""

import json
import os
import time
from datetime import datetime

import boto3
from botocore.exceptions import ClientError

PAGE_SIZE = 100
DAY = 86400
FIELDS = (
    "request_id",
    "user_email",
    "slack_user_id",
    "approver_id",
    "cloud_provider",
    "account_id",
    "permission",
    "granted_at",
    "expires_at",
)


def now():
    return int(time.time())


def epoch(value):
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value)
            if dt.tzinfo:
                return int(dt.timestamp())
        except ValueError:
            pass
    return 0


def pages(table):
    projected = FIELDS + ("status", "grant_kind", "retire_requested_at", "lane_end_requested_at", "revoked_at")
    names = {f"#f{i}": k for i, k in enumerate(projected)}
    params = {
        "Limit": PAGE_SIZE,
        "ConsistentRead": True,
        "ExpressionAttributeNames": names,
        "ProjectionExpression": ",".join(names),
    }
    while True:
        page = table.scan(**params)
        yield from page["Items"]
        if not page.get("LastEvaluatedKey"):
            break
        params["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def snapshot(requests, records, scheduled):
    if not now() - DAY <= scheduled <= now():
        raise ValueError("invalid campaign time")
    created = 0
    for row in pages(requests):
        if (
            row.get("status") not in ("approved", "granted", "finalizing")
            or "grant_kind" in row
            or str(row.get("cloud_provider")).strip().casefold() == "github"
            or "retire_requested_at" in row
            or "lane_end_requested_at" in row
            or "revoked_at" in row
            or not all(isinstance(row.get(k), str) and row[k].strip() for k in FIELDS)
            or not 0 < epoch(row["granted_at"]) <= scheduled
            or epoch(row["expires_at"]) <= now()
        ):
            continue
        item = {k: row[k] for k in FIELDS}
        item.update(
            review_id=f"{scheduled}:{row['request_id']}",
            scheduled_at=scheduled,
            due_at=scheduled + min(DAY, (epoch(row["expires_at"]) - scheduled) // 2),
            expires=epoch(row["expires_at"]),
            ttl=scheduled + 90 * DAY,
        )
        try:
            records.put_item(Item=item, ConditionExpression="attribute_not_exists(review_id)")
            created += 1
        except records.meta.client.exceptions.ConditionalCheckFailedException:
            continue
    return created


def decide(requests, records, event, actor, identity):
    reason = event.get("reason")
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 500:
        raise ValueError("supply a reason of 1-500 characters")
    key = {"review_id": event["review_id"]}
    row = records.get_item(Key=key, ConsistentRead=True).get("Item")
    if not row:
        raise ValueError("unknown review")
    ids = {v.strip().casefold() for v in identity.values()}
    if ids.intersection(row[k].strip().casefold() for k in ("user_email", "slack_user_id", "approver_id")):
        raise ValueError("independent reviewer required")

    # Compare the original grant in the same transaction as the immutable decision.
    fields = {f"#f{i}": k for i, k in enumerate(FIELDS)}
    match = " AND ".join(f"#f{i} = :v{i}" for i in range(len(FIELDS)))
    ts = now()
    check = {
        "TableName": requests.name,
        "Key": {"request_id": row["request_id"]},
        "ConditionExpression": match
        + " AND #s IN (:a,:g,:f) AND attribute_not_exists(revoked_at) AND attribute_not_exists(retire_requested_at)"
        + " AND attribute_not_exists(grant_kind) AND attribute_not_exists(lane_end_requested_at)",
        "ExpressionAttributeNames": fields | {"#s": "status"},
        "ExpressionAttributeValues": {f":v{i}": row[k] for i, k in enumerate(FIELDS)}
        | {":a": "approved", ":g": "granted", ":f": "finalizing"},
    }
    update = {
        "TableName": records.name,
        "Key": key,
        "ConditionExpression": "attribute_not_exists(decision) AND #expiry > :ts AND #ttl > :ts",
        "UpdateExpression": "SET decision=:d, reviewer=:r, reviewer_identity=:i, decided_at=:ts, #why=:why",
        "ExpressionAttributeNames": {"#expiry": "expires", "#ttl": "ttl", "#why": "reason"},
        "ExpressionAttributeValues": {
            ":ts": ts,
            ":d": event["action"],
            ":r": actor,
            ":i": identity,
            ":why": reason.strip(),
        },
    }
    try:
        records.meta.client.transact_write_items(TransactItems=[{"ConditionCheck": check}, {"Update": update}])
    except ClientError as exc:
        if any(r["Code"] == "ConditionalCheckFailed" for r in exc.response.get("CancellationReasons", [])):
            raise ValueError("expired, changed or already decided") from exc
        raise
    return key | {"decision": event["action"]}


def handler(event, context):
    db = boto3.resource("dynamodb")
    requests = db.Table(os.environ["REQUESTS"])
    records = db.Table(os.environ["REVIEWS"])
    arn = context.invoked_function_arn.split(":")
    if len(arn) == 7 and set(event) == {"scheduled_time"}:
        return snapshot(requests, records, epoch(event["scheduled_time"]))
    actor = arn[7] if len(arn) == 8 else None
    identity = json.loads(os.environ["REVIEWERS"]).get(actor)
    if not identity:
        raise ValueError("unrecognized reviewer alias")
    if event.get("action") == "list":
        ts = now()
        options = {}
        if event.get("cursor"):
            options["ExclusiveStartKey"] = {"review_id": event["cursor"]}
        page = records.scan(ConsistentRead=True, Limit=PAGE_SIZE, **options)
        items = []
        for row in page["Items"]:
            if row["ttl"] <= ts:
                continue
            for field in ("scheduled_at", "due_at", "ttl", "expires", "decided_at"):
                if field in row:
                    row[field] = int(row[field])
            overdue = "decision" not in row and row["due_at"] <= ts < row["expires"]
            items.append(dict(row, overdue=overdue, expired=row["expires"] <= ts))
        return {"items": items, "cursor": page.get("LastEvaluatedKey", {}).get("review_id")}
    if event.get("action") in ("certify", "flag-for-revocation"):
        return decide(requests, records, event, actor, identity)
    raise ValueError("invalid operation")
