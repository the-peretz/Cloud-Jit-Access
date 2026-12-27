"""One-time migration: convert available_roles from list of strings to list of objects.

Run BEFORE deploying new Lambda code:
    python scripts/migrate_roles_format.py

Safe to run multiple times (idempotent).
"""

import boto3
import os

ROLE_DEFAULTS = {
    "AdminPermissions": {"time_limited": True, "duration_hours": 12},
    "Billing": {"time_limited": False},
    "ReadOnly": {"time_limited": False},
}


def migrate(table_name: str = "CloudAccess-Accounts", region: str = "us-east-1") -> None:
    dynamodb = boto3.resource("dynamodb", region_name=region)
    table = dynamodb.Table(table_name)

    response = table.scan()
    items = response.get("Items", [])
    while "LastEvaluatedKey" in response:
        response = table.scan(ExclusiveStartKey=response["LastEvaluatedKey"])
        items.extend(response.get("Items", []))

    migrated = 0
    skipped = 0
    for item in items:
        roles = item.get("available_roles")
        if not roles:
            skipped += 1
            continue
        if isinstance(roles[0], dict):
            skipped += 1
            continue
        new_roles = []
        for role_name in roles:
            defaults = ROLE_DEFAULTS.get(role_name, {"time_limited": False})
            entry = {"name": role_name, **defaults}
            new_roles.append(entry)
        table.update_item(
            Key={"account_id": item["account_id"]},
            UpdateExpression="SET available_roles = :r",
            ExpressionAttributeValues={":r": new_roles},
        )
        print(f"Migrated account {item.get('account_name', item['account_id'])}")
        migrated += 1

    print(f"Done. Migrated: {migrated}, Skipped: {skipped}")


if __name__ == "__main__":
    migrate(
        table_name=os.environ.get("ACCOUNTS_TABLE", "CloudAccess-Accounts"),
        region=os.environ.get("AWS_REGION", "us-east-1"),
    )
