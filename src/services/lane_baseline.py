"""The access-list baseline an elevated lane grant is compared against when it ends (GCP plan Task 10).

Its own table, never a column on the request row: the row's indexes project every attribute, and the list holds other
people's addresses. One row per request, written once (a conditional put) before the first add and read when the grant
ends. The value is zlib-compressed JSON in a binary attribute, so a large project stays under DynamoDB's item limit.
"""

from __future__ import annotations

import json
import zlib

from botocore.exceptions import ClientError

from src.config import get_table_name
from src.services import dynamo

#: Compressed bytes; DynamoDB's item limit is 400 KB, and the key and TTL take a little of it.
MAX_BASELINE_BYTES = 300_000
_CONDITION_FAILED = "ConditionalCheckFailedException"


class BaselineTooLarge(Exception):
    """The list does not fit in one row. The grant is refused rather than added without a baseline."""


def _table():
    return dynamo._get_dynamodb().Table(get_table_name("lane_baselines"))


def has_baseline(request_id: str) -> bool:
    response = _table().get_item(Key={"request_id": request_id}, ConsistentRead=True, ProjectionExpression="request_id")
    return "Item" in response


def save_baseline(request_id: str, entries: list[dict], *, ttl_epoch: int) -> bool:
    """Store ``entries`` unless a baseline already exists; False then, and the first one stays."""
    packed = zlib.compress(json.dumps(entries, separators=(",", ":"), sort_keys=True).encode())
    if len(packed) > MAX_BASELINE_BYTES:
        raise BaselineTooLarge(f"{len(packed)} bytes")
    try:
        _table().put_item(
            Item={"request_id": request_id, "entries": packed, "expires_at_epoch": ttl_epoch},
            ConditionExpression="attribute_not_exists(request_id)",
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == _CONDITION_FAILED:
            return False
        raise
    return True


def load_baseline(request_id: str) -> list[dict] | None:
    item = _table().get_item(Key={"request_id": request_id}, ConsistentRead=True).get("Item")
    if not item:
        return None
    return json.loads(zlib.decompress(bytes(item["entries"])))


def delete_baseline(request_id: str) -> None:
    _table().delete_item(Key={"request_id": request_id})
