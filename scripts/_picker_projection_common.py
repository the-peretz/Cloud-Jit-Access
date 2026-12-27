"""Shared operator-side reads for the picker projection scripts.

Operator scripts only, never a request path. The Accounts BASE table is scanned
with ConsistentRead, because the GSI is eventually consistent and a projection
built from it would freeze an incomplete view.
"""

from boto3.dynamodb.conditions import Attr

from src.config import get_table_name
from src.services import dynamo


def scan_provider_rows(provider: str) -> list[dict]:
    table = dynamo._get_dynamodb().Table(get_table_name("accounts"))
    rows: list[dict] = []
    start_key = None
    while True:
        kwargs: dict = {"ConsistentRead": True, "FilterExpression": Attr("cloud_provider").eq(provider)}
        if start_key is not None:
            kwargs["ExclusiveStartKey"] = start_key
        response = table.scan(**kwargs)
        rows.extend(response.get("Items", []))
        start_key = response.get("LastEvaluatedKey")
        if start_key is None:
            return rows
