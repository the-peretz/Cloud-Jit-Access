"""The provider accounts projection: a read model the request UI consumes.

``CloudAccess-Accounts`` stores ``cloud_provider`` (the DynamoDB attribute);
the API presents it to the UI as ``provider`` (src/api/routers/accounts.py).
Tests assert the stored shape.

NOTE: the table name used against moto is ``get_table_name("accounts")``,
not the literal ``"CloudAccess-Accounts"`` -- ``tests/conftest.py`` sets
``ACCOUNTS_TABLE=test-accounts`` for the whole suite, so
``get_table_name("accounts")`` resolves to ``"test-accounts"`` and that is
the table ``replace_provider_accounts`` actually opens (see
``src/services/dynamo.py``'s ``_get_dynamodb().Table(get_table_name(...))``
idiom). A moto table created under the literal prod name would silently be
a different table than the one the function under test writes to.
"""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from src.config import get_table_name

TABLE = get_table_name("accounts")


def _make_table():
    client = boto3.client("dynamodb", region_name="us-east-1")
    client.create_table(
        TableName=TABLE,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "account_id", "AttributeType": "S"},
            {"AttributeName": "cloud_provider", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "cloud_provider-index",
                "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
    )
    return client


ROW = {
    "account_id": "8400000003",
    "account_name": "exampleorg/jcgroupsyncts",
    "cloud_provider": "github",
    "available_roles": [{"name": "write", "duration_hours": 9, "time_limited": True}],
}


@pytest.fixture(autouse=True)
def _reset_dynamodb_cache():
    """``src.services.dynamo`` caches a module-level ``boto3.resource`` handle;
    without resetting it here, a handle created outside ``mock_aws()`` by an
    earlier test would leak into this file's mocked calls."""
    from src.services.dynamo import reset_dynamodb

    reset_dynamodb()
    yield
    reset_dynamodb()


def test_rows_are_written_with_the_account_shape_the_request_ui_reads():
    from src.services.dynamo import replace_provider_accounts

    with mock_aws():
        client = _make_table()
        written = replace_provider_accounts("github", [ROW])
        assert written == 1
        item = client.get_item(TableName=TABLE, Key={"account_id": {"S": "8400000003"}})["Item"]
        assert item["account_name"]["S"] == "exampleorg/jcgroupsyncts"
        assert item["cloud_provider"]["S"] == "github"


def test_a_row_absent_from_the_new_set_is_removed():
    """Review Focus 4: a repository that is archived, loses writability, or
    leaves the organization must stop being offered."""
    from src.services.dynamo import replace_provider_accounts

    with mock_aws():
        client = _make_table()
        replace_provider_accounts("github", [ROW, {**ROW, "account_id": "999", "account_name": "exampleorg/gone"}])
        replace_provider_accounts("github", [ROW])
        assert "Item" not in client.get_item(TableName=TABLE, Key={"account_id": {"S": "999"}})
        assert "Item" in client.get_item(TableName=TABLE, Key={"account_id": {"S": "8400000003"}})


def test_another_providers_rows_are_never_touched():
    """THE BLAST-RADIUS PIN. 294 aws + 33 alicloud + 10 tencent rows are live
    in production; a projection that replaced the whole table would delete
    every cloud account the platform serves."""
    from src.services.dynamo import replace_provider_accounts

    with mock_aws():
        client = _make_table()
        client.put_item(
            TableName=TABLE,
            Item={
                "account_id": {"S": "900000001010"},
                "account_name": {"S": "decoupletest"},
                "cloud_provider": {"S": "aws"},
            },
        )
        replace_provider_accounts("github", [ROW])
        assert "Item" in client.get_item(TableName=TABLE, Key={"account_id": {"S": "900000001010"}})


def test_an_empty_row_set_removes_every_row_for_that_provider_only():
    from src.services.dynamo import replace_provider_accounts

    with mock_aws():
        client = _make_table()
        client.put_item(TableName=TABLE, Item={"account_id": {"S": "a"}, "cloud_provider": {"S": "aws"}})
        replace_provider_accounts("github", [ROW])
        assert replace_provider_accounts("github", []) == 0
        assert "Item" not in client.get_item(TableName=TABLE, Key={"account_id": {"S": "8400000003"}})
        assert "Item" in client.get_item(TableName=TABLE, Key={"account_id": {"S": "a"}})


def test_a_cross_provider_account_id_collision_never_clobbers_the_owning_row():
    """THE COLLISION PIN. Tencent APPIDs are 10 digits, the same width as a
    GitHub numeric repository id -- ``ROW``'s own account_id, 8400000003, is
    a live example of that width. An unconditional put_item on a single-HASH-key
    table (no sort key) would silently overwrite a tencent row in place,
    rewriting its cloud_provider to "github" and losing the tencent account.
    A colliding row must be skipped, the owning provider's row left byte-for-
    byte intact, and every OTHER row in the same batch must still be written."""
    from src.services.dynamo import replace_provider_accounts

    with mock_aws():
        client = _make_table()
        client.put_item(
            TableName=TABLE,
            Item={
                "account_id": {"S": ROW["account_id"]},
                "account_name": {"S": "tencent-appid-collision"},
                "cloud_provider": {"S": "tencent"},
            },
        )
        other_row = {**ROW, "account_id": "999", "account_name": "exampleorg/other"}

        written = replace_provider_accounts("github", [ROW, other_row])

        owner_item = client.get_item(TableName=TABLE, Key={"account_id": {"S": ROW["account_id"]}})["Item"]
        assert owner_item["cloud_provider"]["S"] == "tencent", "the collision must not reassign the owning provider"
        assert owner_item["account_name"]["S"] == "tencent-appid-collision", "the tencent row's own data must survive"

        assert "Item" in client.get_item(TableName=TABLE, Key={"account_id": {"S": "999"}}), (
            "a collision on one row in the batch must not abort the rest of the projection"
        )
        assert written == 1, "the return count reflects rows actually written, skipped collisions excluded"
