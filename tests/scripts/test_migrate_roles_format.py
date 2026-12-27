import pytest
import boto3
from moto import mock_aws

ACCOUNTS_TABLE = "CloudAccess-Accounts"


@pytest.fixture
def accounts_table():
    """Provides a moto-mocked DynamoDB table within a single mock_aws context."""
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=ACCOUNTS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": "account_id", "AttributeType": "S"},
                {"AttributeName": "cloud_provider", "AttributeType": "S"},
            ],
            KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "cloud_provider-index",
                    "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        table = resource.Table(ACCOUNTS_TABLE)
        yield table
        # mock_aws context closes here — table is gone after fixture


def test_migrates_string_roles_to_objects(accounts_table):
    accounts_table.put_item(
        Item={
            "account_id": "111",
            "account_name": "test-account",
            "cloud_provider": "tencent",
            "available_roles": ["AdminPermissions"],
        }
    )

    import sys

    sys.modules.pop("scripts.migrate_roles_format", None)
    import scripts.migrate_roles_format as m

    m.migrate(table_name=ACCOUNTS_TABLE, region="us-east-1")

    item = accounts_table.get_item(Key={"account_id": "111"})["Item"]
    assert item["available_roles"] == [{"name": "AdminPermissions", "time_limited": True, "duration_hours": 12}]


def test_skips_already_migrated_records(accounts_table):
    already_migrated = [{"name": "AdminPermissions", "time_limited": True, "duration_hours": 12}]
    accounts_table.put_item(
        Item={
            "account_id": "222",
            "account_name": "test-account-2",
            "cloud_provider": "tencent",
            "available_roles": already_migrated,
        }
    )

    import sys

    sys.modules.pop("scripts.migrate_roles_format", None)
    import scripts.migrate_roles_format as m

    m.migrate(table_name=ACCOUNTS_TABLE, region="us-east-1")

    item = accounts_table.get_item(Key={"account_id": "222"})["Item"]
    assert item["available_roles"] == already_migrated


def test_accounts_with_no_available_roles_are_skipped(accounts_table):
    accounts_table.put_item(
        Item={
            "account_id": "333",
            "account_name": "test-account-3",
            "cloud_provider": "tencent",
        }
    )

    import sys

    sys.modules.pop("scripts.migrate_roles_format", None)
    import scripts.migrate_roles_format as m

    m.migrate(table_name=ACCOUNTS_TABLE, region="us-east-1")

    item = accounts_table.get_item(Key={"account_id": "333"})["Item"]
    assert "available_roles" not in item
