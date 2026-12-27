from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

NORMAL = {
    "account_id": "111111111111",
    "account_name": "prod",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
}
POOL = {
    "account_id": "222222222222",
    "account_name": "sandbox-1",
    "cloud_provider": "aws",
    "sandbox_pool": True,
    "available_roles": [],
}


@patch("src.api.routers.accounts.get_accounts_by_provider")
def test_picker_omits_a_pool_account_and_lists_a_normal_one(mock_get, make_client):
    mock_get.return_value = [POOL, NORMAL]
    client = make_client(email="alice@acme.example")
    body = client.get("/v1/accounts?provider=aws").json()
    assert [item["account_id"] for item in body["items"]] == ["111111111111"]


@pytest.fixture
def accounts_table():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-accounts",
            KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "account_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services.dynamo import reset_dynamodb

        reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts")
        reset_dynamodb()


def test_set_account_sandbox_pool_sets_the_attribute_and_ignores_a_missing_row(accounts_table):
    from src.services.dynamo import set_account_sandbox_pool

    accounts_table.put_item(Item={"account_id": "222222222222", "cloud_provider": "aws"})
    set_account_sandbox_pool("222222222222", True)
    assert accounts_table.get_item(Key={"account_id": "222222222222"})["Item"]["sandbox_pool"] is True
    set_account_sandbox_pool("222222222222", False)
    assert accounts_table.get_item(Key={"account_id": "222222222222"})["Item"]["sandbox_pool"] is False

    set_account_sandbox_pool("999999999999", True)
    assert "Item" not in accounts_table.get_item(Key={"account_id": "999999999999"})


def test_set_account_pool_classification_sets_both_attributes_and_ignores_a_missing_row(accounts_table):
    from src.services.dynamo import set_account_pool_classification

    accounts_table.put_item(Item={"account_id": "222222222222", "cloud_provider": "aws"})
    set_account_pool_classification("222222222222", is_pool=True, checked=False)
    item = accounts_table.get_item(Key={"account_id": "222222222222"})["Item"]
    assert (item["sandbox_pool"], item["pool_checked"]) == (True, False)
    set_account_pool_classification("222222222222", is_pool=False, checked=True)
    item = accounts_table.get_item(Key={"account_id": "222222222222"})["Item"]
    assert (item["sandbox_pool"], item["pool_checked"]) == (False, True)

    set_account_pool_classification("999999999999", is_pool=True, checked=True)
    assert "Item" not in accounts_table.get_item(Key={"account_id": "999999999999"})
