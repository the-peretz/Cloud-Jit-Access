"""Provider users are cached and found by the trimmed, lower-case address."""

import logging

import boto3
import pytest
from moto import mock_aws

from src.services import dynamo
from src.services.providers.tencent import TencentProvider


@pytest.fixture
def users(monkeypatch):
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        table = resource.create_table(
            TableName="users",
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)
        yield table


def _rows(table):
    return {row["email"]: row["user_id"] for row in table.scan()["Items"]}


def test_a_capitalised_directory_address_is_found(users, monkeypatch):
    monkeypatch.setattr("src.services.providers.tencent.get_table_name", lambda _name: "users")
    monkeypatch.setattr("src.services.providers.tencent.get_config_value", lambda _key: {"Admin": "rc-1"})
    users.put_item(Item={"email": "Dana.Smith@acme.example", "user_id": "u-1"})

    dynamo.sync_users("users", [{"email": " Dana.Smith@acme.example ", "user_id": "u-1"}])

    assert _rows(users) == {"dana.smith@acme.example": "u-1"}
    prepared = TencentProvider().prepare_role_assignment("dana.smith@acme.example", "1", "Admin")
    assert prepared["provider_principal_id"] == "u-1"
    assert dynamo.get_user_id("users", "Dana.Smith@acme.example") == "u-1"


def test_an_old_row_is_still_found_before_the_next_sync(users):
    users.put_item(Item={"email": "Dana@acme.example", "user_id": "u-1"})

    assert dynamo.get_user_id("users", "Dana@acme.example") == "u-1"


def test_users_differing_only_in_case_are_skipped_and_reported(users, caplog):
    users.put_item(Item={"email": "sam@acme.example", "user_id": "u-1"})
    fetched = [
        {"email": "sam@acme.example", "user_id": "u-1"},
        {"email": "Sam@acme.example", "user_id": "u-2"},
        {"email": "kim@acme.example", "user_id": "u-3"},
    ]

    with caplog.at_level(logging.WARNING):
        dynamo.sync_users("users", fetched)

    assert _rows(users) == {"kim@acme.example": "u-3"}
    assert "u-1,u-2" in caplog.text
    assert "sam@" not in caplog.text.lower()


def test_composite_keys_are_left_alone(users):
    dynamo.sync_users("users", [{"email": "DEFAULT#a@acme.example", "user_id": "u-1"}])

    assert dynamo.get_user_id("users", "DEFAULT#A@acme.example") == "u-1"
