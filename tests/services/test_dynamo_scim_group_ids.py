"""``dynamo.batch_get_scim_group_ids``: eligibility resolves only the groups the rules name, by key."""

import boto3
import pytest
from moto import mock_aws

from src.config import get_table_name
from src.services import dynamo


@pytest.fixture
def groups_table():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=get_table_name("scim_groups"),
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "scim_id", "AttributeType": "S"}],
        )
        dynamo.reset_dynamodb()
        table = boto3.resource("dynamodb", region_name="us-east-1").Table(get_table_name("scim_groups"))
        yield table
        dynamo.reset_dynamodb()


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(dynamo.time, "sleep", lambda _seconds: None)


def test_only_existing_ids_come_back(groups_table):
    groups_table.put_item(Item={"scim_id": "g-1", "member_ids": ["u-1", "u-2"]})
    groups_table.put_item(Item={"scim_id": "g-2"})

    assert dynamo.batch_get_scim_group_ids(["g-1", "g-gone", "g-2"]) == {"g-1", "g-2"}


def test_more_than_100_candidates_are_chunked(groups_table):
    for i in range(120):
        groups_table.put_item(Item={"scim_id": f"g-{i}"})
    candidates = [f"g-{i}" for i in range(120)] + [f"missing-{i}" for i in range(110)]
    assert len(candidates) == 230

    assert len(dynamo.batch_get_scim_group_ids(candidates)) == 120


def test_duplicates_are_not_sent_twice(monkeypatch):
    sent = []

    class Resource:
        def batch_get_item(self, RequestItems):
            for spec in RequestItems.values():
                sent.append([key["scim_id"] for key in spec["Keys"]])
            return {"Responses": {}, "UnprocessedKeys": {}}

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: Resource())
    dynamo.batch_get_scim_group_ids(["g-1", "g-1", "g-2", "", None])
    assert len(sent) == 1
    assert sorted(sent[0]) == ["g-1", "g-2"]


def test_no_candidates_makes_no_call(monkeypatch):
    def boom():
        raise AssertionError("no dynamodb call expected")

    monkeypatch.setattr(dynamo, "_get_dynamodb", boom)
    assert dynamo.batch_get_scim_group_ids([]) == set()


def test_unprocessed_keys_that_never_clear_raise(monkeypatch):
    table = get_table_name("scim_groups")
    calls = []

    class Resource:
        def batch_get_item(self, RequestItems):
            calls.append(RequestItems)
            return {"Responses": {table: []}, "UnprocessedKeys": RequestItems}

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: Resource())
    with pytest.raises(RuntimeError, match="scim group lookup incomplete"):
        dynamo.batch_get_scim_group_ids(["g-1"])
    assert len(calls) == 6  # the first attempt plus five retries, then it stops


def test_unprocessed_keys_that_clear_on_retry_are_resolved(monkeypatch):
    table = get_table_name("scim_groups")
    state = {"n": 0}

    class Resource:
        def batch_get_item(self, RequestItems):
            state["n"] += 1
            if state["n"] == 1:
                return {
                    "Responses": {table: [{"scim_id": "g-1"}]},
                    "UnprocessedKeys": {table: {"Keys": [{"scim_id": "g-2"}]}},
                }
            return {"Responses": {table: [{"scim_id": "g-2"}]}, "UnprocessedKeys": {}}

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: Resource())
    assert dynamo.batch_get_scim_group_ids(["g-1", "g-2"]) == {"g-1", "g-2"}


def test_a_read_error_propagates(monkeypatch):
    class Resource:
        def batch_get_item(self, RequestItems):
            raise RuntimeError("dynamo down")

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: Resource())
    with pytest.raises(RuntimeError, match="dynamo down"):
        dynamo.batch_get_scim_group_ids(["g-1"])
