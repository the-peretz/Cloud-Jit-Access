"""The elevated-grant baseline store (GCP plan Task 10): one conditional put, zlib JSON in a binary attribute."""

import os

import boto3
import pytest

TABLE = "test-lane-baselines"
TTL = 1795089600
ENTRIES_A = [{"role": "roles/admin", "member": "user:a@acme.example", "title": "x", "expression": "e"}]
ENTRIES_B = [{"role": "roles/owner", "member": "user:b@acme.example", "title": "y", "expression": "f"}]


@pytest.fixture
def table(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("LANE_BASELINES_TABLE", TABLE)
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
        )
        from src.services import dynamo

        dynamo._dynamodb = None
        yield
        dynamo._dynamodb = None


def _raw(request_id="r1"):
    from src.services import dynamo

    return dynamo._get_dynamodb().Table(TABLE).get_item(Key={"request_id": request_id}, ConsistentRead=True)["Item"]


def test_the_table_name_is_registered(monkeypatch):
    from src.config import TABLE_DEFAULTS, TABLE_MAP, get_table_name

    assert TABLE_MAP["lane_baselines"] == "LANE_BASELINES_TABLE"
    monkeypatch.delenv("LANE_BASELINES_TABLE", raising=False)
    assert TABLE_DEFAULTS["lane_baselines"] == "CloudAccess-LaneBaselines"
    assert get_table_name("lane_baselines") == "CloudAccess-LaneBaselines"


def test_baseline_is_saved_once_and_never_replaced(table):
    from src.services.lane_baseline import has_baseline, load_baseline, save_baseline

    assert has_baseline("r1") is False
    assert save_baseline("r1", ENTRIES_A, ttl_epoch=TTL) is True
    assert save_baseline("r1", ENTRIES_B, ttl_epoch=TTL) is False
    assert load_baseline("r1") == ENTRIES_A
    assert has_baseline("r1") is True


def test_an_empty_list_is_a_baseline(table):
    from src.services.lane_baseline import has_baseline, load_baseline, save_baseline

    assert save_baseline("r1", [], ttl_epoch=TTL) is True
    assert has_baseline("r1") is True
    assert load_baseline("r1") == []


def test_load_of_a_missing_baseline_is_none(table):
    from src.services.lane_baseline import load_baseline

    assert load_baseline("nope") is None


def test_the_stored_row_is_compressed_json_with_a_ttl(table):
    import json
    import zlib

    from src.services.lane_baseline import save_baseline

    save_baseline("r1", ENTRIES_A, ttl_epoch=TTL)
    item = _raw()
    assert item["expires_at_epoch"] == TTL
    assert json.loads(zlib.decompress(bytes(item["entries"]))) == ENTRIES_A


def test_baseline_over_cap_fails_closed(table):
    from src.services.lane_baseline import BaselineTooLarge, has_baseline, save_baseline

    huge = [{"role": "r", "member": "m", "title": "t", "expression": os.urandom(400_000).hex()}]
    with pytest.raises(BaselineTooLarge):
        save_baseline("r1", huge, ttl_epoch=TTL)
    assert has_baseline("r1") is False


def test_delete_removes_it_and_is_idempotent(table):
    from src.services.lane_baseline import delete_baseline, has_baseline, save_baseline

    save_baseline("r1", ENTRIES_A, ttl_epoch=TTL)
    delete_baseline("r1")
    delete_baseline("r1")
    assert has_baseline("r1") is False
