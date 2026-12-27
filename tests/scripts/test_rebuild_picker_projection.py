"""scripts/rebuild_picker_projection.py -- operator rebuild over moto tables.

The ids come from a consistent, provider-filtered base-table Scan. A spy on the
Accounts table forbids ``query``, so a regression to the GSI fails loudly here.
"""

import json

import boto3
import pytest
from moto import mock_aws

from scripts.rebuild_picker_projection import main
from src.core.account_picker import build_projection_item, classify_rows, projection_key

READ_ONLY = {"name": "ReadAccess", "time_limited": True, "duration_hours": 4}
PERMANENT = {"name": "Billing", "time_limited": False}
# Far past any build's wall-clock generation, so the fence refuses an unforced write.
FUTURE_GENERATION = 4 * 10**15


@pytest.fixture
def tables():
    from src.config import get_table_name
    from src.services.dynamo import reset_dynamodb

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=get_table_name("accounts"),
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
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName=get_table_name("config"),
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        reset_dynamodb()
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        yield resource
        reset_dynamodb()


def _seed(tables):
    from src.config import get_table_name

    accounts = tables.Table(get_table_name("accounts"))
    for row in (
        {
            "account_id": "111111111111",
            "account_name": "Alpha",
            "cloud_provider": "aws",
            "available_roles": [READ_ONLY],
        },
        {"account_id": "222222222222", "account_name": "Beta", "cloud_provider": "aws", "available_roles": [PERMANENT]},
        {
            "account_id": "900000000001",
            "account_name": "Tenc",
            "cloud_provider": "alicloud",
            "available_roles": [READ_ONLY],
        },
    ):
        accounts.put_item(Item=row)


def _stored(tables, provider):
    from src.config import get_table_name

    item = tables.Table(get_table_name("config")).get_item(Key={"config_key": projection_key(provider)}).get("Item")
    return None if item is None else item["config_value"]


def _store_projection(tables, provider, *, generation):
    from src.config import get_table_name

    newer = build_projection_item(provider, classify_rows([], provider), generation=generation)
    tables.Table(get_table_name("config")).put_item(
        Item={"config_key": projection_key(provider), "config_value": newer}
    )


def _outcome_lines(capsys):
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _patch_dynamo(monkeypatch, resource):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)


class _SpyTable:
    def __init__(self, table, calls):
        self._table = table
        self._calls = calls

    def query(self, **kwargs):
        raise AssertionError("the rebuild must never query an index")

    def scan(self, **kwargs):
        self._calls.append(kwargs)
        return self._table.scan(**kwargs)

    def __getattr__(self, name):
        return getattr(self._table, name)


class _SpyResource:
    def __init__(self, real):
        self._real = real
        self.scans = []

    def Table(self, name):
        return _SpyTable(self._real.Table(name), self.scans)

    def batch_get_item(self, **kwargs):
        return self._real.batch_get_item(**kwargs)


def test_rebuild_writes_each_provider_and_prints_outcomes(tables, capsys):
    _seed(tables)

    exit_code = main(["aws", "alicloud"])

    assert exit_code == 0
    assert _outcome_lines(capsys) == [
        {"provider": "aws", "ids": 2, "outcome": "written"},
        {"provider": "alicloud", "ids": 1, "outcome": "written"},
    ]
    stored = _stored(tables, "aws")
    assert stored["state"] == "ok"
    assert [entry["i"] for entry in stored["entries"]] == ["111111111111", "222222222222"]
    assert stored["entries"][1].get("p") == 1


def test_not_newer_exits_non_zero_and_says_so(tables, capsys):
    _seed(tables)
    _store_projection(tables, "aws", generation=FUTURE_GENERATION)

    exit_code = main(["aws"])

    captured = capsys.readouterr()
    assert exit_code != 0
    assert json.loads(captured.out.strip().splitlines()[-1])["outcome"] == "refused_not_newer"
    assert "clock skew" in captured.err
    assert "--force" in captured.err


def test_force_overrides_the_fence(tables, capsys):
    _seed(tables)
    _store_projection(tables, "aws", generation=FUTURE_GENERATION)

    exit_code = main(["aws", "--force"])

    assert exit_code == 0
    assert _outcome_lines(capsys) == [{"provider": "aws", "ids": 2, "outcome": "written"}]
    assert _stored(tables, "aws")["state"] == "ok"


def test_rebuild_ids_come_from_a_consistent_scan_not_the_index(tables, monkeypatch, capsys):
    _seed(tables)
    spy = _SpyResource(tables)
    _patch_dynamo(monkeypatch, spy)

    exit_code = main(["aws"])

    assert exit_code == 0
    assert len(spy.scans) == 1
    scan = spy.scans[0]
    assert scan["ConsistentRead"] is True
    assert "FilterExpression" in scan
    assert _outcome_lines(capsys) == [{"provider": "aws", "ids": 2, "outcome": "written"}]
