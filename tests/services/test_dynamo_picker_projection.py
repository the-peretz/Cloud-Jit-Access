import ast
from decimal import Decimal
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

REPO_ROOT = Path(__file__).resolve().parents[2]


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


class _NoQueryTable:
    """Wraps a real table; any ``query`` call is a test failure (the GSI is eventually consistent)."""

    def __init__(self, table):
        self._table = table

    def __getattr__(self, name):
        if name == "query":
            raise AssertionError("the batch read must never query an index")
        return getattr(self._table, name)


class _SpyResource:
    """Records every batch_get_item call and can hold keys back as UnprocessedKeys for the first attempts."""

    def __init__(self, real, *, hold=(), unprocessed_attempts=0):
        self._real = real
        self._hold = set(hold)
        self._unprocessed_attempts = unprocessed_attempts
        self.batch_calls = []

    def Table(self, name):
        return _NoQueryTable(self._real.Table(name))

    def batch_get_item(self, **kwargs):
        self.batch_calls.append(kwargs)
        response = self._real.batch_get_item(**kwargs)
        if len(self.batch_calls) > self._unprocessed_attempts or not self._hold:
            return response
        ((table_name, request),) = kwargs["RequestItems"].items()
        held_keys = [key for key in request["Keys"] if key["account_id"] in self._hold]
        responses = response.get("Responses", {}).get(table_name, [])
        response["Responses"] = {
            table_name: [row for row in responses if row["account_id"] not in self._hold],
        }
        response["UnprocessedKeys"] = {table_name: {"Keys": held_keys}} if held_keys else {}
        return response


def _account(account_id, provider="aws"):
    return {"account_id": account_id, "account_name": f"name-{account_id}", "cloud_provider": provider}


def _patch_resource(monkeypatch, spy):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: spy)


def test_batch_get_returns_found_rows_and_missing_ids_across_three_calls(tables, monkeypatch):
    from src.config import get_table_name
    from src.services.dynamo import batch_get_accounts_consistent

    accounts = tables.Table(get_table_name("accounts"))
    ids = [f"{n:03d}" for n in range(250)]
    for account_id in ids:
        if int(account_id) % 2 == 0:
            accounts.put_item(Item=_account(account_id))
    spy = _SpyResource(tables)
    _patch_resource(monkeypatch, spy)

    rows, missing = batch_get_accounts_consistent(ids)

    assert len(spy.batch_calls) == 3
    assert [len(call["RequestItems"][get_table_name("accounts")]["Keys"]) for call in spy.batch_calls] == [100, 100, 50]
    assert sorted(row["account_id"] for row in rows) == [i for i in ids if int(i) % 2 == 0]
    assert missing == [i for i in ids if int(i) % 2 == 1]


def test_batch_get_uses_consistent_reads_and_never_queries_the_index(tables, monkeypatch):
    from src.config import get_table_name
    from src.services.dynamo import batch_get_accounts_consistent

    tables.Table(get_table_name("accounts")).put_item(Item=_account("111"))
    spy = _SpyResource(tables)
    _patch_resource(monkeypatch, spy)

    rows, missing = batch_get_accounts_consistent(["111", "222"])

    assert spy.batch_calls
    for call in spy.batch_calls:
        assert list(call["RequestItems"]) == [get_table_name("accounts")]
        assert call["RequestItems"][get_table_name("accounts")]["ConsistentRead"] is True
    assert [row["account_id"] for row in rows] == ["111"]
    assert missing == ["222"]


def test_unprocessed_keys_are_retried_then_reported(tables, monkeypatch):
    from src.config import get_table_name
    from src.services.dynamo import BATCH_GET_MAX_ATTEMPTS, batch_get_accounts_consistent

    tables.Table(get_table_name("accounts")).put_item(Item=_account("111"))
    tables.Table(get_table_name("accounts")).put_item(Item=_account("222"))
    spy = _SpyResource(tables, hold={"222"}, unprocessed_attempts=BATCH_GET_MAX_ATTEMPTS)
    _patch_resource(monkeypatch, spy)

    rows, missing = batch_get_accounts_consistent(["111", "222"])

    assert len(spy.batch_calls) == BATCH_GET_MAX_ATTEMPTS
    assert [row["account_id"] for row in rows] == ["111"]
    assert missing == ["222"]


def test_unprocessed_keys_that_clear_on_retry_are_returned(tables, monkeypatch):
    from src.config import get_table_name
    from src.services.dynamo import batch_get_accounts_consistent

    tables.Table(get_table_name("accounts")).put_item(Item=_account("111"))
    tables.Table(get_table_name("accounts")).put_item(Item=_account("222"))
    spy = _SpyResource(tables, hold={"222"}, unprocessed_attempts=1)
    _patch_resource(monkeypatch, spy)

    rows, missing = batch_get_accounts_consistent(["111", "222"])

    assert len(spy.batch_calls) == 2
    assert sorted(row["account_id"] for row in rows) == ["111", "222"]
    assert missing == []


def test_empty_input_and_duplicate_ids(tables, monkeypatch):
    from src.config import get_table_name
    from src.services.dynamo import batch_get_accounts_consistent

    tables.Table(get_table_name("accounts")).put_item(Item=_account("111"))
    spy = _SpyResource(tables)
    _patch_resource(monkeypatch, spy)

    assert batch_get_accounts_consistent([]) == ([], [])
    assert spy.batch_calls == []

    rows, missing = batch_get_accounts_consistent(["222", "111", "222"])

    assert len(spy.batch_calls) == 1
    assert spy.batch_calls[0]["RequestItems"][get_table_name("accounts")]["Keys"] == [
        {"account_id": "222"},
        {"account_id": "111"},
    ]
    assert [row["account_id"] for row in rows] == ["111"]
    assert missing == ["222"]


def _config_row(generation, **extra):
    return {"generation": generation, **extra}


def _stored(tables, key):
    from src.config import get_table_name

    return tables.Table(get_table_name("config")).get_item(Key={"config_key": key}).get("Item")


def test_fence_allows_absent_and_newer_and_refuses_older_and_equal(tables):
    from src.services.dynamo import put_config_value_if_newer

    assert put_config_value_if_newer("projection", _config_row(3, rows=["a"])) is True
    assert put_config_value_if_newer("projection", _config_row(4, rows=["b"])) is True
    assert put_config_value_if_newer("projection", _config_row(4, rows=["c"])) is False
    assert put_config_value_if_newer("projection", _config_row(2, rows=["d"])) is False

    assert _stored(tables, "projection")["config_value"] == _config_row(4, rows=["b"])


def test_fence_accepts_a_tombstone_over_an_older_row_and_a_row_over_an_older_tombstone(tables):
    from src.services.dynamo import put_config_value_if_newer

    assert put_config_value_if_newer("projection", _config_row(5, rows=["a"])) is True
    assert put_config_value_if_newer("projection", _config_row(6, tombstone=True)) is True
    assert _stored(tables, "projection")["config_value"] == _config_row(6, tombstone=True)

    assert put_config_value_if_newer("projection", _config_row(7, rows=["b"])) is True
    assert _stored(tables, "projection")["config_value"] == _config_row(7, rows=["b"])
    assert put_config_value_if_newer("projection", _config_row(6, tombstone=True)) is False


def test_force_writes_unconditionally(tables):
    from src.services.dynamo import put_config_value_if_newer

    assert put_config_value_if_newer("projection", _config_row(9, rows=["a"])) is True
    assert put_config_value_if_newer("projection", _config_row(1, rows=["b"]), force=True) is True
    assert _stored(tables, "projection")["config_value"] == _config_row(1, rows=["b"])


def test_generation_is_stored_as_a_number(tables):
    from src.services.dynamo import put_config_value_if_newer

    put_config_value_if_newer("projection", _config_row(12, rows=[]))

    stored = _stored(tables, "projection")["config_value"]
    assert isinstance(stored["generation"], Decimal)
    assert stored["generation"] == 12


def test_non_conditional_put_errors_are_reraised(tables, monkeypatch):
    import src.services.dynamo as dynamo

    class _BrokenTable:
        def put_item(self, **kwargs):
            raise ClientError({"Error": {"Code": "ValidationException", "Message": "boom"}}, "PutItem")

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: type("R", (), {"Table": lambda self, name: _BrokenTable()})())

    with pytest.raises(ClientError) as error:
        dynamo.put_config_value_if_newer("projection", _config_row(1))
    assert error.value.response["Error"]["Code"] == "ValidationException"


def _is_config_table_arg(node):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "get_table_name"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "config"
    )


def _scanning_config_sites():
    """(relative path, enclosing function) for every ``.scan(`` in a function that resolves the config table.

    Function-level is the granularity: a file that touches the config table elsewhere
    and scans another table must not be flagged. Indirection through a variable is not
    followed, so this is a tripwire for the literal idiom, not a proof.
    """
    sites = set()
    for path in sorted((REPO_ROOT / "src").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            body_nodes = list(ast.walk(func))
            if not any(_is_config_table_arg(node) for node in body_nodes):
                continue
            if any(
                isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "scan"
                for node in body_nodes
            ):
                sites.add((str(path.relative_to(REPO_ROOT)), func.name))
    return sites


# Existing scans of the Config table: none. Any new entry needs a reviewed reason here.
CONFIG_TABLE_SCAN_ALLOWLIST = frozenset()


def test_nothing_in_src_lists_the_config_table_wholesale():
    assert _scanning_config_sites() == CONFIG_TABLE_SCAN_ALLOWLIST
