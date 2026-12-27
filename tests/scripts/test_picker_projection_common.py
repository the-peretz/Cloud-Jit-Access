"""scripts/_picker_projection_common.py -- the consistent filtered paginated Scan.

Both operator scripts take their ids from this scan, so a scan that stops early
would fool both at once. The stub returns pages with a cursor on an EMPTY filtered
page, the case that a loop stopping on the first empty page would get wrong.
"""

import pytest

from scripts import _picker_projection_common as common
from src.config import get_table_name


class _StubTable:
    def __init__(self, pages):
        self._pages = list(pages)
        self.calls = []

    def scan(self, **kwargs):
        self.calls.append(kwargs)
        return self._pages[len(self.calls) - 1]

    def query(self, **kwargs):
        raise AssertionError("the scan helper must never query an index")


class _StubResource:
    def __init__(self, table):
        self._table = table

    def Table(self, name):
        assert name == get_table_name("accounts")
        return self._table


@pytest.fixture
def stub_pages(monkeypatch):
    def install(pages):
        table = _StubTable(pages)
        monkeypatch.setattr(common.dynamo, "_get_dynamodb", lambda: _StubResource(table))
        return table

    return install


def _row(account_id, provider="aws"):
    return {"account_id": account_id, "cloud_provider": provider}


def test_every_page_is_read_including_past_an_empty_filtered_page(stub_pages):
    table = stub_pages(
        [
            {"Items": [_row("a1")], "LastEvaluatedKey": {"account_id": "a1"}},
            {"Items": [], "LastEvaluatedKey": {"account_id": "x9"}},
            {"Items": [_row("b2"), _row("c3")]},
        ]
    )

    rows = common.scan_provider_rows("aws")

    assert [row["account_id"] for row in rows] == ["a1", "b2", "c3"]
    assert len(table.calls) == 3


def test_every_scan_call_is_consistent_filtered_and_resumes_from_the_cursor(stub_pages):
    table = stub_pages(
        [
            {"Items": [_row("a1")], "LastEvaluatedKey": {"account_id": "a1"}},
            {"Items": [], "LastEvaluatedKey": {"account_id": "x9"}},
            {"Items": [_row("b2")]},
        ]
    )

    common.scan_provider_rows("aws")

    assert all(call["ConsistentRead"] is True for call in table.calls)
    for call in table.calls:
        condition = call["FilterExpression"].get_expression()
        assert condition["values"][0].name == "cloud_provider"
        assert condition["values"][1] == "aws"
    assert "ExclusiveStartKey" not in table.calls[0]
    assert table.calls[1]["ExclusiveStartKey"] == {"account_id": "a1"}
    assert table.calls[2]["ExclusiveStartKey"] == {"account_id": "x9"}


def test_a_single_page_without_a_cursor_is_one_call(stub_pages):
    table = stub_pages([{"Items": [_row("a1")]}])

    assert [row["account_id"] for row in common.scan_provider_rows("aws")] == ["a1"]
    assert len(table.calls) == 1
