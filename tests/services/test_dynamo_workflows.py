"""The four raw workflow-row operations. No validation, no decisions.

Mirrors the role-policy helpers directly above them in dynamo.py, including
the delete-returns-False-when-absent contract that makes DELETE idempotent
without the router having to read first.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from src.services.dynamo import (
    delete_workflow_item,
    get_workflow_item,
    put_workflow_item,
    scan_workflow_items,
)

ROW = {
    "workflow_id": "wf_abc123",
    "name": "dspm fast lane",
    "enabled": True,
    "priority": 10,
    "trigger": "request_created",
    "conditions": {"providers_in": ["aws"]},
    "action": {"auto_approve": True, "duration_hours": 4},
}


@pytest.fixture()
def table():
    mock_table = MagicMock()
    with patch("src.services.dynamo._get_dynamodb") as resource:
        resource.return_value.Table.return_value = mock_table
        yield mock_table


class TestGet:
    def test_returns_the_item(self, table):
        table.get_item.return_value = {"Item": ROW}

        assert get_workflow_item("wf_abc123") == ROW

    def test_returns_none_when_absent(self, table):
        table.get_item.return_value = {}

        assert get_workflow_item("wf_missing") is None

    def test_reads_by_the_hash_key(self, table):
        table.get_item.return_value = {}

        get_workflow_item("wf_abc123")

        assert table.get_item.call_args.kwargs["Key"] == {"workflow_id": "wf_abc123"}


class TestScan:
    def test_returns_every_row(self, table):
        table.scan.return_value = {"Items": [ROW]}

        assert scan_workflow_items() == [ROW]

    def test_returns_an_empty_list_for_an_empty_table(self, table):
        """The ships-dark case, and the one that runs on every submission
        until an admin authors a rule."""
        table.scan.return_value = {"Items": []}

        assert scan_workflow_items() == []

    def test_drains_every_page(self, table):
        """A paginated Scan that stops at page one silently drops rules --
        and the rules it drops are the LOWEST-priority ones, so the failure
        looks like "my last workflow does not fire" rather than an error."""
        table.scan.side_effect = [
            {"Items": [ROW], "LastEvaluatedKey": {"workflow_id": "wf_abc123"}},
            {"Items": [{**ROW, "workflow_id": "wf_def456"}]},
        ]

        rows = scan_workflow_items()

        assert [row["workflow_id"] for row in rows] == ["wf_abc123", "wf_def456"]


class TestPut:
    def test_writes_the_item_verbatim(self, table):
        put_workflow_item(ROW)

        assert table.put_item.call_args.kwargs["Item"] == ROW


class TestDelete:
    def test_returns_true_when_a_row_was_removed(self, table):
        table.delete_item.return_value = {"Attributes": ROW}

        assert delete_workflow_item("wf_abc123") is True

    def test_returns_false_when_the_row_was_already_absent(self, table):
        """Idempotent by contract, so the router can report 404 for an absent
        row without a separate read."""
        table.delete_item.return_value = {}

        assert delete_workflow_item("wf_missing") is False
