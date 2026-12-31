"""core/workflow_store.py delegates; on reads it only restores whole numbers to ``int``.

The value of this module is the LAYER, not the logic: src/api/ may never touch
DynamoDB, and core.workflows must not either -- so there is exactly one seam,
and it is thin enough that these tests can assert it is thin.
"""

from __future__ import annotations

from unittest.mock import patch

import boto3
from moto import mock_aws

from src.core import workflow_store, workflows
from src.services import dynamo

# Bound at import, before the suite's default stubs replace them for each test.
_REAL_GET, _REAL_SCAN = dynamo.get_workflow_item, dynamo.scan_workflow_items

ROW = {"workflow_id": "wf_abc123", "name": "dspm fast lane", "priority": 10}


class TestDelegation:
    def test_get_workflow_delegates(self):
        with patch("src.core.workflow_store.dynamo.get_workflow_item", return_value=ROW) as call:
            assert workflow_store.get_workflow("wf_abc123") == ROW

        call.assert_called_once_with("wf_abc123")

    def test_list_workflow_records_delegates(self):
        with patch("src.core.workflow_store.dynamo.scan_workflow_items", return_value=[ROW]) as call:
            assert workflow_store.list_workflow_records() == [ROW]

        call.assert_called_once_with()

    def test_put_workflow_record_delegates(self):
        with patch("src.core.workflow_store.dynamo.put_workflow_item") as call:
            workflow_store.put_workflow_record(ROW)

        call.assert_called_once_with(ROW)

    def test_delete_workflow_delegates(self):
        with patch("src.core.workflow_store.dynamo.delete_workflow_item", return_value=True) as call:
            assert workflow_store.delete_workflow("wf_abc123") is True

        call.assert_called_once_with("wf_abc123")


class TestNoLogicLeaksIn:
    def test_the_module_imports_only_the_dynamo_service(self):
        """A store that starts validating is a second place rules are
        enforced, which is how the two-gate bug happened one layer up."""
        import ast
        import pathlib

        source = pathlib.Path("src/core/workflow_store.py").read_text()
        modules = {
            node.module for node in ast.walk(ast.parse(source)) if isinstance(node, ast.ImportFrom) and node.module
        }

        assert modules <= {"__future__", "decimal", "src.services"}

    def test_put_does_not_validate(self):
        """Validation lives in core.workflows.put_workflow. This writer is
        named for the ROW precisely so that calling it directly is visibly
        the wrong thing rather than a convenient shortcut."""
        empty_conditions_row = {"workflow_id": "wf_x", "conditions": {}}

        with patch("src.core.workflow_store.dynamo.put_workflow_item") as call:
            workflow_store.put_workflow_record(empty_conditions_row)

        call.assert_called_once_with(empty_conditions_row)


@mock_aws
def test_stored_numbers_keep_order_time_limit_and_duration_condition():
    boto3.client("dynamodb").create_table(
        TableName="CloudAccess-Workflows",
        KeySchema=[{"AttributeName": "workflow_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "workflow_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    with (
        dynamo.default_resource_override(boto3.resource("dynamodb")),
        patch.object(dynamo, "get_workflow_item", _REAL_GET),
        patch.object(dynamo, "scan_workflow_items", _REAL_SCAN),
    ):
        _assert_round_trip()


def _assert_round_trip():
    # The broader rule is created first, so only the priority can put the other ahead.
    broad = workflows.put_workflow(
        name="broad",
        priority=20,
        conditions={"providers_in": ["aws"]},
        action={"auto_approve": True, "duration_hours": 8},
        updated_by="admin@acme.example",
    )
    short = workflows.put_workflow(
        name="short",
        priority=10,
        conditions={"providers_in": ["aws"], "requested_duration_gte": 1, "requested_duration_lte": 2},
        action={"auto_approve": True, "duration_hours": 1},
        updated_by="admin@acme.example",
    )

    rows = workflows.list_workflows()
    stored = workflows.get_workflow(short["workflow_id"])
    decision = workflows.evaluate(
        rows,
        workflows.EvaluationContext(
            requester_email="user@acme.example",
            group_ids=[],
            provider="aws",
            account_id="111111111111",
            permission="ReadOnly",
            requested_duration_hours=1,
        ),
    )

    assert [row["workflow_id"] for row in rows] == [short["workflow_id"], broad["workflow_id"]]
    assert (decision.workflow_id, decision.duration_hours) == (short["workflow_id"], 1)
    for value in (
        stored["priority"],
        stored["action"]["duration_hours"],
        stored["conditions"]["requested_duration_lte"],
    ):
        assert type(value) is int
