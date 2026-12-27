"""core/workflow_store.py delegates and does nothing else.

The value of this module is the LAYER, not the logic: src/api/ may never touch
DynamoDB, and core.workflows must not either -- so there is exactly one seam,
and it is thin enough that these tests can assert it is thin.
"""

from __future__ import annotations

from unittest.mock import patch

from src.core import workflow_store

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

        assert modules <= {"__future__", "src.services"}

    def test_put_does_not_validate(self):
        """Validation lives in core.workflows.put_workflow. This writer is
        named for the ROW precisely so that calling it directly is visibly
        the wrong thing rather than a convenient shortcut."""
        empty_conditions_row = {"workflow_id": "wf_x", "conditions": {}}

        with patch("src.core.workflow_store.dynamo.put_workflow_item") as call:
            workflow_store.put_workflow_record(empty_conditions_row)

        call.assert_called_once_with(empty_conditions_row)
