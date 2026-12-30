"""Persistence for approval workflows. Delegation and number types only -- no validation, no decisions.

The same shape as ``src/core/policy_store.py``: every function below delegates
to one in ``src/services/dynamo.py`` by name. The layer exists because
``src/api/`` may never touch DynamoDB (``tests/api/test_api_layering.py``) and
``src/core/workflows.py`` -- which owns validation and the pure evaluator --
should not either, so there is exactly one seam and it is thin enough to be
obviously correct.

Unlike ``policy_store``, this module has no SCIM reads of its own: the
requester's group ids reach the evaluator through
``core.policies.user_group_ids``, the public wrapper Task 6 adds, so the two
modules share one directory reader rather than growing a second.
"""

from __future__ import annotations

from decimal import Decimal

from src.services import dynamo


def _whole_numbers(value):
    """``value`` with DynamoDB's whole-number ``Decimal`` values, at any depth, as ``int``.

    Ordering and matching in ``core.workflows`` accept only ``int``.
    """
    if isinstance(value, dict):
        return {key: _whole_numbers(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_whole_numbers(item) for item in value]
    if isinstance(value, Decimal) and value.is_finite() and value == value.to_integral_value():
        return int(value)
    return value


def get_workflow(workflow_id: str) -> dict | None:
    """One workflow row by its server-generated id, or None."""
    return _whole_numbers(dynamo.get_workflow_item(workflow_id))


def list_workflow_records() -> list[dict]:
    """Every workflow row. Tens of rows; ordering is the caller's job."""
    return _whole_numbers(dynamo.scan_workflow_items())


def put_workflow_record(item: dict) -> None:
    """Persist an already-validated workflow row.

    Named for the ROW, not the operation, because validation -- at least one
    condition, scim-id shapes, duration bounds, the providers enum -- lives in
    ``src.core.workflows.put_workflow``. Calling this directly bypasses all of
    it, which is why callers outside ``core.workflows`` should not. A row with
    zero conditions auto-approves every request in the organization; that is
    the specific hazard the naming is warning about.
    """
    dynamo.put_workflow_item(item)


def delete_workflow(workflow_id: str) -> bool:
    """Delete a workflow row. False if it was already absent (idempotent)."""
    return dynamo.delete_workflow_item(workflow_id)
