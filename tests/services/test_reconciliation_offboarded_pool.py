"""A sandbox pool grant still ``grant_pending`` when its requester is offboarded.

The queue consumer cannot act on ``grant_pending`` and the de-provision marker refuses the normal ``-> granted``
write, so reconciliation makes the row removable itself. ``core.grants.revoke`` and the retire consumer are real.
"""

from datetime import timedelta
from unittest.mock import patch

import boto3
import pytest

from src.config import get_table_name
from src.core.errors import Transient
from src.core.sandbox import work_hook
from src.services import grant_reconciliation, lane_request_store
from tests.core.sandbox.pool_world import NORMAL_ACCOUNT, POOL_ACCOUNT, iso, pool_world


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


def _offboarded_pending_row(world, **fields):
    boto3.client("dynamodb", region_name="us-east-1").create_table(
        TableName=get_table_name("deprovision_markers"),
        KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    defaults = dict(
        status="grant_pending",
        processing_attempt_id="a1",
        provider_operation_id="op1",
        reconciliation_generation=0,
        approval_started_at=iso(world.now - timedelta(minutes=2)),
        scheduler_name="revoke-req-1",
    )
    world.row("req-1", **{**defaults, **fields})
    lane_request_store.put_deprovision_marker("alice@example.com", deprovisioned_at=iso(world.now))


def _reconcile(world):
    with (
        patch.object(
            grant_reconciliation, "execute_check_role_assignment", return_value={"status": "success", "success": True}
        ),
        patch.object(grant_reconciliation, "verify_provider_assignment", return_value=True),
        patch.object(grant_reconciliation, "enqueue_grant_reconciliation") as requeue,
        patch.object(grant_reconciliation, "notify_reconciliation_operators") as alert,
    ):
        result = grant_reconciliation.handle_grant_reconciliation_event(
            {"action": grant_reconciliation.RECONCILE_ACTION, "request_id": "req-1", "generation": 0},
            world.client,
            owner_id="o1",
        )
    return result, requeue, alert


def test_the_row_is_moved_and_marked_in_one_write_and_the_consumer_removes_it(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as world:
        _offboarded_pending_row(world)

        result, requeue, _ = _reconcile(world)

        assert result == {"statusCode": 200, "result": "revoke_queued"}
        requeue.assert_not_called()
        row = world.stored("req-1")
        assert (row.status, row.retire_source) == ("granted", "scim")
        assert row.retire_requested_at
        [(_, payload, group)] = world.sqs.messages()
        assert group == f"account#{POOL_ACCOUNT}" and payload["final_status"] == "revoked"

        assert world.run_queue() == ["revoked"]
        assert world.stored("req-1").status == "revoked"
        assert len(world.provider.revokes) == 1


def test_a_failed_enqueue_leaves_the_marked_row_for_convergence(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as world:
        _offboarded_pending_row(world)

        def broken(action, payload, *, group):
            raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

        work_hook.register(broken)
        result, _, alert = _reconcile(world)

        assert result == {"statusCode": 200, "result": "revoke_queue_failed"}
        alert.assert_called_once()
        row = world.stored("req-1")
        assert row.status == "granted" and row.retire_requested_at


def test_a_row_outside_the_pool_is_never_moved_to_granted_by_this_path(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as world:
        _offboarded_pending_row(world, account_id=NORMAL_ACCOUNT, lease_id=None)

        with patch.object(grant_reconciliation, "hand_off_offboarded_grant_pending_to_granted") as hand_off:
            result, _, _ = _reconcile(world)

        hand_off.assert_not_called()
        assert result == {"statusCode": 200, "result": "revoked"}
        assert world.stored("req-1").status == "revoked"
