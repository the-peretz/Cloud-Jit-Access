"""The full flow of a due ``grant_pending`` pool row (Plan 2 Task 5a fix round 2, X1; R5-15).

Driven to the END STATE, not to ``revoke_queued``: reconciliation hands the expiry to the queue, the consumer
runs, and the access is really gone. The first round's tests stopped at the hand-off, which is how a deadlock
(a ``grant_pending`` row nobody would ever settle) stayed green.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import Transient
from src.core.sandbox import work_hook
from src.services import grant_reconciliation
from tests.core.sandbox.pool_world import POOL_ACCOUNT, pool_world


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture
def world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as built:
        yield built


@pytest.fixture
def audit_rows():
    with patch("src.core.audit.put_audit_event") as put:
        yield lambda action=None: [
            c.args[0] for c in put.call_args_list if action is None or c.args[0]["action"] == action
        ]


def _reconcile(world, request_id="req-1"):
    return grant_reconciliation._expire_reconciled_grant(world.stored(request_id), MagicMock(), world.client)


def test_a_due_grant_pending_pool_row_is_really_expired_by_the_consumer(world, audit_rows):
    world.due_grant_pending()

    result = _reconcile(world)

    assert result == {"statusCode": 200, "result": "revoke_queued"}
    # The row left grant_pending BEFORE the retire was queued, so the consumer can act on it.
    handed_off = world.stored("req-1")
    assert handed_off.status == "granted"
    assert handed_off.grant_expiry_due_at and handed_off.scheduler_name and handed_off.expires_at

    assert world.run_queue() == ["revoked"]

    assert len(world.provider.revokes) == 1
    ended = world.stored("req-1")
    assert ended.status == "expired"
    assert ended.retire_requested_at is None
    assert len(audit_rows("grant.expired")) == 1
    assert audit_rows("grant.revoked") == []
    [dm] = world.dms()
    assert "expired after reconciliation" in dm["text"]


def test_a_marker_written_by_the_scheduled_expiry_is_cleared_by_the_same_flow(world, audit_rows):
    """Scheduled expiry (deferred + marker), then reconciliation hands off, then the consumer retires."""
    world.due_grant_pending()
    world.sqs.sent.clear()
    from src.core.sandbox import retire

    assert (
        retire.retire_request("req-1", client=world.client, reason="expired after 1 hours", final_status="expired")
        == "deferred"
    )
    assert world.stored("req-1").retire_requested_at

    _reconcile(world)
    assert world.run_queue() == ["revoked"]

    ended = world.stored("req-1")
    assert ended.status == "expired" and ended.retire_requested_at is None
    assert len(world.provider.revokes) == 1


def test_the_reconciliation_redrive_cannot_loop_a_handed_off_row(world):
    world.due_grant_pending()
    _reconcile(world)

    # A redrive re-reads the row: it is no longer grant_pending, so the fenced transition refuses.
    again = grant_reconciliation._expire_reconciled_grant(world.stored("req-1"), MagicMock(), world.client)

    assert again == {"statusCode": 200, "result": "stale"}


def test_a_handed_off_row_cannot_be_finalized_rearmed_or_announced(world):
    """A later approver click, or a resumed finalize, on the ``granted`` row must do nothing."""
    from src.core import approvals

    import boto3

    # A catalog the finalize path can validate, so that without the guard it really would go on to schedule.
    boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").update_item(
        Key={"account_id": POOL_ACCOUNT},
        UpdateExpression="SET available_roles = :r",
        ExpressionAttributeValues={":r": [{"name": "DevAdminAccess", "time_limited": True, "duration_hours": 4}]},
    )
    world.due_grant_pending()
    _reconcile(world)
    row = world.stored("req-1")
    presenter = MagicMock()

    with (
        patch("src.core.approvals.send_request_result") as dm,
        patch("src.core.approvals.maybe_schedule_revocation") as schedule,
    ):
        approvals.finalize_approval(row, "U-APPROVER", world.client, presenter=presenter)
        approvals.approve(request_id=row.request_id, approver_id="U-APPROVER", client=world.client, presenter=presenter)

    dm.assert_not_called()
    schedule.assert_not_called()
    stored = world.stored("req-1")
    assert stored.status == "granted"  # untouched: still the consumer's to expire
    assert world.provider.revokes == []


def test_an_enqueue_failure_after_the_hand_off_writes_the_marker_alerts_once_and_does_not_raise(world):
    world.due_grant_pending()

    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    with patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert:
        first = _reconcile_row_again(world)
        second = _reconcile_row_again(world)

    assert first["statusCode"] == 200 and second["statusCode"] == 200  # never re-raised into the redrive
    stored = world.stored("req-1")
    assert stored.status == "granted"
    assert stored.retire_requested_at and stored.retire_final_status == "expired"
    assert world.provider.revokes == []  # no inline delete
    alert.assert_called_once()
    assert alert.call_args.kwargs["reason"] == "sandbox_check_incomplete"


def _reconcile_row_again(world):
    return grant_reconciliation._expire_reconciled_grant(world.stored("req-1"), MagicMock(), world.client)


def test_an_unreadable_pool_check_with_the_queue_enabled_never_deletes_inline(world):
    world.due_grant_pending()

    with (
        patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")),
        patch.object(grant_reconciliation, "_manual_review", return_value={"statusCode": 200}) as review,
        patch("src.services.grant_reconciliation.execute_revoke_role") as revoke,
    ):
        _reconcile(world)

    review.assert_called_once()
    revoke.assert_not_called()
    assert world.stored("req-1").status == "grant_pending"


def test_with_the_queue_disabled_the_reconciled_expiry_reads_no_account_and_runs_inline(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as world:
        world.due_grant_pending()

        with (
            patch("src.services.dynamo.get_account", side_effect=AssertionError("the accounts table must not be read")),
            patch("src.services.grant_reconciliation.execute_revoke_role", return_value={"success": True}) as revoke,
        ):
            result = _reconcile(world)

        assert result == {"statusCode": 200, "result": "expired"}
        revoke.assert_called_once()
        assert world.stored("req-1").status == "expired"
        assert world.sqs.sent == []


# --- R5-19: the marker is written in the SAME conditional update as the hand-off --------------------------------


class _SpyDdb:
    """The real (moto) resource, recording every ``update_item`` made on the access-requests table."""

    def __init__(self, real, calls):
        self._real, self._calls = real, calls

    def Table(self, name):  # noqa: N802 -- boto3's spelling
        table = self._real.Table(name)
        if name != "test-access-requests":
            return table
        calls = self._calls

        class _Table:
            def update_item(self, **kwargs):
                calls.append(kwargs)
                return table.update_item(**kwargs)

            def __getattr__(self, item):
                return getattr(table, item)

        return _Table()


@pytest.fixture
def updates():
    from src.services import dynamo

    calls = []
    with patch("src.services.dynamo._get_dynamodb", return_value=_SpyDdb(dynamo._get_dynamodb(), calls)):
        yield calls


def test_the_hand_off_update_sets_the_status_and_the_marker_together(world, updates):
    world.due_grant_pending()

    _reconcile(world)

    handoff = [u for u in updates if ":granted" in u.get("ExpressionAttributeValues", {})]
    assert len(handoff) == 1  # one write moves the row out of grant_pending
    expression = handoff[0]["UpdateExpression"]
    for attribute in (
        "#status = :granted",
        "retire_requested_at",
        "retire_requested_by",
        "retire_actor_type",
        "retire_reason",
        "retire_source",
        "retire_final_status",
    ):
        assert attribute in expression
    assert [u for u in updates if "retire_requested_at" in u.get("UpdateExpression", "")] == handoff  # no 2nd writer
    stored = world.stored("req-1")
    assert stored.status == "granted"
    assert (stored.retire_requested_by, stored.retire_actor_type) == ("system", "system")
    assert (stored.retire_source, stored.retire_final_status) == ("sandbox", "expired")
    assert stored.retire_reason == "expired after reconciliation"


def test_a_crash_between_the_hand_off_and_the_enqueue_leaves_the_marker_for_convergence(world):
    world.due_grant_pending()

    def dies(action, payload, *, group):
        raise MemoryError("the Lambda ran out of memory")

    work_hook.register(dies)

    with pytest.raises(MemoryError):
        _reconcile(world)

    stored = world.stored("req-1")
    assert stored.status == "granted" and stored.retire_requested_at  # the intent survived the crash
    # Convergence (5b) retries the marked row and the access really goes.
    from src.core.sandbox import retire

    assert retire.retire_marked_row("req-1", client=world.client) == "revoked"
    assert world.stored("req-1").status == "expired" and len(world.provider.revokes) == 1


def test_an_enqueue_failure_after_the_hand_off_makes_no_second_marker_write(world, updates):
    world.due_grant_pending()

    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    with patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert:
        result = _reconcile(world)

    assert result["statusCode"] == 200
    assert len([u for u in updates if "retire_requested_at" in u.get("UpdateExpression", "")]) == 1
    alert.assert_called_once()


def test_a_hand_off_that_fails_ambiguously_is_retryable_not_a_terminal_answer(world):
    world.due_grant_pending()

    with patch("src.services.grant_reconciliation.hand_off_due_grant_pending_to_granted", side_effect=OSError("net")):
        with pytest.raises(OSError):
            _reconcile(world)

    assert world.stored("req-1").status == "grant_pending"  # the redrive retries it
    assert world.sqs.sent == [] and world.provider.revokes == []


def test_a_hand_off_whose_write_landed_before_the_error_still_queues_the_retire(world):
    world.due_grant_pending()
    from src.services import dynamo

    real = dynamo.hand_off_due_grant_pending_to_granted

    def lands_then_errors(*args, **kwargs):
        real(*args, **kwargs)
        raise OSError("the response was lost")

    with patch(
        "src.services.grant_reconciliation.hand_off_due_grant_pending_to_granted", side_effect=lands_then_errors
    ):
        result = _reconcile(world)

    assert result == {"statusCode": 200, "result": "revoke_queued"}
    assert world.run_queue() == ["revoked"]


def test_a_hand_off_that_loses_to_a_concurrent_settle_writes_no_marker_and_queues_nothing(world):
    world.due_grant_pending()
    request = world.stored("req-1")
    world.set_status("req-1", "approved")  # the row settled between the read and the hand-off

    result = grant_reconciliation._expire_reconciled_grant(request, MagicMock(), world.client)

    assert result == {"statusCode": 200, "result": "stale"}
    assert world.stored("req-1").retire_requested_at is None
    assert world.sqs.sent == []
