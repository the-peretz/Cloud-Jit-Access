"""``dispatch.handle_work_record``: one SQS record in, the right unit of sandbox work out (Plan 2 Task 5b).

The consumer never reads the producer switch: every test here that matters runs with
``SANDBOX_WORK_QUEUE_ENABLED`` unset, which is what a ``live`` alias looks like right after the flip apply
or after a rollback. Only ``Transient`` is ever raised (so the record is redelivered); every other failure is
logged, alerted once as ``sandbox_work_failed`` and acked.
"""

import json
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import Transient
from src.core.sandbox import dispatch, work, work_hook
from tests.core.sandbox.pool_world import PERMISSION_SET, POOL_ACCOUNT, assignment, converge_world

ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-work.fifo"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture(autouse=True)
def _stub_covering_grant_query():
    """Override tests/conftest.py's "nothing covers" stub: coverage runs against the real by_status GSI here."""
    yield


@pytest.fixture
def world(monkeypatch):
    # The producer switch is OFF (``queue_enabled=False`` leaves it unset): consumption must not care.
    with converge_world(monkeypatch, queue_enabled=False) as built:
        monkeypatch.setattr(work, "_sqs", built.sqs)
        yield built


@pytest.fixture
def handlers(monkeypatch):
    """An isolated LEASE_HANDLERS table: 5c fills the real one."""
    table: dict = {}
    monkeypatch.setattr(dispatch, "LEASE_HANDLERS", table)
    return table


def record(action, payload, *, group, message_id="m-1") -> dict:
    return {
        "messageId": message_id,
        "eventSourceARN": ARN,
        "body": json.dumps({"action": action, "payload": payload}),
        "attributes": {"MessageGroupId": group},
    }


def _retire_payload(request_id, *, final_status="revoked", **extra) -> dict:
    return {
        "request_id": request_id,
        "actor": "system",
        "actor_type": "system",
        "source": "sandbox",
        "reason": "the sandbox lease ended or changed",
        "final_status": final_status,
        **extra,
    }


def _scheduled(request_id: str) -> dict:
    name = f"revoke-{request_id}"
    return {"scheduler_name": name, "scheduler_arn": f"arn:aws:scheduler:us-east-1:1:schedule/g/{name}"}


def _put_lease(world, lease_id="L1", *, account_id=None, status="provisioning"):
    from src.services import sandbox_lease_store

    item = {
        "pk": f"lease#{lease_id}",
        "kind": "lease",
        "lease_id": lease_id,
        "status": status,
        "holder_email": "alice@example.com",
    }
    if account_id:
        item["account_id"] = account_id
    sandbox_lease_store._table().put_item(Item=item)


def _alert_reasons(world):
    return [reason for reason, _ in world.alerts()]


# --- the action tables ------------------------------------------------------------------------------


def test_the_action_names_and_tables():
    from src.core.sandbox import leases

    assert dispatch.CONVERGE_ACCOUNT_ACTION == "sandbox_converge_account"
    assert dispatch.CONVERGE_LEASE_ACTION == "sandbox_converge_lease"
    assert dispatch.OPERATOR_RESOLVE_ACTION == "sandbox_operator_resolve"
    assert dispatch.LEASE_ACTIONS == frozenset(
        {"sandbox_converge_lease", "sandbox_operator_resolve", leases.PROVISION_ACTION, leases.EXTEND_ACTION}
    )
    assert dispatch.WORK_ACTIONS == dispatch.LEASE_ACTIONS | {
        "sandbox_converge_account",
        "sandbox_retire_request",
        "sandbox_retire_marked_row",
    }
    # Task 5c fills the table: one thin adapter per lease action (sandbox_extend runs converge_lease).
    assert set(dispatch.LEASE_HANDLERS) == dispatch.LEASE_ACTIONS


# --- account work -------------------------------------------------------------------------------------


def test_a_converge_account_record_runs_converge_account_with_the_producer_switch_off(world):
    world.lease("L1", status="frozen")
    world.provider.assignments[POOL_ACCOUNT] = [assignment("u-9", PERMISSION_SET)]
    world.config["sandbox_keep_permission_set_arns"] = ["arn:aws:sso:::permissionSet/ssoins-1/ps-ad0e1"]

    dispatch.handle_work_record(
        record(dispatch.CONVERGE_ACCOUNT_ACTION, {"account_id": POOL_ACCOUNT}, group=f"account#{POOL_ACCOUNT}"),
        client=world.client,
    )

    assert world.provider.deleted == [(POOL_ACCOUNT, PERMISSION_SET, "USER", "u-9")]
    assert world.sqs.sent == []


def test_a_retire_record_ends_the_row_with_the_attribution_it_carries(world):
    world.lease("L1")
    world.row("req-1", status="approved", **_scheduled("req-1"))
    payload = _retire_payload("req-1", final_status="expired", reason="expired after 4 hours")

    dispatch.handle_work_record(
        record("sandbox_retire_request", payload, group=f"account#{POOL_ACCOUNT}"), client=world.client
    )

    assert world.stored("req-1").status == "expired"
    assert len(world.provider.revokes) == 1
    assert "expired after 4 hours" in world.dms()[0]["text"]


# --- a stale schedule event (controller addition G) -----------------------------------------------------


def _expiry_record(row, **fence):
    payload = _retire_payload(row.request_id, final_status="expired", reason="expired after 4 hours", **fence)
    return record("sandbox_retire_request", payload, group=f"account#{POOL_ACCOUNT}")


def test_a_stale_schedule_event_for_a_recapped_row_does_not_retire_it(world):
    """The event fired for the schedule the row had BEFORE it was re-capped: it must not end the row early."""
    world.lease("L1")
    row = world.row("req-1", status="approved", expires_in=timedelta(hours=1), **_scheduled("req-1"))
    stale_fence = {"schedule_name": row.scheduler_name, "expires_at": "2026-10-25T08:00:00+00:00"}
    assert stale_fence["expires_at"] != row.expires_at

    dispatch.handle_work_record(_expiry_record(row, **stale_fence), client=world.client)

    assert world.provider.revokes == []
    assert world.stored("req-1").status == "approved"
    assert world.alerts() == []  # a superseded event is not a failure


def test_a_stale_schedule_event_for_a_renamed_schedule_does_not_retire_the_row(world):
    world.lease("L1")
    row = world.row("req-1", status="approved", **_scheduled("req-1"))

    dispatch.handle_work_record(
        _expiry_record(row, schedule_name="revoke-req-1-old", expires_at=row.expires_at), client=world.client
    )

    assert world.provider.revokes == [] and world.stored("req-1").status == "approved"


def test_an_event_for_the_current_schedule_retires_the_row(world):
    world.lease("L1")
    row = world.row("req-1", status="approved", **_scheduled("req-1"))

    dispatch.handle_work_record(
        _expiry_record(row, schedule_name=row.scheduler_name, expires_at=row.expires_at), client=world.client
    )

    assert world.stored("req-1").status == "expired"


def test_a_retire_without_a_schedule_identity_still_retires(world):
    """The hand-off path and anything queued before the fence existed carry none: they must not be dropped."""
    world.lease("L1")
    row = world.row("req-1", status="approved", **_scheduled("req-1"))

    dispatch.handle_work_record(_expiry_record(row), client=world.client)

    assert world.stored("req-1").status == "expired"


def test_the_schedule_fence_is_only_checked_for_an_expiry(world):
    """An admin revoke carries no fence, and a fence on a ``revoked`` retire is not an expiry's business."""
    world.lease("L1")
    row = world.row("req-1", status="approved", **_scheduled("req-1"))
    payload = _retire_payload("req-1", final_status="revoked", schedule_name="x", expires_at="y")

    dispatch.handle_work_record(
        record("sandbox_retire_request", payload, group=f"account#{POOL_ACCOUNT}"), client=world.client
    )

    assert world.stored(row.request_id).status == "revoked"


# --- the marker retry ---------------------------------------------------------------------------------


def _marked_record(request_id):
    return record("sandbox_retire_marked_row", {"request_id": request_id}, group=f"account#{POOL_ACCOUNT}")


def test_a_marked_row_is_retired_with_the_attribution_it_was_marked_with(world):
    world.lease("L1")
    world.row("req-1", status="approved", **_scheduled("req-1"))
    world.set_marker("req-1", source="scheduler", final_status="expired", reason="expired", by="system")

    dispatch.handle_work_record(_marked_record("req-1"), client=world.client)

    ended = world.stored("req-1")
    assert ended.status == "expired" and ended.retire_requested_at is None
    assert len(world.provider.revokes) == 1


def test_a_row_without_a_marker_is_left_alone(world):
    world.lease("L1")
    world.row("req-1", status="approved")

    dispatch.handle_work_record(_marked_record("req-1"), client=world.client)

    assert world.provider.revokes == [] and world.stored("req-1").status == "approved"


def test_a_marked_non_pool_expiry_waits_for_an_identical_in_flight_sibling(world):
    """N1: the inline expiry skips the delete while an identical request is still moving through grant
    creation; the marked-row retry does the same, and the marker stays for the next pass."""
    world.row("req-1", status="approved", account_id="999988887777", lease_id=None, **_scheduled("req-1"))
    world.set_marker("req-1", source="scheduler", final_status="expired", reason="expired", by="system")
    sibling = MagicMock(request_id="req-2")

    with patch("src.core.sandbox.dispatch.transient_identical_sibling", return_value=sibling) as probe:
        dispatch.handle_work_record(
            record("sandbox_retire_marked_row", {"request_id": "req-1"}, group="account#999988887777"),
            client=world.client,
        )

    probe.assert_called_once()
    assert world.provider.revokes == []
    stored = world.stored("req-1")
    assert stored.status == "approved" and stored.retire_requested_at


def test_a_marked_non_pool_expiry_proceeds_when_no_sibling_is_in_flight(world):
    world.row("req-1", status="approved", account_id="999988887777", lease_id=None, **_scheduled("req-1"))
    world.set_marker("req-1", source="scheduler", final_status="expired", reason="expired", by="system")

    with patch("src.core.sandbox.dispatch.transient_identical_sibling", return_value=None):
        dispatch.handle_work_record(
            record("sandbox_retire_marked_row", {"request_id": "req-1"}, group="account#999988887777"),
            client=world.client,
        )

    assert world.stored("req-1").status == "expired" and len(world.provider.revokes) == 1


def test_an_unreadable_sibling_probe_deletes_nothing_alerts_and_acks(world):
    world.row("req-1", status="approved", account_id="999988887777", lease_id=None, **_scheduled("req-1"))
    world.set_marker("req-1", source="scheduler", final_status="expired", reason="expired", by="system")

    with patch("src.core.sandbox.dispatch.transient_identical_sibling", side_effect=RuntimeError("index down")):
        dispatch.handle_work_record(
            record("sandbox_retire_marked_row", {"request_id": "req-1"}, group="account#999988887777"),
            client=world.client,
        )

    assert world.provider.revokes == []
    assert world.stored("req-1").retire_requested_at  # the marker stays: the next pass retries
    assert _alert_reasons(world) == ["sandbox_work_failed"]


def test_a_marked_pool_row_follows_ownership_and_never_asks_for_a_sibling(world):
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", **_scheduled("req-a"))
    world.row("req-b", status="approved", lease_id="L2")
    world.set_marker("req-a", source="scheduler", final_status="expired", reason="expired", by="system")

    with patch("src.core.sandbox.dispatch.transient_identical_sibling") as probe:
        dispatch.handle_work_record(_marked_record("req-a"), client=world.client)

    probe.assert_not_called()
    assert world.provider.revokes == []  # B owns the pair: A is retired locally
    assert world.stored("req-a").status == "expired"


def test_a_stale_marked_processing_pool_row_is_left_to_the_account_pass(world):
    """Failing the row here would leave its assignment behind; the account pass deletes it first, then fails it."""
    world.lease("L1")
    world.row(
        "req-1",
        status="processing",
        expires_in=None,
        grant_started_ago=timedelta(minutes=45),
        processing_attempt_id="a1",
    )
    world.set_marker("req-1")

    dispatch.handle_work_record(_marked_record("req-1"), client=world.client)

    assert world.stored("req-1").status == "processing"
    assert world.provider.revokes == [] and world.alerts() == []


# --- a handed-off granted row (controller addition D / N2) ---------------------------------------------------


def test_a_handed_off_granted_row_keeps_its_fence_until_the_consumer_ends_it(world, monkeypatch):
    """Reconciliation hands a due ``grant_pending`` row to the queue as ``granted`` with its reconciliation fence
    and the retire marker still on it. The consumer tolerates those fields and clears every one on the final write."""
    from src.services import grant_reconciliation

    world.due_grant_pending()
    # The hand-off enqueues through the registered enqueuer, which needs the producer switch: turn it on for
    # the producer side only; the consumer below runs with the switch exactly as the world built it.
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "true")
    result = grant_reconciliation._expire_reconciled_grant(world.stored("req-1"), MagicMock(), world.client)
    monkeypatch.delenv("SANDBOX_WORK_QUEUE_ENABLED")
    assert result == {"statusCode": 200, "result": "revoke_queued"}
    handed_off = world.stored("req-1")
    assert handed_off.status == "granted"
    assert handed_off.reconciliation_generation and handed_off.grant_expiry_due_at and handed_off.retire_requested_at
    [(action, payload, group)] = world.sqs.messages()

    dispatch.handle_work_record(record(action, payload, group=group), client=world.client)

    ended = world.stored("req-1")
    assert ended.status == "expired"
    for field in (
        "reconciliation_generation",
        "reconciliation_owner",
        "reconciliation_claimed_at",
        "grant_expiry_due_at",
        "scheduler_name",
        "scheduler_arn",
        "expires_at",
        "retire_requested_at",
        "retire_requested_by",
        "retire_final_status",
    ):
        assert getattr(ended, field) is None, field
    assert len(world.provider.revokes) == 1
    assert world.alerts() == []


# --- lease work: forward on arrival, then the handler ----------------------------------------------------------


def test_lease_group_message_queued_before_assignment_forwards_without_state_change(world, handlers):
    """H1: the lease got its account while the message sat in ``lease#L1``. The handler is NOT run and nothing
    on the lease changes; the same action and payload are re-queued on ``account#<id>``."""
    calls = []
    handlers[dispatch.CONVERGE_LEASE_ACTION] = lambda payload, *, client, group: calls.append((payload, group))
    _put_lease(world, "L1", account_id=POOL_ACCOUNT, status="provisioning")
    from src.services import sandbox_lease_store

    before = sandbox_lease_store.get_lease("L1")

    dispatch.handle_work_record(
        record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
    )

    assert calls == []
    assert world.sqs.messages() == [(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, f"account#{POOL_ACCOUNT}")]
    assert sandbox_lease_store.get_lease("L1") == before


def test_a_lease_message_without_an_account_runs_its_handler_in_the_lease_group(world, handlers):
    calls = []
    handlers[dispatch.CONVERGE_LEASE_ACTION] = lambda payload, *, client, group: calls.append((payload, group))
    _put_lease(world, "L1")

    dispatch.handle_work_record(
        record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
    )

    assert calls == [({"lease_id": "L1"}, "lease#L1")]
    assert world.sqs.sent == []


def test_a_lease_message_in_the_account_group_gets_the_arrival_group(world, handlers):
    calls = []
    handlers[dispatch.CONVERGE_LEASE_ACTION] = lambda payload, *, client, group: calls.append((payload, group))
    _put_lease(world, "L1", account_id=POOL_ACCOUNT)

    dispatch.handle_work_record(
        record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group=f"account#{POOL_ACCOUNT}"),
        client=world.client,
    )

    assert calls == [({"lease_id": "L1"}, f"account#{POOL_ACCOUNT}")]


def test_a_lease_message_for_a_missing_lease_is_logged_and_acked(world, handlers, caplog):
    handlers[dispatch.CONVERGE_LEASE_ACTION] = lambda payload, *, client, group: pytest.fail("must not run")

    with caplog.at_level("WARNING"):
        dispatch.handle_work_record(
            record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "gone"}, group="lease#gone"), client=world.client
        )

    assert world.alerts() == []
    assert any("gone" in message for message in caplog.messages)


# --- failures ----------------------------------------------------------------------------------------------


def test_non_transient_failure_alerts_and_acks_transient_failure_retries(world, handlers):
    _put_lease(world, "L1")
    handlers[dispatch.CONVERGE_LEASE_ACTION] = MagicMock(side_effect=RuntimeError("boom"))

    dispatch.handle_work_record(  # returns normally: the record is acked
        record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
    )

    [(reason, detail)] = world.alerts()
    assert reason == "sandbox_work_failed"
    assert dispatch.CONVERGE_LEASE_ACTION in detail and "L1" in detail and "RuntimeError" in detail
    assert "boom" not in detail  # the exception text can carry anything

    world._alerts.clear()
    handlers[dispatch.CONVERGE_LEASE_ACTION] = MagicMock(side_effect=Transient("sqs", reason_code="x"))
    with pytest.raises(Transient):
        dispatch.handle_work_record(
            record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
        )
    assert world.alerts() == []  # a retry is not an alert


def test_a_transient_forward_failure_is_retried(world, handlers):
    _put_lease(world, "L1", account_id=POOL_ACCOUNT)

    class Down:
        def send_message(self, **kwargs):
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "ServiceUnavailable", "Message": "x"}}, "SendMessage")

    import functools

    previous = work_hook.forwarder()
    work_hook.register_forwarder(functools.partial(work.forward_if_assigned, sqs_client=Down()))
    try:
        with pytest.raises(Transient):
            dispatch.handle_work_record(
                record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
            )
    finally:
        work_hook.register_forwarder(previous)


def test_without_a_forwarder_a_lease_message_is_refused_not_run_in_the_wrong_group(world, handlers):
    handlers[dispatch.CONVERGE_LEASE_ACTION] = lambda payload, *, client, group: pytest.fail("must not run")
    _put_lease(world, "L1", account_id=POOL_ACCOUNT)
    previous = work_hook.forwarder()
    work_hook.register_forwarder(None)
    try:
        dispatch.handle_work_record(
            record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
        )
    finally:
        work_hook.register_forwarder(previous)

    assert _alert_reasons(world) == ["sandbox_work_failed"]


def test_an_unregistered_lease_action_is_a_non_transient_failure(world, handlers):
    _put_lease(world, "L1")

    dispatch.handle_work_record(
        record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
    )

    assert _alert_reasons(world) == ["sandbox_work_failed"]


@pytest.mark.parametrize(
    "body",
    ["not json", json.dumps({"payload": {}}), json.dumps({"action": "sandbox_no_such_action", "payload": {}})],
)
def test_a_malformed_or_unknown_record_is_alerted_and_acked(world, body):
    dispatch.handle_work_record(
        {"messageId": "m-1", "body": body, "attributes": {"MessageGroupId": "account#1"}}, client=world.client
    )

    assert _alert_reasons(world) == ["sandbox_work_failed"]
    # Nothing was parsed, so nothing durable exists to retry: the alert must not promise a retry (R5-23).
    [(_, detail)] = world.alerts()
    assert "not retried" in detail and "retries it" not in detail


def test_a_failing_alert_never_turns_an_ack_into_a_retry(world, handlers):
    _put_lease(world, "L1")
    handlers[dispatch.CONVERGE_LEASE_ACTION] = MagicMock(side_effect=RuntimeError("boom"))

    with patch("src.core.sandbox.dispatch.notify_operators", side_effect=RuntimeError("slack down")):
        dispatch.handle_work_record(
            record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"), client=world.client
        )


def test_a_retire_payload_with_a_bad_attribution_is_a_poison_message_not_a_retry(world):
    world.lease("L1")
    world.row("req-1", status="approved")
    payload = _retire_payload("req-1")
    payload["source"] = "carrier-pigeon"

    dispatch.handle_work_record(
        record("sandbox_retire_request", payload, group=f"account#{POOL_ACCOUNT}"), client=world.client
    )

    assert _alert_reasons(world) == ["sandbox_work_failed"]
    assert world.provider.revokes == [] and world.stored("req-1").status == "approved"


# --- AWS SDK errors redeliver; a failed retire leaves a marker (R5-23) -------------------------------------------


def _throttle():
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "GetItem")


def _retire_record(request_id, **overrides):
    payload = _retire_payload(request_id, actor="U-ADMIN", actor_type="user", source="api", reason="offboarded")
    payload.update(overrides)
    return record("sandbox_retire_request", payload, group=f"account#{POOL_ACCOUNT}")


@pytest.mark.parametrize(
    "error", [_throttle(), __import__("botocore").exceptions.EndpointConnectionError(endpoint_url="x")]
)
def test_an_aws_sdk_error_through_a_retire_redelivers_and_is_not_alerted(world, error):
    world.lease("L1")
    world.row("req-1", status="approved")

    with patch("src.core.sandbox.retire.get_access_request", side_effect=error):
        with pytest.raises(Transient) as raised:
            dispatch.handle_work_record(_retire_record("req-1"), client=world.client)

    assert raised.value.__cause__ is error
    assert world.alerts() == []  # a redelivery is not a drop


@pytest.mark.parametrize("which", ["converge_account", "lease_handler", "marked_retire"])
def test_an_aws_sdk_error_from_any_handler_redelivers(world, handlers, which):
    _put_lease(world, "L1")
    handlers[dispatch.CONVERGE_LEASE_ACTION] = MagicMock(side_effect=_throttle())
    world.row("req-1", status="approved")
    world.set_marker("req-1")
    cases = {
        "converge_account": (
            record(dispatch.CONVERGE_ACCOUNT_ACTION, {"account_id": POOL_ACCOUNT}, group=f"account#{POOL_ACCOUNT}"),
            patch("src.core.sandbox.accounts.converge_account", side_effect=_throttle()),
        ),
        "lease_handler": (
            record(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L1"}, group="lease#L1"),
            patch("src.core.sandbox.dispatch.LEASE_ACTIONS", dispatch.LEASE_ACTIONS),
        ),
        "marked_retire": (
            _marked_record("req-1"),
            patch("src.core.sandbox.retire.retire_marked_row", side_effect=_throttle()),
        ),
    }
    rec, patcher = cases[which]

    with patcher, pytest.raises(Transient):
        dispatch.handle_work_record(rec, client=world.client)

    assert world.alerts() == []


def test_a_non_transient_retire_failure_leaves_a_marker_with_the_payloads_attribution_and_acks(world):
    """An admin revoke has no other durable trace: the marker is what the next pass retries."""
    world.lease("L1")
    world.row("req-1", status="approved", **_scheduled("req-1"))

    with patch("src.core.sandbox.retire.revoke_now", side_effect=RuntimeError("provider exploded")):
        dispatch.handle_work_record(_retire_record("req-1"), client=world.client)  # acks: returns normally

    row = world.stored("req-1")
    assert row.status == "approved" and row.retire_requested_at
    assert (row.retire_requested_by, row.retire_actor_type, row.retire_source) == ("U-ADMIN", "user", "api")
    assert (row.retire_reason, row.retire_final_status) == ("offboarded", "revoked")
    [(reason, detail)] = world.alerts()
    assert reason == "sandbox_work_failed"
    assert "marker" in detail and "req-1" in detail and "RuntimeError" in detail and "provider exploded" not in detail

    # And the marker really is what retries it, with that attribution.
    dispatch.handle_work_record(_marked_record("req-1"), client=world.client)
    ended = world.stored("req-1")
    assert ended.status == "revoked" and ended.retire_requested_at is None
    assert len(world.provider.revokes) == 1


def test_a_marker_that_cannot_be_written_redelivers_rather_than_acks(world):
    world.lease("L1")
    world.row("req-1", status="approved")

    with (
        patch("src.core.sandbox.retire.revoke_now", side_effect=RuntimeError("provider exploded")),
        patch("src.core.sandbox.dispatch.mark_retire_requested", side_effect=_throttle()),
    ):
        with pytest.raises(Transient):
            dispatch.handle_work_record(_retire_record("req-1"), client=world.client)

    assert world.alerts() == []


def test_a_failed_retire_of_a_row_that_already_ended_writes_no_marker_and_says_so(world):
    world.lease("L1")
    world.row("req-1", status="revoked", expires_in=None)

    with patch("src.core.sandbox.retire.retire_request", side_effect=RuntimeError("boom")):
        dispatch.handle_work_record(_retire_record("req-1"), client=world.client)

    assert world.stored("req-1").retire_requested_at is None
    [(_, detail)] = world.alerts()
    assert "marker" not in detail and "not retried" in detail


def test_the_alert_for_a_poison_retire_does_not_promise_a_retry(world):
    world.lease("L1")
    world.row("req-1", status="approved")

    dispatch.handle_work_record(_retire_record("req-1", source="carrier-pigeon"), client=world.client)

    [(_, detail)] = world.alerts()
    assert "not retried" in detail
    assert world.stored("req-1").retire_requested_at is None


def test_the_operator_message_does_not_promise_a_retry():
    from src.services import ops_notify

    message = ops_notify.OPERATOR_MESSAGES["sandbox_work_failed"]
    assert "retries the account or lease" not in message and "dropped" not in message


# --- a marked expiry that keeps waiting on an in-flight sibling (M-3) -----------------------------------------------


def _marked_non_pool_expiry(world, *, marked_ago):
    from datetime import UTC, datetime

    world.row("req-1", status="approved", account_id="999988887777", lease_id=None, **_scheduled("req-1"))
    world.set_marker("req-1", source="scheduler", final_status="expired", reason="expired", by="system")
    import boto3

    boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests").update_item(
        Key={"request_id": "req-1"},
        UpdateExpression="SET retire_requested_at = :t",
        ExpressionAttributeValues={":t": (datetime.now(UTC) - marked_ago).isoformat()},
    )


def _wait_on_sibling(world):
    with patch("src.core.sandbox.dispatch.transient_identical_sibling", return_value=MagicMock(request_id="req-2")):
        dispatch.handle_work_record(
            record("sandbox_retire_marked_row", {"request_id": "req-1"}, group="account#999988887777"),
            client=world.client,
        )


def test_a_marked_expiry_waiting_on_a_sibling_alerts_once_after_three_passes_and_keeps_retrying(world):
    _marked_non_pool_expiry(world, marked_ago=timedelta(minutes=50))

    _wait_on_sibling(world)
    _wait_on_sibling(world)

    [(reason, detail)] = world.alerts()
    assert reason == "sandbox_check_incomplete" and "req-1" in detail and "req-2" in detail
    stored = world.stored("req-1")
    assert stored.status == "approved" and stored.retire_requested_at  # still marked: it keeps retrying
    assert world.provider.revokes == []


def test_a_marked_expiry_waiting_on_a_sibling_is_quiet_inside_the_bound(world):
    _marked_non_pool_expiry(world, marked_ago=timedelta(minutes=20))

    _wait_on_sibling(world)

    assert world.alerts() == []


def test_the_sibling_wait_alert_has_its_own_claim_and_is_not_suppressed_by_the_enqueue_failure_claim(world):
    """N-4: ``retire_enqueue_alerted_at`` is the hand-off enqueue failure's once-only marker. A row that already
    claimed it must still get its own sibling-wait alert, once."""
    _marked_non_pool_expiry(world, marked_ago=timedelta(minutes=50))
    from src.services.dynamo import claim_retire_enqueue_alert

    assert claim_retire_enqueue_alert("req-1", alerted_at="2026-10-25T00:00:00+00:00") is True

    _wait_on_sibling(world)
    _wait_on_sibling(world)

    [(reason, detail)] = world.alerts()
    assert reason == "sandbox_check_incomplete" and "req-1" in detail
