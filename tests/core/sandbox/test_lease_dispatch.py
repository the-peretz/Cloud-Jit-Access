"""The lease handlers behind the work-queue consumer, and the operator-resolve producer (Plan 2 Task 5c; H1, R5-6).

Records are handed to ``dispatch.handle_work_record`` exactly as the event source mapping would, with the SQS
arrival group in ``attributes.MessageGroupId``. The direct-invoke producer is driven through
``app_revoke.lambda_handler``.
"""

import json
from datetime import timedelta
from unittest.mock import patch

import pytest

from src import app_revoke
from src.core import grants
from src.core.sandbox import accounts, dispatch, lifecycle, retire
from src.services import sandbox_lease_store, sandbox_sweep
from tests.core.sandbox.lease_world import (
    ARN,
    POOL_ACCOUNT,
    T0,
    iso,
    lease,
    lease_world,
    point,
    put_lease,
    queued,
)

ACCOUNT_GROUP = f"account#{POOL_ACCOUNT}"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    yield


@pytest.fixture(autouse=True)
def _stub_covering_grant_query():
    yield


@pytest.fixture(autouse=True)
def _stub_transient_sibling_query():
    yield


@pytest.fixture
def lw(monkeypatch):
    with lease_world(monkeypatch) as world:
        yield world


def _record(action, payload, group, index=0):
    return {
        "messageId": f"m-{index}",
        "eventSourceARN": ARN,
        "body": json.dumps({"action": action, "payload": payload}),
        "attributes": {"MessageGroupId": group},
    }


def _handle(world, action, payload, group):
    dispatch.handle_work_record(_record(action, payload, group), client=world.client)


def _isb_lease(world, lease_id="L1", **kwargs):
    defaults = {"correlation": f"cab-lease:{lease_id}", "status": "Active", "account": POOL_ACCOUNT}
    defaults.update(kwargs)
    return world.isb.add(expires=T0 + timedelta(days=15), **defaults)


# --- the adapters --------------------------------------------------------------------------------------------


def test_the_lease_handlers_table_has_one_adapter_per_lease_action():
    assert set(dispatch.LEASE_HANDLERS) == dispatch.LEASE_ACTIONS
    assert dispatch.LEASE_HANDLERS["sandbox_provision"] is not dispatch.LEASE_HANDLERS["sandbox_converge_lease"]


def test_a_provision_record_posts_to_isb_once_from_the_lease_group(lw):
    put_lease("L1", status="requested")

    _handle(lw, "sandbox_provision", {"lease_id": "L1"}, "lease#L1")
    _handle(lw, "sandbox_provision", {"lease_id": "L1"}, "lease#L1")  # redelivered

    assert lw.isb.count("request_lease") == 1
    assert lease("L1")["status"] == "provisioning"


def test_a_provision_record_in_an_account_group_is_not_run(lw):
    put_lease("L1", status="requested")

    _handle(lw, "sandbox_provision", {"lease_id": "L1"}, ACCOUNT_GROUP)

    assert lw.isb.count("request_lease") == 0 and lease("L1")["status"] == "requested"


def test_a_converge_lease_record_gets_its_arrival_group(lw):
    isb_lease_id = _isb_lease(lw)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, provision_attempted_at=iso(T0))

    _handle(lw, "sandbox_converge_lease", {"lease_id": "L1"}, "lease#L1")  # no account yet: the handoff

    assert lease("L1")["account_id"] == POOL_ACCOUNT
    assert queued(lw) == [("sandbox_converge_lease", {"lease_id": "L1"}, ACCOUNT_GROUP)]


def test_a_lease_group_message_for_an_assigned_lease_is_forwarded_and_does_nothing_else(lw):
    isb_lease_id = _isb_lease(lw)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, account_id=POOL_ACCOUNT)

    _handle(lw, "sandbox_converge_lease", {"lease_id": "L1"}, "lease#L1")

    assert queued(lw) == [("sandbox_converge_lease", {"lease_id": "L1"}, ACCOUNT_GROUP)]
    assert lease("L1")["status"] == "provisioning" and lw.isb.calls == []  # no state change, no ISB read


def test_a_converge_lease_record_in_the_account_group_runs_the_whole_table(lw):
    isb_lease_id = _isb_lease(lw)
    put_lease(
        "L1", status="provisioning", isb_lease_id=isb_lease_id, account_id=POOL_ACCOUNT, provision_attempted_at=iso(T0)
    )

    _handle(lw, "sandbox_converge_lease", {"lease_id": "L1"}, ACCOUNT_GROUP)

    assert lease("L1")["status"] == "active"


def test_a_sandbox_extend_record_runs_converge_lease(lw):
    isb_lease_id = _isb_lease(lw)
    put_lease(
        "L1",
        status="active",
        isb_lease_id=isb_lease_id,
        account_id=POOL_ACCOUNT,
        started_at=iso(T0),
        expires_at=iso(T0 + timedelta(days=15)),
        extension={"key": "k", "status": "pending", "target_expires_at": iso(T0 + timedelta(days=30)), "attempts": 0},
    )
    point(POOL_ACCOUNT, "L1")

    _handle(lw, "sandbox_extend", {"lease_id": "L1"}, ACCOUNT_GROUP)

    assert lw.isb.patched_expirations() == ["2026-11-24T12:00:00Z"]


def test_an_operator_resolve_record_ends_an_unknown_provision(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    _handle(lw, "sandbox_operator_resolve", {"lease_id": "L1", "outcome": "failed", "operator": "op@x.io"}, "lease#L1")

    assert lease("L1")["status"] == "failed"


def test_a_malformed_operator_resolve_record_is_alerted_and_acked(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    _handle(
        lw, "sandbox_operator_resolve", {"lease_id": "L1", "outcome": "adopt", "operator": "op@x.io"}, "lease#L1"
    )  # no isb id

    assert [reason for reason, _ in lw.alerts()] == ["sandbox_work_failed"]
    assert lease("L1")["status"] == "provisioning"


def test_isb_unavailable_is_acked_not_redelivered(lw):
    from src.services.isb_client import IsbError

    put_lease("L1", status="requested")
    lw.isb.fail("request_lease", IsbError("unavailable"))
    isb_lease_id = _isb_lease(lw, "L2")
    put_lease("L2", status="provisioning", isb_lease_id=isb_lease_id, account_id=POOL_ACCOUNT, holder="b@x.io")
    lw.isb.fail("get_lease", IsbError("unavailable"))

    _handle(lw, "sandbox_provision", {"lease_id": "L1"}, "lease#L1")  # must not raise Transient
    _handle(lw, "sandbox_converge_lease", {"lease_id": "L2"}, ACCOUNT_GROUP)

    assert lw.alerts() == []


# --- the operator-resolve producer (R5-6) -------------------------------------------------------------------


def _produce(event):
    event = {"operator": "op@x.io", **event}  # the operator is required; a case that tests its absence says so
    return app_revoke.lambda_handler({"action": "sandbox_operator_resolve_enqueue", **event}, None)


def test_operator_resolve_direct_invoke_only_enqueues(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    before = lease("L1")

    result = _produce({"lease_id": "L1", "outcome": "failed", "operator": "op@x.io"})

    assert result["statusCode"] == 200
    assert queued(lw) == [
        ("sandbox_operator_resolve", {"lease_id": "L1", "outcome": "failed", "operator": "op@x.io"}, "lease#L1")
    ]
    assert lease("L1") == before  # the producer wrote nothing and called nothing
    assert lw.isb.calls == [] and lw.audit_rows("sandbox.lease_operator_resolved") == []


def test_the_operator_resolve_producer_routes_by_group_for_lease(lw):
    isb_lease_id = _isb_lease(lw)
    put_lease("L1", status="provisioning", isb_lease_id=None, account_id=POOL_ACCOUNT)
    del isb_lease_id

    _produce({"lease_id": "L1", "outcome": "adopt", "isb_lease_id": "abc_DEF-123"})

    assert queued(lw) == [
        (
            "sandbox_operator_resolve",
            {"lease_id": "L1", "outcome": "adopt", "isb_lease_id": "abc_DEF-123", "operator": "op@x.io"},
            ACCOUNT_GROUP,
        )
    ]


@pytest.mark.parametrize(
    "event",
    [
        {"outcome": "failed"},
        {"lease_id": "", "outcome": "failed"},
        {"lease_id": "L1", "outcome": "delete"},
        {"lease_id": "L1", "outcome": "adopt"},
        {"lease_id": "L1", "outcome": "adopt", "isb_lease_id": "has spaces"},
        {"lease_id": "L1", "outcome": "failed", "isb_lease_id": "abc"},
        {"lease_id": "L1", "outcome": "failed", "operator": ""},
        {"lease_id": "L1", "outcome": "failed", "operator": None},
    ],
)
def test_the_operator_resolve_producer_refuses_a_bad_payload(lw, event):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    assert _produce(event)["statusCode"] == 400
    assert queued(lw) == []


def test_the_operator_resolve_producer_refuses_a_missing_or_settled_lease(lw):
    put_lease("L2", status="active", account_id=POOL_ACCOUNT)
    put_lease("L3", status="provisioning", isb_lease_id="already-linked", provision_attempted_at=iso(T0))

    assert _produce({"lease_id": "nope", "outcome": "failed"})["statusCode"] == 404
    assert _produce({"lease_id": "L2", "outcome": "failed"})["statusCode"] == 409
    assert _produce({"lease_id": "L3", "outcome": "adopt", "isb_lease_id": "abc"})["statusCode"] == 409
    assert queued(lw) == []


def test_the_operator_resolve_producer_never_runs_inline_when_the_queue_is_disabled(monkeypatch):
    with lease_world(monkeypatch, queue_enabled=False) as world:
        put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

        result = _produce({"lease_id": "L1", "outcome": "failed"})

        assert result["statusCode"] == 503
        assert lease("L1")["status"] == "provisioning"  # not resolved behind the queue's back
        assert queued(world) == []


def test_a_direct_invoke_of_the_work_action_itself_is_still_refused(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    result = app_revoke.lambda_handler(
        {"action": "sandbox_operator_resolve", "lease_id": "L1", "outcome": "failed", "operator": "op@x.io"}, None
    )

    assert result["statusCode"] == 400
    assert lease("L1")["status"] == "provisioning"


def test_the_producer_action_is_not_a_work_action():
    assert "sandbox_operator_resolve_enqueue" not in dispatch.WORK_ACTIONS


def test_a_produced_message_resolves_the_lease_through_the_consumer(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    _produce({"lease_id": "L1", "outcome": "failed"})
    [call] = list(lw.sqs.sent)
    lw.sqs.sent.clear()

    dispatch.handle_work_record(
        {
            "messageId": "m",
            "eventSourceARN": ARN,
            "body": call["MessageBody"],
            "attributes": {"MessageGroupId": call["MessageGroupId"]},
        },
        client=lw.client,
    )

    assert lease("L1")["status"] == "failed"


# --- H1: unfreeze observation, cleanup and grant work share the account's group --------------------------


def test_unfreeze_observation_and_cleanup_and_grant_are_serialized_in_account_group(lw):
    """Every producer routes the three kinds of work for one account to ONE message group, which is what makes
    SQS FIFO run them one at a time: the lease observation (an unfreeze), the account cleanup and a grant's
    retire. Delivered in order, each message finishes before the next starts."""
    isb_lease_id = _isb_lease(lw, status="Active")
    put_lease(
        "L1",
        status="frozen",
        isb_lease_id=isb_lease_id,
        account_id=POOL_ACCOUNT,
        started_at=iso(T0),
        expires_at=iso(T0 + timedelta(days=15)),
        frozen_at=iso(T0),
    )
    point(POOL_ACCOUNT, "L1")
    lw.row("req-1", status="approved", lease_id="L1", scheduler_name="revoke-req-1")
    # the dispatcher needs the lease table's indexes (lease_world builds them)
    sandbox_sweep.run_convergence(client=lw.client, pass_index=0)
    grants.revoke("req-1", "U-ADMIN", "api", client=lw.client, reason="done", actor_type="user")

    messages = lw.sqs.messages()
    by_action = {action: group for action, _payload, group in messages}
    assert by_action["sandbox_converge_lease"] == ACCOUNT_GROUP  # the unfreeze observation
    assert by_action["sandbox_converge_account"] == ACCOUNT_GROUP  # cleanup
    assert by_action["sandbox_retire_request"] == ACCOUNT_GROUP  # the grant side

    trace = []

    def spy(owner, name):
        real = getattr(owner, name)

        def wrapper(*args, **kwargs):
            trace.append(("enter", name, current[0]))
            try:
                return real(*args, **kwargs)
            finally:
                trace.append(("exit", name, current[0]))

        patch.object(owner, name, wrapper).start()

    current = [None]
    spy(lifecycle, "converge_lease")
    spy(accounts, "converge_account")
    spy(retire, "retire_from_payload")
    sent = list(lw.sqs.sent)
    lw.sqs.sent.clear()
    for index, call in enumerate(sent):
        current[0] = index
        dispatch.handle_work_record(
            {
                "messageId": f"m-{index}",
                "eventSourceARN": ARN,
                "body": call["MessageBody"],
                "attributes": {"MessageGroupId": call["MessageGroupId"]},
            },
            client=lw.client,
        )

    # one message at a time: the trace never interleaves two messages, and each message's work is contiguous
    seen = [entry[2] for entry in trace]
    assert seen == sorted(seen)
    assert lease("L1")["status"] == "active"  # the unfreeze was applied
    assert lw.stored("req-1").status in ("revoked", "expired")  # the grant was retired in the same group


# --- R5-7: late orphan ISB leases are listed once per pass and enqueued per terminal lease -------------------


def _pass(world, **kwargs):
    return sandbox_sweep.run_convergence(client=world.client, pass_index=0, **kwargs)


def _terminal(lease_id, *, isb_lease_id=None, account_id=None, status="ended", **fields):
    put_lease(
        lease_id,
        status="provisioning",
        isb_lease_id=isb_lease_id,
        account_id=account_id,
        reserve=False,
        provision_attempted_at=iso(T0),
        **fields,
    )
    sandbox_lease_store.finish(lease_id, from_statuses={"provisioning"}, to_status=status, end_reason="expired")
    sandbox_lease_store._table().update_item(Key={"pk": f"lease#{lease_id}"}, UpdateExpression="REMOVE pending_notice")


def _converge_leases(world):
    return sorted((p["lease_id"], g) for a, p, g in world.sqs.messages() if a == "sandbox_converge_lease")


def test_a_late_tagged_isb_lease_enqueues_converge_lease_for_the_terminal_bot_lease(lw):
    own = _isb_lease(lw, "L1")
    _terminal("L1", isb_lease_id=own, account_id=POOL_ACCOUNT)
    _terminal("L2", isb_lease_id=None)  # never had an account
    lw.isb.add(correlation="cab-lease:L1", status="Active", account="999900001111")
    lw.isb.add(correlation="cab-lease:L2", status="Provisioning")

    _pass(lw)

    assert _converge_leases(lw) == [("L1", ACCOUNT_GROUP), ("L2", "lease#L2")]  # group_for_lease, before and after


def test_nothing_is_enqueued_for_the_leases_own_isb_lease_or_an_already_recorded_orphan(lw):
    own = _isb_lease(lw, "L1")
    _terminal("L1", isb_lease_id=own, account_id=POOL_ACCOUNT)
    seen = lw.isb.add(correlation="cab-lease:L2", status="Active", account="999900001111")
    _terminal("L2", isb_lease_id=None, orphan_isb_lease_ids=[seen])
    lw.isb.add(correlation=None, status="Active", account=POOL_ACCOUNT)  # untagged
    lw.isb.add(correlation="cab-lease:no-such-lease", status="Active", account=POOL_ACCOUNT)

    _pass(lw)

    assert _converge_leases(lw) == []


def test_an_open_lease_gets_only_its_ordinary_converge_message_not_a_late_orphan_one(lw):
    first = _isb_lease(lw, "L1")
    put_lease("L1", status="provisioning", isb_lease_id=first, provision_attempted_at=iso(T0))
    lw.isb.add(correlation="cab-lease:L1", status="Provisioning")

    _pass(lw)

    assert _converge_leases(lw) == [("L1", "lease#L1")]  # the ordinary open-lease enqueue, once


def test_isb_is_listed_once_per_pass(lw):
    for lease_id in ("L1", "L2", "L3"):
        _terminal(lease_id, isb_lease_id=None)
        lw.isb.add(correlation=f"cab-lease:{lease_id}", status="Active", account="999900001111")

    _pass(lw)

    assert lw.isb.count("list_leases") == 1 and len(_converge_leases(lw)) == 3


def test_a_failing_isb_list_only_logs_and_the_rest_of_the_pass_runs(lw, caplog):
    from src.services.isb_client import IsbError

    lw.isb.fail("list_leases", IsbError("unavailable"))
    put_lease("L9", status="requested")

    _pass(lw)

    assert _converge_leases(lw) == [("L9", "lease#L9")]
    assert lw.alerts() == []
    assert "late orphans" in caplog.text


def test_an_unconfigured_isb_only_logs(lw):
    from src.services import isb_client
    from src.services.isb_client import IsbError

    put_lease("L9", status="requested")
    with patch.object(isb_client.IsbClient, "from_config", side_effect=IsbError("unavailable", "not configured")):
        _pass(lw)

    assert _converge_leases(lw) == [("L9", "lease#L9")]


def test_an_unconfigured_isb_in_the_pass_marks_the_lane_and_alerts_once_an_hour(lw):
    """The pass runs every 15 minutes whether or not a lease exists: it is what keeps the marker (and so the
    refusal of new requests) alive while the client cannot be built, and ends it when the client builds."""
    from datetime import UTC, datetime

    from src.services import isb_client, sandbox_lease_store
    from src.services.isb_client import IsbError

    with patch.object(isb_client.IsbClient, "from_config", side_effect=IsbError("unavailable", "not configured")):
        _pass(lw)
        _pass(lw)

    assert [reason for reason, _ in lw.alerts()] == ["sandbox_isb_unconfigured"]
    assert sandbox_lease_store.isb_unavailable_recently(now=datetime.now(UTC))

    _pass(lw)  # from_config now returns the fake ISB again (the world's default)

    assert not sandbox_lease_store.isb_unavailable_recently(now=datetime.now(UTC))


def test_with_the_queue_disabled_no_isb_client_is_ever_built(monkeypatch):
    from src.services import isb_client

    with lease_world(monkeypatch, queue_enabled=False) as world:
        built = []
        with patch.object(isb_client.IsbClient, "from_config", side_effect=lambda: built.append(1)):
            _pass(world)
        assert built == [] and world.isb.calls == []


def test_the_enqueued_message_alerts_once_and_records_the_late_lease(lw):
    own = _isb_lease(lw, "L1")
    _terminal("L1", isb_lease_id=own, account_id=POOL_ACCOUNT)
    point(POOL_ACCOUNT, "L1")
    late = lw.isb.add(correlation="cab-lease:L1", status="Active", account="999900001111")

    for _ in range(2):
        _pass(lw)
        sent = list(lw.sqs.sent)
        lw.sqs.sent.clear()
        for index, call in enumerate(sent):
            if json.loads(call["MessageBody"])["action"] != "sandbox_converge_lease":
                continue
            dispatch.handle_work_record(
                {
                    "messageId": f"m{index}",
                    "eventSourceARN": ARN,
                    "body": call["MessageBody"],
                    "attributes": {"MessageGroupId": call["MessageGroupId"]},
                },
                client=lw.client,
            )

    orphans = [d for r, d in lw.alerts() if r == "sandbox_lease_orphan"]
    assert len(orphans) == 1 and late in orphans[0]
    assert lease("L1")["orphan_isb_lease_ids"] == [late]
    assert _converge_leases(lw) == []  # recorded: the next pass enqueues nothing for it


def test_a_foreign_users_lease_carrying_a_bot_tag_is_alerted_once_and_never_re_enqueued_forever(lw):
    """M3/R5-30: the dispatcher and ``_late_discoveries`` judge the same ISB leases, so a lease of ANOTHER user that
    carries a terminal lease's tag ends in one alert and a record, not an endless converge loop."""
    own = _isb_lease(lw, "L1")
    _terminal("L1", isb_lease_id=own, account_id=POOL_ACCOUNT)
    point(POOL_ACCOUNT, "L1")
    stranger = lw.isb.add(
        user_email="bob@example.com", correlation="cab-lease:L1", status="Active", account="999900001111"
    )

    for _ in range(3):
        _pass(lw)
        sent = list(lw.sqs.sent)
        lw.sqs.sent.clear()
        for index, call in enumerate(sent):
            if json.loads(call["MessageBody"])["action"] == "sandbox_converge_lease":
                dispatch.handle_work_record(
                    {
                        "messageId": f"m{index}",
                        "eventSourceARN": ARN,
                        "body": call["MessageBody"],
                        "attributes": {"MessageGroupId": call["MessageGroupId"]},
                    },
                    client=lw.client,
                )

    orphans = [d for r, d in lw.alerts() if r == "sandbox_lease_orphan"]
    assert len(orphans) == 1 and stranger in orphans[0] and "another user" in orphans[0]
    assert lease("L1")["orphan_isb_lease_ids"] == [stranger]
