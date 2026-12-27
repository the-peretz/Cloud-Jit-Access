"""The 15-minute pass as an enqueue-only dispatcher, end to end with the consumer (Plan 2 Task 5b).

moto (access requests, accounts, lease table), a fake Identity Center, a recording SQS fake and a fake Slack
client. ``deliver`` plays the FIFO consumer: it hands every queued record to ``dispatch.handle_work_record``,
in order, exactly as the event source mapping would.
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import boto3
import pytest

from src import app_revoke
from src.core import approvals, grants
from src.core import flags
from src.core.policies import RuleDecision
from src.core.sandbox import accounts, dispatch, leases, retire, team, work, work_hook
from src.services import sandbox_lease_store, sandbox_sweep
from tests.core.sandbox.lease_world import FakeIsb
from tests.core.sandbox.pool_world import (
    KEEP_ADMIN,
    NORMAL_ACCOUNT,
    PERMISSION_SET,
    POOL_ACCOUNT,
    PRINCIPAL,
    RecordingSqs,
    assignment,
    converge_world,
)

ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-work.fifo"
GROUP = f"account#{POOL_ACCOUNT}"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture(autouse=True)
def _stub_covering_grant_query():
    """Override tests/conftest.py's "nothing covers" stub: coverage runs against the real by_status GSI here."""
    yield


@pytest.fixture(autouse=True)
def _stub_transient_sibling_query():
    """Override tests/conftest.py's empty sibling stub: nothing here seeds a sibling, so the real read is empty."""
    yield


@pytest.fixture
def world(monkeypatch):
    from src.services import isb_client

    with converge_world(monkeypatch, queue_enabled=True) as built:
        monkeypatch.setenv("SANDBOX_WORK_QUEUE_ARN", ARN)
        monkeypatch.setattr(work, "_sqs", built.sqs)
        # The dispatcher lists ISB for late orphans (R5-7): never build the real client from config here.
        built.isb = FakeIsb()
        monkeypatch.setattr(isb_client.IsbClient, "from_config", classmethod(lambda cls: built.isb))
        yield built


ALICE = "alice@example.com"


@pytest.fixture
def lease_seams(monkeypatch):
    """The seams ``request_lease`` / ``extend_lease`` read: the flag on, one team, an allow rule."""
    monkeypatch.setenv("FLAG_SANDBOX_LEASES", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    monkeypatch.setattr(team, "teams_for", lambda email: ["Platform"])
    monkeypatch.setattr(
        leases.policies, "evaluate_request", lambda *a, **k: RuleDecision(action="allow", rule_id="rule-1")
    )
    monkeypatch.setattr(leases, "get_config_value", lambda key, **kw: None)


def _request_lease(key="k1", email=ALICE):
    """The api's request, through core's default enqueue (the registered ``work.enqueue``)."""
    return leases.request_lease(
        holder_email=email, source="web", justification="load test", jira_ref=None, team=None, idempotency_key=key
    )


def _activate_on_the_pool_account(lease_id):
    started = datetime.now(UTC) - timedelta(days=5)
    assert sandbox_lease_store.claim(
        lease_id,
        from_statuses={"requested"},
        to_status="active",
        set_fields={
            "account_id": POOL_ACCOUNT,
            "started_at": started.isoformat(timespec="microseconds"),
            "expires_at": (started + timedelta(days=15)).isoformat(timespec="microseconds"),
        },
    )


def _pass(world, **kwargs):
    return sandbox_sweep.run_convergence(client=world.client, pass_index=0, **kwargs)


def deliver(world) -> int:
    """Hand every queued record to the consumer, in order. Records the consumer queues are NOT redelivered here."""
    sent = list(world.sqs.sent)
    world.sqs.sent.clear()
    for index, call in enumerate(sent):
        record = {
            "messageId": f"m-{index}",
            "eventSourceARN": ARN,
            "body": call["MessageBody"],
            "attributes": {"MessageGroupId": call["MessageGroupId"]},
        }
        dispatch.handle_work_record(record, client=world.client)
    return len(sent)


def _put_lease(lease_id, *, status, account_id=None, pending_notice=None):
    item = {
        "pk": f"lease#{lease_id}",
        "kind": "lease",
        "lease_id": lease_id,
        "status": status,
        "holder_email": "a@x.io",
    }
    if account_id:
        item["account_id"] = account_id
    if pending_notice:
        item["pending_notice"] = pending_notice
    sandbox_lease_store._table().put_item(Item=item)


def _scheduled(request_id: str) -> dict:
    name = f"revoke-{request_id}"
    return {"scheduler_name": name, "scheduler_arn": f"arn:aws:scheduler:us-east-1:1:schedule/g/{name}"}


# --- the dispatcher only enqueues -----------------------------------------------------------------------


def _with_leases_index(world):
    """The pool world's lease table has no GSIs; the dispatcher's locators need them."""
    client = boto3.client("dynamodb", region_name="us-east-1")
    client.delete_table(TableName="test-sandbox-leases")
    client.create_table(
        TableName="test-sandbox-leases",
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "kind", "AttributeType": "S"},
            {"AttributeName": "status", "AttributeType": "S"},
            {"AttributeName": "pending_notice", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "kind-status-index",
                "KeySchema": [
                    {"AttributeName": "kind", "KeyType": "HASH"},
                    {"AttributeName": "status", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            },
            {
                "IndexName": "pending-notice-index",
                "KeySchema": [{"AttributeName": "pending_notice", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            },
        ],
    )
    sandbox_lease_store.reset_dynamodb()


@pytest.fixture
def indexed(world):
    _with_leases_index(world)
    return world


def test_the_dispatcher_only_enqueues_account_lease_and_marker_work(indexed):
    world = indexed
    world.lease("L1")  # active, on the pool account
    _put_lease("L2", status="requested")  # no account yet
    _put_lease("L3", status="ended", account_id="5555", pending_notice="1")  # terminal, notice undelivered
    _put_lease("L4", status="failed")  # terminal, nothing pending: not dispatched
    world.row("req-m", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None, **_scheduled("req-m"))
    world.set_marker("req-m")

    counts = _pass(world)

    assert sorted(world.sqs.messages(), key=repr) == sorted(
        [
            ("sandbox_converge_account", {"account_id": POOL_ACCOUNT}, GROUP),
            ("sandbox_converge_lease", {"lease_id": "L1"}, GROUP),
            ("sandbox_converge_lease", {"lease_id": "L2"}, "lease#L2"),
            ("sandbox_converge_lease", {"lease_id": "L3"}, "account#5555"),
            ("sandbox_retire_marked_row", {"request_id": "req-m"}, f"account#{NORMAL_ACCOUNT}"),
        ],
        key=repr,
    )
    # An enqueue-only pass: not one provider call.
    assert (world.provider.list_calls, world.provider.revokes, world.provider.deleted) == ([], [], [])
    assert counts["accounts"] == 1
    assert counts["enqueued"] == {"accounts": 1, "leases": 3, "marked_rows": 1}


def test_a_lease_is_re_read_before_it_is_routed_and_every_locator_is_paged_to_the_end(indexed, monkeypatch):
    world = indexed
    _put_lease("L1", status="active", account_id=POOL_ACCOUNT)
    pages = {
        "active": [([{"lease_id": "L-stale"}], {"k": 1}), ([{"lease_id": "L1"}], None)],
    }
    real = sandbox_lease_store.leases_by_status

    def paged(status, *, limit=100, start_key=None):
        queue = pages.get(status)
        if queue is None:
            return real(status, limit=limit, start_key=start_key)
        return queue.pop(0)

    monkeypatch.setattr(sandbox_lease_store, "leases_by_status", paged)

    _pass(world)

    leases_sent = [m for m in world.sqs.messages() if m[0] == "sandbox_converge_lease"]
    # L-stale was located by an index page but does not exist when re-read: never routed. L1 sits on page two.
    assert leases_sent == [("sandbox_converge_lease", {"lease_id": "L1"}, GROUP)]


def test_sandbox_work_never_runs_inline(indexed, lease_seams):
    """Queue enabled: the schedule dispatcher, the api request and extension, the finalize recheck and a pool-row
    revoke only enqueue, each to the right group, and the provider is never touched."""
    world = indexed
    requested = _request_lease()
    _activate_on_the_pool_account(requested["lease_id"])
    leases.extend_lease(holder_email=ALICE, source="web", lease_id=requested["lease_id"], idempotency_key="e1")
    api_messages = world.sqs.messages()
    assert [(a, p["lease_id"], g) for a, p, g in api_messages] == [
        ("sandbox_provision", requested["lease_id"], f"lease#{requested['lease_id']}"),
        ("sandbox_extend", requested["lease_id"], GROUP),
    ]
    world.sqs.sent.clear()
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", finalization_attempt_id="att-1", **_scheduled("req-a"))

    _pass(world)
    approvals._revoke_if_sandbox_closed(world.stored("req-a"), "U-APPROVER", world.client, presenter=_QuietPresenter())
    revoked = grants.revoke("req-a", "U-ADMIN", "api", client=world.client, reason="incident over", actor_type="user")

    assert revoked.status == "approved"  # "queued" is told from "revoked" by the unchanged status
    actions = [(action, group) for action, _payload, group in world.sqs.messages()]
    assert ("sandbox_converge_account", GROUP) in actions
    assert actions.count(("sandbox_retire_request", GROUP)) == 2  # the recheck and the manual revoke
    assert (world.provider.list_calls, world.provider.revokes, world.provider.deleted) == ([], [], [])
    assert world.stored("req-a").status == "approved"


class _QuietPresenter:
    def notify_actor(self, actor_id, text):
        pass

    def render_status(self, request):
        pass


def test_every_producer_emits_group_for_lease(indexed, lease_seams):
    """H1: assert the MessageGroupId actually sent, for each producer, before and after the account is assigned."""
    world = indexed
    # Producers 1-2: the dispatcher, for an open lease and a terminal lease with a pending notice, each routed by
    # group_for_lease: lease#<id> while it has no account, account#<id> once it has one.
    _put_lease("L-open", status="provisioning")
    _put_lease("L-notice", status="ended", pending_notice="1")
    _pass(world)
    before = {p["lease_id"]: g for a, p, g in world.sqs.messages() if a == "sandbox_converge_lease"}
    assert before == {"L-open": "lease#L-open", "L-notice": "lease#L-notice"}

    world.sqs.sent.clear()
    table = sandbox_lease_store._table()
    for lease_id in ("L-open", "L-notice"):
        table.update_item(
            Key={"pk": f"lease#{lease_id}"},
            UpdateExpression="SET account_id = :a",
            ExpressionAttributeValues={":a": POOL_ACCOUNT},
        )
    _pass(world)
    after = {p["lease_id"]: g for a, p, g in world.sqs.messages() if a == "sandbox_converge_lease"}
    assert after == {"L-open": GROUP, "L-notice": GROUP}

    # Producer 3: the api's request and extension, through request_lease / extend_lease and core's default
    # enqueue (the registered work.enqueue): lease# before the account is assigned, account# after.
    world.sqs.sent.clear()
    requested = _request_lease()
    _activate_on_the_pool_account(requested["lease_id"])
    leases.extend_lease(holder_email=ALICE, source="web", lease_id=requested["lease_id"], idempotency_key="e1")
    assert [g for _a, _p, g in world.sqs.messages()] == [f"lease#{requested['lease_id']}", GROUP]

    # Producers 4-6: the post-assign recheck, a manual revoke and the scheduled expiry of a pool row: account#.
    world.sqs.sent.clear()
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", finalization_attempt_id="att-1", **_scheduled("req-a"))
    approvals._revoke_if_sandbox_closed(world.stored("req-a"), "U-APPROVER", world.client, presenter=_QuietPresenter())
    grants.revoke("req-a", "U-ADMIN", "api", client=world.client, actor_type="user")
    row = world.stored("req-a")
    with patch.object(app_revoke, "_get_slack_client", return_value=world.client):
        app_revoke.lambda_handler(
            {
                "request_id": "req-a",
                "account_id": POOL_ACCOUNT,
                "user_email": row.user_email,
                "role_name": row.permission,
                "cloud_provider": "aws",
                "duration_hours": 4,
                "schedule_name": row.scheduler_name,
                "expires_at": row.expires_at,
            },
            None,
        )
    assert [g for _a, _p, g in world.sqs.messages()] == [GROUP, GROUP, GROUP]
    assert all(a == "sandbox_retire_request" for a, _p, _g in world.sqs.messages())

    # Producers 7-10 (Task 5c), each before and after the account is assigned: the operator-resolve producer, the
    # provision re-enqueue, the handoff, and the late-orphan enqueue of the dispatcher.
    _lifecycle_producers_emit_group_for_lease(world)


def _lifecycle_producers_emit_group_for_lease(world):
    from src.core.sandbox import lifecycle
    from tests.core.sandbox.lease_world import iso as lease_iso

    now = datetime.now(UTC)
    table = sandbox_lease_store._table()
    # a lease with no account: the operator producer and the provision re-enqueue go to lease#<id>
    _put_lease("L-unknown", status="provisioning")
    table.update_item(
        Key={"pk": "lease#L-unknown"},
        UpdateExpression="SET provision_attempted_at = :t",
        ExpressionAttributeValues={":t": lease_iso(now)},
    )
    _put_lease("L-req", status="requested")
    table.update_item(
        Key={"pk": "lease#L-req"},
        UpdateExpression="SET created_at = :t",
        ExpressionAttributeValues={":t": lease_iso(now - timedelta(minutes=10))},
    )
    world.sqs.sent.clear()
    assert (
        app_revoke.lambda_handler(
            {
                "action": "sandbox_operator_resolve_enqueue",
                "lease_id": "L-unknown",
                "outcome": "failed",
                "operator": "op@x.io",
            },
            None,
        )["statusCode"]
        == 200
    )
    lifecycle.converge_lease(
        "L-req", group="lease#L-req", client=world.client, isb=world.isb, now=now + timedelta(minutes=1)
    )
    assert sorted((a, g) for a, _p, g in world.sqs.messages()) == [
        ("sandbox_operator_resolve", "lease#L-unknown"),
        ("sandbox_provision", "lease#L-req"),
    ]

    # the handoff: ISB names the account, the lease gets it, and the forward goes to account#<id>
    world.sqs.sent.clear()
    isb_lease_id = world.isb.add(
        correlation="cab-lease:L-unknown", status="Active", account=POOL_ACCOUNT, expires=now + timedelta(days=9)
    )
    table.update_item(
        Key={"pk": "lease#L-unknown"},
        UpdateExpression="SET isb_lease_id = :i",
        ExpressionAttributeValues={":i": isb_lease_id},
    )
    lifecycle.converge_lease("L-unknown", group="lease#L-unknown", client=world.client, isb=world.isb, now=now)
    assert [(a, g) for a, _p, g in world.sqs.messages()] == [("sandbox_converge_lease", GROUP)]

    # after the account is assigned the operator producer and the late-orphan enqueue go to account#<id>
    world.sqs.sent.clear()
    assert (
        app_revoke.lambda_handler(
            {
                "action": "sandbox_operator_resolve_enqueue",
                "lease_id": "L-unknown",
                "outcome": "failed",
                "operator": "op@x.io",
            },
            None,
        )["statusCode"]
        == 200
    )
    _put_lease("L-done", status="ended", account_id=POOL_ACCOUNT)
    world.isb.add(correlation="cab-lease:L-done", status="Active", account="999900001111")
    _pass(world)
    groups = {(a, p.get("lease_id")): g for a, p, g in world.sqs.messages() if a != "sandbox_converge_account"}
    assert groups[("sandbox_operator_resolve", "L-unknown")] == GROUP
    assert groups[("sandbox_converge_lease", "L-done")] == GROUP


# --- the queue switch ----------------------------------------------------------------------------------------


def test_queue_disabled_dispatcher_runs_plan1_inline_path(monkeypatch, caplog):
    with converge_world(monkeypatch, queue_enabled=False) as world:
        world.lease("L1", status="frozen")
        world.row("req-1", status="approved", principal="u-1", permission_id=PERMISSION_SET)
        world.provider.assignments[POOL_ACCOUNT] = [
            assignment("g-admin", KEEP_ADMIN, "GROUP"),
            assignment("u-1", PERMISSION_SET),
            assignment("u-9", PERMISSION_SET),
        ]

        with caplog.at_level(logging.ERROR):
            counts = _pass(world)

        assert world.sqs.sent == []  # nothing queued
        assert counts == {"accounts": 1, "grants_revoked": 1, "stray_found": 1, "stray_deleted": 1, "mode": "enforce"}
        assert world.stored("req-1").status == "revoked"
        assert world.provider.deleted == [(POOL_ACCOUNT, PERMISSION_SET, "USER", "u-9")]
        assert any("lease" in message and "skipped" in message for message in caplog.messages)


def test_the_first_queue_disabled_switches_the_whole_pass_to_the_inline_path(world):
    """The producer switch reads on at the top but the enqueue itself says disabled: Plan 1's pass, unchanged."""
    world.lease("L1", status="frozen")
    world.provider.assignments[POOL_ACCOUNT] = [assignment("u-9", PERMISSION_SET)]
    world.config["sandbox_keep_permission_set_arns"] = [KEEP_ADMIN]

    def disabled(action, payload, *, group):
        raise work_hook.QueueDisabled("off")

    previous = work_hook.registered()
    work_hook.register(disabled, lambda: True)
    try:
        counts = _pass(world)
    finally:
        work_hook.register(*previous)

    assert world.sqs.sent == []
    assert counts["stray_deleted"] == 1 and "enqueued" not in counts


def test_with_nothing_registered_the_dispatcher_fails_closed_and_never_falls_back_inline(world):
    world.lease("L1", status="frozen")
    world.provider.assignments[POOL_ACCOUNT] = [assignment("u-9", PERMISSION_SET)]
    previous = work_hook.registered()
    work_hook.register(None)
    try:
        with pytest.raises(RuntimeError):
            _pass(world)
    finally:
        work_hook.register(*previous)

    assert world.provider.deleted == [] and world.sqs.sent == []


def test_an_enqueue_failure_is_alerted_once_and_does_not_stop_the_rest_of_the_pass(world):
    world.lease("L1")
    real = work.enqueue
    calls = []

    def flaky(action, payload, *, group, **kwargs):
        calls.append(action)
        if action == "sandbox_converge_account":
            raise work.Transient("sqs", reason_code="sandbox_work_enqueue_failed")
        return real(action, payload, group=group, sqs_client=world.sqs)

    _with_leases_index(world)
    world.lease("L1")
    previous = work_hook.registered()
    work_hook.register(flaky, lambda: True)
    try:
        counts = _pass(world)
    finally:
        work_hook.register(*previous)

    assert counts["enqueued"]["accounts"] == 0 and counts["enqueued"]["leases"] == 1
    assert [reason for reason, _ in world.alerts()] == ["sandbox_check_incomplete"]


def test_dedup_collapsed_resend_does_not_lose_work(indexed, monkeypatch):
    """An identical message inside one 5-minute bucket collapses; the work is derived from durable state, so the
    next pass, in a new bucket, still converges the account."""

    class DedupingSqs(RecordingSqs):
        def __init__(self):
            super().__init__()
            self.seen: set[str] = set()
            self.collapsed = 0

        def send_message(self, **kwargs):
            if kwargs["MessageDeduplicationId"] in self.seen:
                self.collapsed += 1
                return {"MessageId": "dup"}
            self.seen.add(kwargs["MessageDeduplicationId"])
            return super().send_message(**kwargs)

    world = indexed
    sqs = DedupingSqs()
    monkeypatch.setattr(work, "_sqs", sqs)
    work_hook.register(lambda *a, **k: work.enqueue(*a, sqs_client=sqs, **k), work.queue_enabled)
    world.sqs = sqs
    world.lease("L1", status="frozen")
    world.config["sandbox_keep_permission_set_arns"] = [KEEP_ADMIN]
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(work.time, "time", lambda: clock["now"])

    _pass(world)  # bucket b: the account is closed and clean, so deliver() has nothing to fix
    deliver(world)
    world.provider.assignments[POOL_ACCOUNT] = [assignment("u-9", PERMISSION_SET)]  # a stray appears afterwards
    clock["now"] += 60  # same 5-minute bucket
    _pass(world)
    assert sqs.collapsed >= 1 and sqs.sent == []  # the identical message collapsed: this bucket's work is "lost"
    assert world.provider.pairs(POOL_ACCOUNT) == {("USER", "u-9", PERMISSION_SET)}

    clock["now"] += 300  # a new bucket
    _pass(world)
    deliver(world)

    assert world.provider.pairs(POOL_ACCOUNT) == set()  # the next pass still converged it


# --- the marker walk (controller addition A, B) ------------------------------------------------------------------


def test_a_marked_non_pool_row_is_retired_within_one_pass_with_one_provider_revoke(indexed):
    world = indexed
    world.row(
        "req-m",
        status="approved",
        account_id=NORMAL_ACCOUNT,
        lease_id=None,
        expires_in=-timedelta(minutes=1),
        **_scheduled("req-m"),
    )
    world.set_marker("req-m", source="scheduler", final_status="expired", reason="expired", by="system")

    _pass(world)
    deliver(world)

    assert len(world.provider.revokes) == 1
    ended = world.stored("req-m")
    assert ended.status == "expired" and ended.retire_requested_at is None


def test_a_marked_pool_row_follows_ownership_in_the_pass(indexed):
    world = indexed
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", **_scheduled("req-a"))
    world.row("req-b", status="approved", lease_id="L2")
    world.provider.assignments[POOL_ACCOUNT] = [assignment(PRINCIPAL, PERMISSION_SET)]
    world.set_marker("req-a", source="scheduler", final_status="expired", reason="expired", by="system")

    _pass(world)
    deliver(world)

    assert world.provider.revokes == []  # the current lease's row owns the pair
    assert world.stored("req-a").status == "expired" and world.stored("req-b").status == "approved"
    assert ("USER", PRINCIPAL, PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)


def test_processing_row_at_expiry_is_retired_by_the_marker_pass(indexed):
    """A pool row that was ``processing`` at its scheduled expiry: the marker was written and the one-shot schedule
    has fired. Only the marker retry can close it once it settles."""
    world = indexed
    world.lease("L1")
    world.row(
        "req-1",
        status="processing",
        expires_in=-timedelta(seconds=30),
        grant_started_ago=timedelta(minutes=2),
        processing_attempt_id="a1",
        **_scheduled("req-1"),
    )
    world.provider.assignments[POOL_ACCOUNT] = [assignment(PRINCIPAL, PERMISSION_SET)]
    world.set_marker("req-1", source="scheduler", final_status="expired", reason="expired", by="system")
    _pass(world)
    deliver(world)
    assert world.stored("req-1").status == "processing"  # still being granted: deferred, nothing deleted
    assert world.provider.revokes == []

    world.set_status("req-1", "approved")  # the grant settles
    _pass(world)
    deliver(world)

    assert len(world.provider.revokes) == 1
    assert world.stored("req-1").status == "expired"


def test_the_marker_walk_is_bounded(indexed, monkeypatch):
    world = indexed
    monkeypatch.setattr(sandbox_sweep, "MARKED_ROWS_PER_PASS", 3)
    for index in range(7):
        world.row(f"req-{index}", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)
        world.set_marker(f"req-{index}")

    counts = _pass(world)

    marked = [m for m in world.sqs.messages() if m[0] == "sandbox_retire_marked_row"]
    assert len(marked) == 3 and counts["enqueued"]["marked_rows"] == 3


def test_a_row_whose_retire_keeps_deferring_past_the_window_is_closed_once_with_one_alert(indexed):
    world = indexed
    world.lease("L1")
    world.row(
        "req-1",
        status="processing",
        expires_in=None,
        grant_started_ago=timedelta(minutes=45),
        processing_attempt_id="a1",
    )
    world.provider.assignments[POOL_ACCOUNT] = [assignment(PRINCIPAL, PERMISSION_SET)]
    world.set_marker("req-1")

    _pass(world)
    deliver(world)
    assert world.stored("req-1").status == "failed"
    assert world.provider.pairs(POOL_ACCOUNT) == set()  # its assignment went first
    incomplete = [d for r, d in world.alerts() if r == "sandbox_check_incomplete" and "req-1" in (d or "")]
    assert len(incomplete) == 1

    _pass(world)  # a failed row is not walked again
    deliver(world)
    assert len([d for r, d in world.alerts() if r == "sandbox_check_incomplete" and "req-1" in (d or "")]) == 1


# --- inertness and the walk without accounts ---------------------------------------------------------------------


def test_an_inert_pass_still_walks_the_markers(monkeypatch):
    """No pool account and no root OU (F6 inertness): marked rows on normal accounts are still retried."""
    with converge_world(monkeypatch, queue_enabled=True, config={"sandbox_pool_root_ou_id": None}) as world:
        monkeypatch.setattr(work, "_sqs", world.sqs)
        _with_leases_index(world)
        boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").update_item(
            Key={"account_id": POOL_ACCOUNT}, UpdateExpression="REMOVE sandbox_pool"
        )
        world.row("req-m", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)
        world.set_marker("req-m")

        counts = _pass(world)

        assert counts["accounts"] == 0
        assert world.sqs.messages() == [
            ("sandbox_retire_marked_row", {"request_id": "req-m"}, f"account#{NORMAL_ACCOUNT}")
        ]


def test_the_queue_payloads_are_plain_json(indexed):
    world = indexed
    world.lease("L1")

    _pass(world)

    for call in world.sqs.sent:
        json.loads(call["MessageBody"])


# --- delayed compensations of an older lease's row (G3) -----------------------------------------------------------


def _expiry_event(row, **overrides) -> dict:
    return {
        "request_id": row.request_id,
        "account_id": row.account_id,
        "user_email": row.user_email,
        "role_name": row.permission,
        "cloud_provider": "aws",
        "duration_hours": 4,
        "schedule_name": row.scheduler_name,
        "expires_at": row.expires_at,
        **overrides,
    }


def _fire_schedule(world, row, **overrides):
    """The row's one-shot schedule fires: the real revoke handler queues it, the consumer runs it."""
    with patch.object(app_revoke, "_get_slack_client", return_value=world.client):
        result = app_revoke.lambda_handler(_expiry_event(row, **overrides), None)
    deliver(world)
    return result


def _delayed_finalize_compensation(world, row):
    retire.retire_from_payload(
        {
            "request_id": row.request_id,
            "actor": "sandbox-sweep",
            "actor_type": "system",
            "source": "sandbox",
            "reason": "the sandbox lease changed while access was being granted",
            "final_status": "revoked",
        },
        client=world.client,
    )


def _delayed_scheduled_expiry(world, row):
    _fire_schedule(world, row)


def _convergence_pass(world, row):
    accounts.converge_account(POOL_ACCOUNT, client=world.client)


DELAYED = {
    "finalize": _delayed_finalize_compensation,
    "scheduled": _delayed_scheduled_expiry,
    "convergence": _convergence_pass,
}


@pytest.mark.parametrize(
    "order",
    [
        ("finalize", "scheduled", "convergence"),
        ("scheduled", "convergence", "finalize"),
        ("convergence", "finalize", "scheduled"),
    ],
)
def test_a_delayed_finalize_compensation_scheduled_revoke_and_convergence_never_remove_b(world, order):
    """A (lease L1) and B (lease L2) name ONE assignment. Whichever delayed path reaches the live A first, and in
    whatever order the other two follow, the provider is never asked to remove the pair B owns."""
    world.lease("L2")
    a = world.row("req-a", status="approved", lease_id="L1", expires_in=timedelta(hours=1), **_scheduled("req-a"))
    world.row("req-b", status="approved", lease_id="L2", expires_in=timedelta(hours=4), **_scheduled("req-b"))
    world.provider.assignments[POOL_ACCOUNT] = [assignment(PRINCIPAL, PERMISSION_SET)]

    for name in order:
        DELAYED[name](world, a)
        assert world.provider.revokes == [], name
        assert world.provider.deleted == [], name
        assert ("USER", PRINCIPAL, PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT), name
        assert world.stored("req-b").status == "approved", name

    assert world.stored("req-a").status in ("revoked", "expired")  # A itself ended, locally


def test_a_recapped_rows_old_schedule_event_reaches_the_consumer_and_retires_nothing(world):
    """G, end to end: the revoke handler queues the event of the schedule the row had BEFORE it was re-capped; the
    consumer re-reads the row, sees a different expiry and acks without acting. The current schedule's event retires."""
    world.lease("L1")
    row = world.row("req-1", status="approved", expires_in=timedelta(hours=1), **_scheduled("req-1"))
    world.provider.assignments[POOL_ACCOUNT] = [assignment(PRINCIPAL, PERMISSION_SET)]

    stale = _fire_schedule(world, row, expires_at="2026-10-25T08:00:00+00:00")

    assert stale == {"statusCode": 200, "body": "revoke_queued"}
    assert world.provider.revokes == [] and world.stored("req-1").status == "approved"
    assert world.alerts() == []

    current = _fire_schedule(world, row)

    assert current == {"statusCode": 200, "body": "revoke_queued"}
    assert len(world.provider.revokes) == 1 and world.stored("req-1").status == "expired"


# --- the disabled pass counts markers and alerts once (R5-24) ----------------------------------------------------


def _marked_rows(world, count):
    for index in range(count):
        world.row(f"req-{index}", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)
        world.set_marker(f"req-{index}")


def test_the_disabled_pass_alerts_once_with_the_count_of_marked_rows_and_acts_on_none(monkeypatch):
    with converge_world(monkeypatch, queue_enabled=False) as world:
        _marked_rows(world, 3)

        _pass(world)

        pending = [d for r, d in world.alerts() if r == "sandbox_marked_rows_pending"]
        assert len(pending) == 1 and "3" in pending[0]
        assert world.provider.revokes == [] and world.sqs.sent == []  # a count, never an action
        assert all(world.stored(f"req-{i}").status == "approved" for i in range(3))


def test_the_disabled_pass_is_quiet_when_nothing_is_marked(monkeypatch):
    with converge_world(monkeypatch, queue_enabled=False) as world:
        _pass(world)

        assert [r for r, _ in world.alerts() if r == "sandbox_marked_rows_pending"] == []


def test_a_failing_marker_count_never_fails_the_inline_pass(monkeypatch):
    with converge_world(monkeypatch, queue_enabled=False) as world:
        world.lease("L1", status="frozen")
        world.provider.assignments[POOL_ACCOUNT] = [assignment("u-9", PERMISSION_SET)]
        world.config["sandbox_keep_permission_set_arns"] = [KEEP_ADMIN]

        with patch("src.core.sandbox.ownership.rows_with_retire_marker", side_effect=RuntimeError("index down")):
            counts = _pass(world)

        assert counts["stray_deleted"] == 1


def test_the_disabled_inert_pass_also_reports_pending_markers(monkeypatch):
    with converge_world(monkeypatch, queue_enabled=False, config={"sandbox_pool_root_ou_id": None}) as world:
        boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").update_item(
            Key={"account_id": POOL_ACCOUNT}, UpdateExpression="REMOVE sandbox_pool"
        )
        _marked_rows(world, 2)

        _pass(world)

        assert [d for r, d in world.alerts() if r == "sandbox_marked_rows_pending"]


def test_the_marker_walk_rotates_its_start_partition_per_pass(indexed, monkeypatch):
    """M-2: rows that stay marked in an early partition must not keep every slot, every pass."""
    world = indexed
    monkeypatch.setattr(sandbox_sweep, "MARKED_ROWS_PER_PASS", 3)
    for index in range(3):
        world.row(f"a-{index}", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)
        world.set_marker(f"a-{index}")
        world.row(f"g-{index}", status="granted", account_id=NORMAL_ACCOUNT, lease_id=None)
        world.set_marker(f"g-{index}")

    def marked(pass_index):
        world.sqs.sent.clear()
        sandbox_sweep.run_convergence(client=world.client, pass_index=pass_index)
        return {p["request_id"][0] for a, p, _g in world.sqs.messages() if a == "sandbox_retire_marked_row"}

    assert marked(0) == {"a"}
    assert marked(3) == {"g"}  # the granted partition is reached on a later pass


def test_the_pending_marker_count_never_touches_the_accounts_table(monkeypatch):
    """R5-18/R5-22, guarded where it cannot be bypassed by an imported name: any access to the accounts TABLE,
    through whichever function reads it, raises."""
    from src.services import dynamo

    with converge_world(monkeypatch, queue_enabled=False) as world:
        _marked_rows(world, 2)
        real = dynamo._get_dynamodb

        class Guarded:
            def __init__(self, resource):
                self._resource = resource

            def Table(self, name):  # noqa: N802 -- boto3's name
                if name == "test-accounts":
                    raise AssertionError("the accounts table was read")
                return self._resource.Table(name)

            def __getattr__(self, name):
                return getattr(self._resource, name)

        monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: Guarded(real()))

        sandbox_sweep._alert_pending_markers(world.client)

        assert [d for r, d in world.alerts() if r == "sandbox_marked_rows_pending"]
