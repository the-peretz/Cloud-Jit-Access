"""``retire_request`` and ``retire_without_provider`` (Plan 2 Task 5a, spec G3/H2).

Runs on moto with a fake provider and a fake Slack client. ``retire_request`` is the only thing that ends an
access row on a pool account, and it never revokes the shared assignment while a current-lease row owns it.
"""

from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

from src.core import grants
from src.core.errors import InvalidState, NotFound, Transient
from src.core.sandbox import ownership, retire
from src.services import sandbox_lease_store
from tests.core.sandbox.pool_world import (
    OTHER_PERMISSION_SET,
    PERMISSION_SET,
    POOL_ACCOUNT,
    PRINCIPAL,
    pool_world,
)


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
            call.args[0] for call in put.call_args_list if action is None or call.args[0]["action"] == action
        ]


def _retire(world, request_id):
    return retire.retire_request(request_id, client=world.client)


def test_the_retire_action_name_and_group_are_the_ones_5b_dispatches_on():
    from src.core.sandbox import work

    assert retire.RETIRE_ACTION == "sandbox_retire_request"
    assert work.ACCOUNT_GROUP_PREFIX == "account#"


def test_same_pair_lease_a_then_b_retire_a_is_local_only_b_keeps_assignment(world):
    world.lease("L2")  # B is the current lease
    world.row("req-a", lease_id="L1", status="approved", expires_in=timedelta(hours=1))
    world.row("req-b", lease_id="L2", status="approved", expires_in=timedelta(hours=4))

    outcome = _retire(world, "req-a")

    assert outcome == "retired_local"
    assert world.provider.revokes == []  # B still needs the shared assignment
    assert world.stored("req-a").status == "revoked"
    assert world.stored("req-b").status == "approved"
    assert world.stored("req-b").expires_at is not None


def test_distinct_pairs_retire_a_deletes_only_a(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved", permission_id=PERMISSION_SET)
    world.row("req-b", lease_id="L2", status="approved", permission_id=OTHER_PERMISSION_SET)

    outcome = _retire(world, "req-a")

    assert outcome == "revoked"
    assert len(world.provider.revokes) == 1
    assert world.provider.revokes[0][3] == {
        "provider_principal_id": PRINCIPAL,
        "provider_permission_id": PERMISSION_SET,
    }
    assert world.stored("req-a").status == "revoked"
    assert world.stored("req-b").status == "approved"


def test_a_different_principal_on_the_same_permission_set_does_not_own_the_pair(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved", principal="principal-a")
    world.row("req-b", lease_id="L2", status="approved", principal="principal-b")

    assert _retire(world, "req-a") == "revoked"
    assert len(world.provider.revokes) == 1


def test_processing_old_row_is_not_revoked_until_it_settles(world):
    world.lease("L2")
    world.row("req-old", lease_id="L1", status="processing", expires_in=None)

    assert _retire(world, "req-old") == "deferred"
    assert world.provider.revokes == []
    assert world.dms() == []
    stored = world.stored("req-old")
    assert stored.status == "processing"  # nothing deleted, the intent is durable on the row
    assert stored.retire_requested_at
    assert stored.retire_requested_by == "sandbox-sweep"
    assert stored.retire_actor_type == "system"
    assert stored.retire_source == "sandbox"
    assert stored.retire_final_status == "revoked"

    # It settles; convergence retries every marked row.
    world.set_status("req-old", "approved")

    assert retire.retire_marked_row("req-old", client=world.client) == "revoked"
    assert len(world.provider.revokes) == 1
    assert world.stored("req-old").status == "revoked"


@pytest.mark.parametrize("status", ["processing", "initializing", "grant_pending"])
def test_every_in_flight_status_is_deferred_with_a_durable_marker_and_no_provider_call(world, status):
    world.row("req-1", lease_id="L1", status=status, expires_in=None)

    assert (
        retire.retire_request(
            "req-1",
            client=world.client,
            actor="U-ADMIN",
            actor_type="user",
            source="api",
            reason="incident over",
            final_status="revoked",
        )
        == "deferred"
    )

    assert world.provider.revokes == []
    stored = world.stored("req-1")
    assert stored.status == status
    assert (stored.retire_requested_by, stored.retire_actor_type, stored.retire_source) == ("U-ADMIN", "user", "api")
    assert (stored.retire_reason, stored.retire_final_status) == ("incident over", "revoked")


def test_the_first_retire_request_wins_the_marker(world):
    world.row("req-1", status="grant_pending", expires_in=None)

    retire.retire_request(
        "req-1", client=world.client, actor="U-ADMIN", actor_type="user", source="api", reason="first"
    )
    retire.retire_request(
        "req-1",
        client=world.client,
        actor="system",
        actor_type="system",
        source="sandbox",
        reason="second",
        final_status="expired",
    )

    stored = world.stored("req-1")
    assert (stored.retire_requested_by, stored.retire_reason, stored.retire_final_status) == (
        "U-ADMIN",
        "first",
        "revoked",
    )


def test_the_marker_is_cleared_when_the_row_is_finally_retired(world):
    world.row("req-a", lease_id="L1", status="processing", expires_in=None)
    retire.retire_request("req-a", client=world.client)
    world.set_status("req-a", "approved")
    assert world.stored("req-a").retire_requested_at  # still marked while it waits

    assert retire.retire_marked_row("req-a", client=world.client) == "revoked"

    cleared = world.stored("req-a")
    assert cleared.retire_requested_at is None and cleared.retire_reason is None
    assert cleared.retire_requested_by is None and cleared.retire_source is None
    assert cleared.retire_final_status is None and cleared.retire_actor_type is None


def test_the_marker_is_cleared_by_a_local_retirement_too(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="processing", expires_in=None)
    world.row("req-b", lease_id="L2", status="approved")
    retire.retire_request("req-a", client=world.client)
    world.set_status("req-a", "approved")

    assert retire.retire_marked_row("req-a", client=world.client) == "retired_local"

    assert world.stored("req-a").retire_requested_at is None
    assert world.provider.revokes == []


def test_a_marked_row_retried_keeps_the_original_attribution(world, audit_rows):
    world.row("req-1", status="grant_pending", expires_in=None)
    retire.retire_request(
        "req-1",
        client=world.client,
        actor="U-ADMIN",
        actor_type="user",
        source="api",
        reason="incident over",
    )
    world.set_status("req-1", "approved")

    assert retire.retire_marked_row("req-1", client=world.client) == "revoked"

    [row] = audit_rows("grant.revoked")
    assert (row["actor"], row["actor_type"]) == ("U-ADMIN", "user")
    assert row["details"]["action_source"] == "api" and row["details"]["reason"] == "incident over"
    assert "incident over" in world.dms()[0]["text"]


def test_retire_marked_row_without_a_marker_does_nothing(world):
    world.row("req-1", status="approved")

    assert retire.retire_marked_row("req-1", client=world.client) == "no_marker"
    assert retire.retire_marked_row("missing", client=world.client) == "not_found"
    assert world.provider.revokes == []


def test_a_corrupt_marker_is_refused_not_defaulted(world):
    world.row(
        "req-1",
        status="approved",
        retire_requested_at="2026-10-25T00:00:00+00:00",
        retire_requested_by="x",
        retire_actor_type="user",
        retire_source="carrier-pigeon",
        retire_final_status="revoked",
    )

    with pytest.raises(ValueError):
        retire.retire_marked_row("req-1", client=world.client)

    assert world.provider.revokes == []


# --- rows_with_retire_marker -------------------------------------------------------


def test_rows_with_retire_marker_finds_marked_rows_in_flight_or_settled(world):
    world.row("m-flight", status="grant_pending", expires_in=None)
    world.row("m-settled", status="approved")
    world.row("plain", status="approved")
    world.row("other-account", status="grant_pending", expires_in=None, account_id="555566667777")
    world.row("revoked-stale", status="revoked", expires_in=None, retire_requested_at="2026-10-25T00:00:00+00:00")
    for request_id in ("m-flight", "m-settled", "other-account"):
        world.set_marker(request_id)
    world.set_marker("revoked-stale")

    assert {r.request_id for r in ownership.rows_with_retire_marker()} == {"m-flight", "m-settled", "other-account"}
    assert {r.request_id for r in ownership.rows_with_retire_marker(POOL_ACCOUNT)} == {"m-flight", "m-settled"}


def test_rows_with_retire_marker_walks_every_page(world, monkeypatch):
    monkeypatch.setattr(ownership, "PAGE_LIMIT", 2)
    for index in range(6):
        world.row(f"r-{index}", status="approved")
        if index % 2 == 0:
            world.set_marker(f"r-{index}")

    assert sorted(r.request_id for r in ownership.rows_with_retire_marker()) == ["r-0", "r-2", "r-4"]


def test_rows_with_retire_marker_is_bounded_by_a_row_limit_and_a_page_cap(world, monkeypatch):
    """5b's convergence walks this every pass: a cap on matched rows and on pages per status partition."""
    monkeypatch.setattr(ownership, "PAGE_LIMIT", 2)
    for index in range(8):
        world.row(f"b-{index}", status="approved")
        world.set_marker(f"b-{index}")

    assert len(ownership.rows_with_retire_marker(limit=3)) == 3
    assert len(ownership.rows_with_retire_marker(limit=100)) == 8
    # Two pages of two rows each in the only partition that has rows.
    assert len(ownership.rows_with_retire_marker(max_pages=2)) == 4
    assert len(ownership.rows_with_retire_marker()) == 8  # the defaults are unchanged


# --- the queue payload ---------------------------------------------------------------


@pytest.mark.parametrize(
    "override",
    [
        {"source": "carrier-pigeon"},
        {"source": None},
        {"final_status": "denied"},
        {"final_status": None},
        {"actor_type": "robot"},
        {"actor": ""},
    ],
)
def test_the_consumer_refuses_an_unknown_attribution_and_acts_on_nothing(world, override):
    world.row("req-1", status="approved")
    payload = {
        "request_id": "req-1",
        "actor": "U-ADMIN",
        "actor_type": "user",
        "source": "api",
        "reason": "r",
        "final_status": "revoked",
        **override,
    }

    with pytest.raises(ValueError):
        retire.retire_from_payload(payload, client=world.client)

    assert world.provider.revokes == [] and world.stored("req-1").status == "approved"


def test_the_consumer_refuses_a_payload_that_is_only_a_request_id(world):
    world.row("req-1", status="approved")

    with pytest.raises(ValueError):
        retire.retire_from_payload({"request_id": "req-1"}, client=world.client)


# --- final_status expired ----------------------------------------------------------------


def _scheduled(world, request_id, **fields):
    name = f"revoke-{request_id}"
    return world.row(
        request_id,
        scheduler_name=name,
        scheduler_arn=f"arn:aws:scheduler:us-east-1:1:schedule/g/{name}",
        **fields,
    )


def test_a_queued_expiry_ends_the_row_expired_with_the_expiry_audit_and_dm(world, audit_rows):
    _scheduled(world, "req-1", status="approved")

    outcome = retire.retire_request(
        "req-1",
        client=world.client,
        actor="system",
        actor_type="system",
        source="sandbox",
        reason="expired after 4 hours",
        final_status="expired",
    )

    assert outcome == "revoked"
    assert len(world.provider.revokes) == 1
    stored = world.stored("req-1")
    assert stored.status == "expired" and stored.revoked_by is None and stored.expires_at is None
    [expired] = audit_rows("grant.expired")
    assert expired["actor"] == "system" and expired["details"]["reason"] == "expired after 4 hours"
    assert audit_rows("grant.revoked") == []
    [dm] = world.dms()
    assert dm["text"].endswith("has ended \u2014 expired after 4 hours.")
    assert "revoked by" not in dm["text"]


def test_a_queued_expiry_of_a_shared_pair_expires_the_row_locally(world, audit_rows):
    world.lease("L2")
    _scheduled(world, "req-a", lease_id="L1", status="approved")
    world.row("req-b", lease_id="L2", status="approved")

    outcome = retire.retire_request(
        "req-a",
        client=world.client,
        actor="system",
        actor_type="system",
        source="sandbox",
        reason="expired after 4 hours",
        final_status="expired",
    )

    assert outcome == "retired_local" and world.provider.revokes == []
    assert world.stored("req-a").status == "expired"
    [row] = audit_rows("sandbox.grant_retired_local")
    assert row["details"]["final_status"] == "expired"


def test_an_expiry_for_a_row_with_no_schedule_to_fence_on_ends_revoked(world):
    world.row("req-1", status="approved", expires_in=None)

    retire.retire_request("req-1", client=world.client, reason="expired after 4 hours", final_status="expired")

    assert world.stored("req-1").status == "revoked"


def test_expired_second_row_sharing_pair_does_not_protect_it(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved", expires_in=timedelta(hours=1))
    # B's own deadline has passed (its expiry has not run yet): it owns nothing.
    world.row("req-b", lease_id="L2", status="approved", expires_in=-timedelta(minutes=5))

    assert _retire(world, "req-a") == "revoked"
    assert len(world.provider.revokes) == 1


def test_an_in_flight_sibling_outside_the_window_does_not_protect_the_pair(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved")
    world.row("req-b", lease_id="L2", status="grant_pending", expires_in=None, grant_started_ago=timedelta(minutes=45))

    assert _retire(world, "req-a") == "revoked"


def test_an_in_flight_sibling_inside_the_window_does_protect_the_pair(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved")
    world.row("req-b", lease_id="L2", status="grant_pending", expires_in=None, grant_started_ago=timedelta(minutes=5))

    assert _retire(world, "req-a") == "retired_local"
    assert world.provider.revokes == []


def test_a_sibling_row_of_a_non_current_lease_does_not_protect_the_pair(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved")
    world.row("req-c", lease_id="L0", status="approved")  # another stale lease

    assert _retire(world, "req-a") == "revoked"


def test_a_stale_index_row_that_is_already_revoked_does_not_protect_the_pair(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved")
    stale = world.row("req-b", lease_id="L2", status="approved")
    world.row("req-b", lease_id="L2", status="revoked", expires_in=None)  # the table moved on; the locator did not

    with patch.object(retire, "pool_rows_for_account", return_value=[stale]):
        assert _retire(world, "req-a") == "revoked"


def test_with_no_current_lease_the_provider_assignment_is_deleted(world):
    world.row("req-a", lease_id="L1", status="approved")
    world.row("req-b", lease_id="L1", status="approved")

    assert _retire(world, "req-a") == "revoked"
    assert len(world.provider.revokes) == 1


def test_a_frozen_current_lease_owns_nothing(world):
    world.lease("L2", status="frozen")
    world.row("req-a", lease_id="L1", status="approved")
    world.row("req-b", lease_id="L2", status="approved")

    assert _retire(world, "req-a") == "revoked"


def test_a_row_without_a_complete_provider_snapshot_goes_to_the_provider(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved", principal=None)
    world.row("req-b", lease_id="L2", status="approved")

    assert _retire(world, "req-a") == "revoked"
    assert len(world.provider.revokes) == 1


def test_a_lease_read_error_raises_and_changes_nothing(world):
    world.row("req-a", lease_id="L1", status="approved")

    with patch.object(
        sandbox_lease_store, "current_lease_for_account", side_effect=Transient("boom", reason_code="boom")
    ):
        with pytest.raises(Transient):
            _retire(world, "req-a")

    assert world.provider.revokes == []
    assert world.stored("req-a").status == "approved"


def test_a_provider_failure_raises_and_leaves_the_row_for_the_next_pass(world):
    world.row("req-a", lease_id="L1", status="approved")
    world.provider.fail = RuntimeError("provider down")

    with pytest.raises(RuntimeError):
        _retire(world, "req-a")

    assert world.stored("req-a").status == "approved"


def test_retire_request_returns_without_acting_for_in_flight_and_terminal_rows(world):
    world.row("req-processing", status="processing", expires_in=None)
    world.row("req-revoked", status="revoked", expires_in=None)
    world.row("req-expired", status="expired", expires_in=None)
    world.row("req-failed", status="failed", expires_in=None)
    world.row("req-pending", status="pending", expires_in=None)

    assert _retire(world, "missing") == "not_found"
    assert _retire(world, "req-processing") == "deferred"
    assert _retire(world, "req-revoked") == "terminal"
    assert _retire(world, "req-expired") == "terminal"
    assert _retire(world, "req-failed") == "terminal"
    assert _retire(world, "req-pending") == "terminal"
    assert world.provider.revokes == []
    assert world.dms() == []
    assert world.sqs.sent == []


def test_a_row_that_closes_between_the_read_and_the_write_is_terminal(world):
    world.row("req-a", lease_id="L1", status="approved")

    with patch.object(retire, "revoke_now", side_effect=InvalidState("closed under us")):
        assert _retire(world, "req-a") == "terminal"

    world.lease("L2")
    world.row("req-b", lease_id="L2", status="approved")
    with patch.object(retire, "retire_without_provider", side_effect=NotFound("gone")):
        assert _retire(world, "req-a") == "terminal"


def test_retire_request_never_enqueues_even_with_the_queue_on(world):
    """It is the in-group executor: enqueueing here is the P8 self-enqueue loop."""
    world.row("req-a", lease_id="L1", status="approved")

    assert _retire(world, "req-a") == "revoked"
    assert world.sqs.sent == []


# --- retire_without_provider ---------------------------------------------------


def test_retire_without_provider_makes_no_provider_call_and_sends_one_dm(world, audit_rows):
    world.row("req-a", lease_id="L1", status="approved")

    result = grants.retire_without_provider(
        "req-a", client=world.client, reason="a newer sandbox lease already owns this access"
    )

    assert world.provider.revokes == []
    assert result.status == "revoked"
    assert world.stored("req-a").status == "revoked"
    assert world.stored("req-a").revoked_by == "sandbox-sweep"
    assert world.stored("req-a").expires_at is None  # the same REMOVE set as every other revocation
    dms = world.dms()
    assert len(dms) == 1
    assert dms[0]["channel"] == "U-ALICE"
    assert "a newer sandbox lease already owns this access" in dms[0]["text"]
    rows = audit_rows("sandbox.grant_retired_local")
    assert len(rows) == 1
    assert rows[0]["request_id"] == "req-a"
    assert rows[0]["actor"] == "sandbox-sweep"
    assert audit_rows("grant.revoked") == []  # not a revoke: nothing was removed at the provider


@pytest.mark.parametrize("status", ["approved", "granted", "finalizing"])
def test_retire_without_provider_accepts_every_settled_status(world, status):
    world.row("req-a", status=status)

    assert grants.retire_without_provider("req-a", client=world.client, reason="r").status == "revoked"


@pytest.mark.parametrize("status", ["processing", "grant_pending", "revoked", "expired", "pending"])
def test_retire_without_provider_refuses_anything_not_settled(world, status):
    world.row("req-a", status=status)

    with pytest.raises(InvalidState):
        grants.retire_without_provider("req-a", client=world.client, reason="r")

    assert world.stored("req-a").status == status
    assert world.dms() == []


def test_retire_without_provider_for_a_missing_row_is_not_found(world):
    with pytest.raises(NotFound):
        grants.retire_without_provider("nope", client=world.client, reason="r")


def test_retire_without_provider_cancels_the_schedule_best_effort(world):
    arn = "arn:aws:scheduler:us-east-1:1:schedule/cloud-access-revocations/revoke-req-a"
    world.row("req-a", status="approved", scheduler_arn=arn)

    with patch("src.core.grants.cancel_revocation_schedule") as cancel:
        grants.retire_without_provider("req-a", client=world.client, reason="r")
        cancel.assert_called_once_with(arn)

    world.row("req-b", status="approved", scheduler_arn=arn)
    with patch("src.core.grants.cancel_revocation_schedule", side_effect=RuntimeError("scheduler down")):
        with patch("src.core.grants.notify_reconciliation_operators") as notify:
            result = grants.retire_without_provider("req-b", client=world.client, reason="r")

    assert result.status == "revoked"  # a failed cancel never blocks the retirement
    notify.assert_called_once()


def test_retire_without_provider_loses_a_race_with_a_concurrent_close_as_invalid_state(world):
    world.row("req-a", status="approved")

    with patch("src.core.grants.revoke_request_for_actor", return_value=False):
        with pytest.raises(InvalidState):
            grants.retire_without_provider("req-a", client=world.client, reason="r")

    assert world.dms() == []


def test_a_naive_now_is_refused_like_owns_assignment_does(world):
    world.row("req-a", status="approved")

    with pytest.raises(ValueError):
        retire.retire_request("req-a", client=world.client, now=datetime(2026, 10, 25, 12, 0, 0))

    assert world.provider.revokes == []


def test_a_locally_retired_admin_revoke_says_who_revoked_it_in_the_dm(world):
    world.lease("L2")
    world.row("req-a", lease_id="L1", status="approved")
    world.row("req-b", lease_id="L2", status="approved")

    retire.retire_request(
        "req-a", client=world.client, actor="UADMIN01", actor_type="user", source="api", reason="incident over"
    )

    [dm] = world.dms()
    assert "revoked by <@UADMIN01>: incident over" in dm["text"]


def test_rows_with_retire_marker_can_start_its_walk_at_a_rotated_partition(world):
    """5b's convergence rotates the start so a capped walk reaches the later partitions too (M-2)."""
    for index in range(3):
        world.row(f"a-{index}", status="approved")
        world.set_marker(f"a-{index}")
        world.row(f"g-{index}", status="granted")
        world.set_marker(f"g-{index}")

    first = {r.status for r in ownership.rows_with_retire_marker(limit=3)}
    rotated = {r.status for r in ownership.rows_with_retire_marker(limit=3, rotate=3)}

    assert first == {"approved"}
    assert rotated == {"granted"}  # statuses sort: approved, finalizing, grant_pending, granted, ...
    assert len(ownership.rows_with_retire_marker(rotate=4)) == 6  # unbounded: every partition, any start
