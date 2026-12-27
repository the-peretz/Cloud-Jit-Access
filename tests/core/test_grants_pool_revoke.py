"""``core.grants.revoke`` is the surface entry; ``revoke_now`` is the in-group executor (Plan 2 Task 5a).

For an AWS grant on a sandbox pool account ``revoke`` enqueues ``sandbox_retire_request`` on the account's
message group and returns the row UNCHANGED, because an out-of-group delete is the second writer G3 forbids.
While the queue is disabled it runs Plan 1's inline path. ``revoke_now`` and the sweep never enqueue: a sweep
that enqueued would loop forever and a closed account would keep its grants (the P8 loop).
"""

from unittest.mock import patch

import pytest

from src.core import grants
from src.core.errors import InvalidState, NotFound, Transient
from src.core.sandbox import work_hook
from src.services import sandbox_sweep
from tests.core.sandbox.pool_world import NORMAL_ACCOUNT, POOL_ACCOUNT, pool_world


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture
def world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as built:
        yield built


@pytest.fixture
def inline_world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as built:
        yield built


def _revoke(world, request_id="req-1", **kwargs):
    return grants.revoke(request_id, "U-ADMIN", "api", client=world.client, reason="done", **kwargs)


# --- the surface entry -----------------------------------------------------------


def test_revoke_of_a_pool_row_is_queued_and_returns_the_row_unchanged(world):
    world.row("req-1", status="approved")

    result = _revoke(world)

    assert result.status == "approved"
    assert world.stored("req-1").status == "approved"
    assert world.provider.revokes == []
    assert world.sqs.messages() == [
        (
            "sandbox_retire_request",
            {
                "request_id": "req-1",
                "actor": "U-ADMIN",
                "actor_type": "user",
                "source": "api",
                "reason": "done",
                "final_status": "revoked",
            },
            f"account#{POOL_ACCOUNT}",
        )
    ]
    assert world.dms() == []


def test_revoke_of_a_pool_row_runs_inline_while_the_queue_is_disabled(inline_world):
    world = inline_world
    world.row("req-1", status="approved")

    result = _revoke(world)

    assert result.status == "revoked"
    assert world.stored("req-1").status == "revoked"
    assert len(world.provider.revokes) == 1
    assert world.sqs.sent == []
    assert len(world.dms()) == 1


def test_revoke_of_a_normal_account_is_unchanged_even_with_the_queue_on(world):
    world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    result = _revoke(world)

    assert result.status == "revoked"
    assert len(world.provider.revokes) == 1
    assert world.sqs.sent == []


def test_revoke_of_a_non_aws_row_never_consults_the_pool_or_the_queue(world):
    world.row("req-1", status="approved", provider_name="aws-gov")

    with patch("src.core.sandbox_gate.is_sandbox_pool_account", side_effect=AssertionError("must not be read")):
        result = _revoke(world)

    assert result.status == "revoked"
    assert world.sqs.sent == []


def test_revoke_still_refuses_a_closed_row_before_it_queues_anything(world):
    world.row("req-1", status="revoked", expires_in=None)

    with pytest.raises(InvalidState):
        _revoke(world)

    assert world.sqs.sent == []


def test_revoke_of_a_missing_row_is_not_found(world):
    with pytest.raises(NotFound):
        _revoke(world, "missing")


def test_revoke_of_a_pool_agent_session_row_keeps_its_own_branch_with_no_queueing(world):
    world.row("req-1", status="approved", grant_kind="agent_session")

    with patch("src.core.grants.tombstone_grant"):
        result = _revoke(world)

    assert result.status == "revoked"
    assert world.provider.revokes == []
    assert world.sqs.sent == []


def test_an_enqueue_failure_propagates_and_leaves_the_row_alone(world):
    world.row("req-1", status="approved")

    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    with pytest.raises(Transient):
        _revoke(world)

    assert world.stored("req-1").status == "approved"
    assert world.provider.revokes == []


def test_a_pool_check_failure_propagates_and_revokes_nothing(world):
    world.row("req-1", status="approved")

    with patch(
        "src.core.sandbox_gate.is_sandbox_pool_account",
        side_effect=Transient("catalog down", reason_code="sandbox_gate_unavailable"),
    ):
        with pytest.raises(Transient):
            _revoke(world)

    assert world.stored("req-1").status == "approved"
    assert world.provider.revokes == []


def test_an_unregistered_hook_fails_closed_with_no_inline_fallback(world):
    world.row("req-1", status="approved")
    work_hook.register(None)

    with pytest.raises(RuntimeError, match="no sandbox work enqueuer registered"):
        _revoke(world)

    assert world.stored("req-1").status == "approved"
    assert world.provider.revokes == []


def test_an_unregistered_hook_does_not_affect_a_normal_account(world):
    world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)
    work_hook.register(None)

    assert _revoke(world).status == "revoked"


# --- the in-group executor ---------------------------------------------------------


def test_revoke_now_deletes_through_the_provider_and_never_enqueues(world):
    world.row("req-1", status="approved")

    result = grants.revoke_now("req-1", "sandbox-sweep", "sandbox", client=world.client, actor_type="system")

    assert result.status == "revoked"
    assert len(world.provider.revokes) == 1
    assert world.sqs.sent == []


def test_sweep_account_grants_calls_the_provider_not_the_queue(world):
    """The P8 self-enqueue loop must never exist: the sweep is the closed-mode executor."""
    world.row("req-1", status="approved")
    world.row("req-2", status="granted")
    world.row("req-other", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    result = sandbox_sweep.sweep_account_grants(POOL_ACCOUNT, client=world.client, reason="the sandbox isn't leased")

    assert result == {"revoked": 2, "skipped": 0, "failed": 0}
    assert len(world.provider.revokes) == 2
    assert world.stored("req-1").status == "revoked"
    assert world.stored("req-2").status == "revoked"
    assert world.stored("req-other").status == "approved"
    assert world.sqs.sent == []


def test_the_sweep_imports_the_executor_not_the_surface_entry():
    assert sandbox_sweep.revoke_now is grants.revoke_now
    assert not hasattr(sandbox_sweep, "revoke")


# --- the pool read and the queue switch (fix round 2, R5-18) ------------------------------------------------


def test_with_the_queue_disabled_a_revoke_reads_no_account_at_all(inline_world):
    """Plan 1 byte for byte: a throttled accounts table cannot fail a normal-account revoke."""
    world = inline_world
    world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    with patch("src.services.dynamo.get_account", side_effect=AssertionError("the accounts table must not be read")):
        result = _revoke(world)

    assert result.status == "revoked"
    assert len(world.provider.revokes) == 1


def test_with_the_queue_enabled_an_unreadable_pool_check_fails_the_revoke_retryably(world):
    world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
        with pytest.raises(Transient):
            _revoke(world)

    assert world.stored("req-1").status == "approved"
    assert world.provider.revokes == []
