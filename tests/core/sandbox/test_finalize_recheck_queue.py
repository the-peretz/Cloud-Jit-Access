"""The post-assign recheck enqueues ``sandbox_retire_request`` (Plan 2 Task 5a, ruling 9).

Plan 1 revoked inline from ``finalize_approval``: an out-of-group provider delete that, with two leases
sharing a pair, would remove the new holder's assignment. Now the pool row's removal is a message on the
account's group; Plan 1's inline path survives only while the queue is disabled. Runs the real recheck
against moto (the real gate reads a real lease table), a fake provider and a recording presenter.
"""

from unittest.mock import patch

import pytest

from src.core import approvals
from src.core.errors import Transient
from src.core.sandbox import work_hook
from tests.core.sandbox.pool_world import POOL_ACCOUNT, pool_world

APPROVER = "U-APPROVER"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


class Presenter:
    def __init__(self):
        self.notices: list[tuple[str, str]] = []
        self.rendered = 0

    def notify_actor(self, actor_id, text):
        self.notices.append((actor_id, text))

    def render_status(self, request):
        self.rendered += 1


@pytest.fixture
def presenter():
    return Presenter()


@pytest.fixture
def alerts():
    with patch("src.core.approvals.notify_reconciliation_operators") as notify:
        yield notify


@pytest.fixture
def world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as built:
        built.lease("L2")  # the account now belongs to lease 2 ...
        built.row("req-1", lease_id="L1", status="approved", finalization_attempt_id="att-1")  # ... this row to lease 1
        yield built


@pytest.fixture
def inline_world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as built:
        built.lease("L2")
        built.row("req-1", lease_id="L1", status="approved", finalization_attempt_id="att-1")
        yield built


def _recheck(world, presenter):
    return approvals._revoke_if_sandbox_closed(world.stored("req-1"), APPROVER, world.client, presenter)


def test_finalize_recheck_enqueues_retire_request(world, presenter, alerts):
    assert _recheck(world, presenter) is True  # True: the caller must not announce an approval

    assert world.sqs.messages() == [
        (
            "sandbox_retire_request",
            {
                "request_id": "req-1",
                "actor": "sandbox-sweep",
                "actor_type": "system",
                "source": "sandbox",
                "reason": "the sandbox lease changed while access was being granted",
                "final_status": "revoked",
            },
            f"account#{POOL_ACCOUNT}",
        )
    ]
    assert world.provider.revokes == []  # no out-of-group delete
    assert world.stored("req-1").status == "approved"  # the consumer ends it, not this call
    assert [text for _, text in presenter.notices] == [
        "The sandbox lease changed while access was being granted, so the access is being removed."
    ]
    assert presenter.rendered == 1
    alerts.assert_not_called()


def test_finalize_recheck_runs_inline_while_queue_disabled(inline_world, presenter, alerts):
    world = inline_world

    assert _recheck(world, presenter) is True

    assert world.sqs.sent == []
    assert len(world.provider.revokes) == 1
    assert world.stored("req-1").status == "revoked"
    assert [text for _, text in presenter.notices] == [
        "The sandbox lease changed while access was being granted, so the access was revoked."
    ]
    alerts.assert_not_called()


def test_finalize_recheck_enqueue_failure_alerts_and_demotes_uncapped_grant(world, presenter, alerts):
    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    result = approvals._revoke_closed_sandbox_grant(
        world.stored("req-1"), APPROVER, world.client, presenter, lease_changed=True, demote_attempt_id="att-1"
    )

    assert result is False  # the caller must not announce an approval
    assert world.stored("req-1").status == "granted"  # demoted: convergence retires it
    assert world.provider.revokes == []
    alerts.assert_called_once()
    assert alerts.call_args.kwargs["reason"] == "sandbox_check_incomplete"
    assert [text for _, text in presenter.notices] == [
        "Access was granted on an AWS sandbox pool account and could not be revoked automatically. "
        "It needs manual review."
    ]


def test_an_enqueue_failure_without_a_demote_attempt_alerts_the_failed_sweep(world, presenter, alerts):
    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    assert _recheck(world, presenter) is True

    assert world.stored("req-1").status == "approved"
    alerts.assert_called_once()
    assert alerts.call_args.kwargs["reason"] == "sandbox_sweep_failed"


def test_an_unregistered_hook_takes_the_failed_revoke_branch_not_an_inline_revoke(world, presenter, alerts):
    work_hook.register(None)

    assert _recheck(world, presenter) is True

    assert world.provider.revokes == []  # no silent second writer
    assert world.stored("req-1").status == "approved"
    alerts.assert_called_once()
    assert alerts.call_args.kwargs["reason"] == "sandbox_sweep_failed"


def test_the_cap_refused_path_enqueues_too_and_does_not_demote(world, presenter, alerts):
    result = approvals._revoke_closed_sandbox_grant(
        world.stored("req-1"), APPROVER, world.client, presenter, demote_attempt_id="att-1"
    )

    assert result is True
    assert [m[0] for m in world.sqs.messages()] == ["sandbox_retire_request"]
    assert world.stored("req-1").status == "approved"
    alerts.assert_not_called()


def test_the_queued_recheck_revoke_is_attributed_to_the_sweep_with_its_reason(world, presenter, alerts):
    _recheck(world, presenter)

    with patch("src.core.audit.put_audit_event") as put:
        assert world.run_queue() == ["revoked"]

    [revoked] = [c.args[0] for c in put.call_args_list if c.args[0]["action"] == "grant.revoked"]
    assert revoked["actor"] == "sandbox-sweep" and revoked["actor_type"] == "system"
    assert revoked["details"]["reason"] == "the sandbox lease changed while access was being granted"
    assert world.stored("req-1").status == "revoked"
