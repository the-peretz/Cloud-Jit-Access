"""SCIM offboarding of a sandbox pool row (Plan 2 Task 5a, ruling R5-2).

``core.grants.revoke`` now queues a pool row's removal and returns the row still active. For offboarding that
is HANDLED: the queue consumer ends the row (a queue failure dead-letters and alerts), so the sweep counts it
as revoked rather than failed and does not page operators.
"""

from unittest.mock import patch

import pytest

from src.services import scim_deprovision
from tests.core.sandbox.pool_world import POOL_ACCOUNT, pool_world


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


def _sweep(world):
    result = {"revoked": 0, "skipped": 0, "failed": 0}
    with patch.object(scim_deprovision, "_alert_operators") as alert:
        scim_deprovision._sweep_one_grant(
            world.stored("req-1"),
            client=world.client,
            revoke_everything=True,
            email="alice@example.com",
            revoke_reason="offboarded",
            result=result,
        )
    return result, alert


def test_a_queued_pool_row_revoke_counts_as_handled_for_offboarding(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as world:
        world.row("req-1", status="approved")

        result, alert = _sweep(world)

    assert result == {"revoked": 1, "skipped": 0, "failed": 0}
    alert.assert_not_called()
    assert world.sqs.messages() == [
        (
            "sandbox_retire_request",
            {
                "request_id": "req-1",
                "actor": scim_deprovision.DEPROVISION_ACTOR,
                "actor_type": scim_deprovision.DEPROVISION_ACTOR_TYPE,
                "source": "scim",
                "reason": "offboarded",
                "final_status": "revoked",
            },
            f"account#{POOL_ACCOUNT}",
        )
    ]


def test_with_the_queue_disabled_offboarding_revokes_inline_as_before(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as world:
        world.row("req-1", status="approved")

        result, alert = _sweep(world)

        assert result == {"revoked": 1, "skipped": 0, "failed": 0}
        assert world.stored("req-1").status == "revoked"
        assert len(world.provider.revokes) == 1
    alert.assert_not_called()


def test_a_queued_offboarding_revoke_is_attributed_to_scim_in_the_audit_row_and_the_dm(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as world:
        world.row("req-1", status="approved")
        _sweep(world)

        with patch("src.core.audit.put_audit_event") as put:
            assert world.run_queue() == ["revoked"]

        rows = [call.args[0] for call in put.call_args_list]
        [revoked] = [r for r in rows if r["action"] == "grant.revoked"]
        assert revoked["actor"] == scim_deprovision.DEPROVISION_ACTOR
        assert revoked["actor_type"] == scim_deprovision.DEPROVISION_ACTOR_TYPE
        assert revoked["details"]["action_source"] == "scim"
        assert revoked["details"]["reason"] == "offboarded"
        [dm] = world.dms()
        assert f"revoked by {scim_deprovision.DEPROVISION_ACTOR}: offboarded" in dm["text"]
        assert world.stored("req-1").status == "revoked"


def test_offboarding_a_normal_account_is_plan_1_under_an_accounts_throttle_while_the_queue_is_disabled(monkeypatch):
    from tests.core.sandbox.pool_world import NORMAL_ACCOUNT

    with pool_world(monkeypatch, queue_enabled=False) as world:
        world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

        with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
            result, alert = _sweep(world)

        assert result == {"revoked": 1, "skipped": 0, "failed": 0}
        alert.assert_not_called()
        assert world.stored("req-1").status == "revoked"
