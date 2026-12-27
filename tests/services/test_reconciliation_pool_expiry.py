"""``grant_reconciliation._expire_reconciled_grant`` on a sandbox pool row (Plan 2 Task 5a fix round 1, R5-12).

It used to delete inline through the provider, an out-of-group delete beside the work queue. It now goes
through the same revoke surface as everything else: queue enabled -> enqueue, disabled -> Plan 1's inline path.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import Transient
from src.core.sandbox import work_hook
from src.services import grant_reconciliation
from tests.core.sandbox.pool_world import NORMAL_ACCOUNT, POOL_ACCOUNT, pool_world


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


def _expire(world, request_id="req-1"):
    request = world.stored(request_id)
    provider = MagicMock()
    return provider, grant_reconciliation._expire_reconciled_grant(request, provider, world.client)


@pytest.fixture
def inline_stubs():
    with (
        patch("src.services.grant_reconciliation.execute_revoke_role", return_value={"success": True}) as revoke,
        patch(
            "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation", return_value=True
        ) as expire,
    ):
        yield revoke, expire


def _row(world, **fields):
    return world.due_grant_pending("req-1", **fields)


def test_reconciled_expiry_of_a_pool_row_enqueues_when_the_queue_is_enabled(monkeypatch, inline_stubs):
    revoke, expire = inline_stubs
    with pool_world(monkeypatch, queue_enabled=True) as world:
        _row(world)

        _, result = _expire(world)

        assert result == {"statusCode": 200, "result": "revoke_queued"}
        revoke.assert_not_called()  # nothing deletes inline behind the queue
        expire.assert_not_called()
        [(action, payload, group)] = world.sqs.messages()
        assert (action, group) == ("sandbox_retire_request", f"account#{POOL_ACCOUNT}")
        assert payload["final_status"] == "expired" and payload["reason"] == "expired after reconciliation"
        assert payload["source"] == "sandbox" and payload["actor_type"] == "system"


def test_reconciled_expiry_of_a_pool_row_runs_inline_while_the_queue_is_disabled(monkeypatch, inline_stubs):
    revoke, expire = inline_stubs
    with pool_world(monkeypatch, queue_enabled=False) as world:
        _row(world)

        _, result = _expire(world)

        assert result == {"statusCode": 200, "result": "expired"}
        revoke.assert_called_once()
        expire.assert_called_once()
        assert world.sqs.sent == []


def test_reconciled_expiry_of_a_normal_account_is_untouched_with_the_queue_on(monkeypatch, inline_stubs):
    revoke, expire = inline_stubs
    with pool_world(monkeypatch, queue_enabled=True) as world:
        _row(world, account_id=NORMAL_ACCOUNT, lease_id=None)

        _, result = _expire(world)

        assert result["result"] == "expired"
        revoke.assert_called_once()
        assert world.sqs.sent == []


@pytest.mark.parametrize("hook", ["broken", "unregistered"])
def test_a_queue_that_cannot_take_the_expiry_marks_the_row_and_never_deletes_inline(monkeypatch, inline_stubs, hook):
    revoke, expire = inline_stubs
    with pool_world(monkeypatch, queue_enabled=True) as world:
        _row(world)

        def broken(action, payload, *, group):
            raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

        work_hook.register(broken if hook == "broken" else None)

        with patch("src.services.grant_reconciliation.notify_reconciliation_operators"):
            result = _expire(world)[1]

        assert result == {"statusCode": 200, "result": "revoke_queue_failed"}
        revoke.assert_not_called()
        expire.assert_not_called()
        assert world.stored("req-1").retire_requested_at  # convergence retries it from the marker
