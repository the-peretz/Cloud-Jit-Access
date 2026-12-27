"""The scheduled expiry of a pool-account row (Plan 2 Task 5a, G3). The flat tests/test_app_revoke.py is
legacy, so these live here.

For an AWS row on a sandbox pool account the revoke Lambda no longer deletes the assignment itself: it
queues ``sandbox_retire_request`` on the account's group and returns ``revoke_queued``. While the queue is
disabled, or for any other account, today's path runs unchanged.
"""

from datetime import timedelta
from unittest.mock import patch

import pytest

from src import app_revoke
from src.core.errors import Transient
from src.core.sandbox import work_hook
from tests.core.sandbox.pool_world import NORMAL_ACCOUNT, POOL_ACCOUNT, pool_world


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
    with pool_world(monkeypatch, queue_enabled=True) as built:
        with (
            patch("src.app_revoke.get_provider", return_value=built.provider),
            patch("src.app_revoke._get_slack_client", return_value=built.client),
        ):
            yield built


@pytest.fixture
def inline_world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as built:
        with (
            patch("src.app_revoke.get_provider", return_value=built.provider),
            patch("src.app_revoke._get_slack_client", return_value=built.client),
        ):
            yield built


def _scheduled_row(world, request_id="req-1", **fields):
    name = f"revoke-{request_id}"
    fields.setdefault("scheduler_name", name)
    fields.setdefault("scheduler_arn", f"arn:aws:scheduler:us-east-1:1:schedule/cloud-access-revocations/{name}")
    return world.row(request_id, **fields)


def _event(row) -> dict:
    return {
        "request_id": row.request_id,
        "account_id": row.account_id,
        "user_email": row.user_email,
        "role_name": row.permission,
        "cloud_provider": "aws",
        "duration_hours": 4,
        "schedule_name": row.scheduler_name,
        "expires_at": row.expires_at,
        "provider_principal_id": row.provider_principal_id,
        "provider_permission_id": row.provider_permission_id,
    }


def test_scheduled_expiry_of_pool_row_is_queued(world):
    row = _scheduled_row(world, status="approved")

    result = app_revoke.lambda_handler(_event(row), None)

    assert result == {"statusCode": 200, "body": "revoke_queued"}
    assert world.sqs.messages() == [
        (
            "sandbox_retire_request",
            {
                "request_id": "req-1",
                "actor": "system",
                "actor_type": "system",
                "source": "sandbox",
                "reason": "expired after 4 hours",
                "final_status": "expired",
                # The schedule identity the event fired for (5b's consumer compares it with the row: G).
                "schedule_name": row.scheduler_name,
                "expires_at": row.expires_at,
            },
            f"account#{POOL_ACCOUNT}",
        )
    ]
    assert world.provider.revokes == []
    assert world.stored("req-1").status == "approved"  # the consumer ends it


def test_scheduled_expiry_of_pool_row_runs_inline_while_queue_disabled(inline_world):
    world = inline_world
    row = _scheduled_row(world, status="approved")

    result = app_revoke.lambda_handler(_event(row), None)

    assert result == {"statusCode": 200, "body": "ok"}
    assert world.sqs.sent == []
    assert len(world.provider.revokes) == 1
    assert world.stored("req-1").status == "expired"


def test_scheduled_expiry_of_a_normal_account_is_unchanged_with_the_queue_on(world):
    row = _scheduled_row(world, status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    result = app_revoke.lambda_handler(_event(row), None)

    assert result == {"statusCode": 200, "body": "ok"}
    assert world.sqs.sent == []
    assert len(world.provider.revokes) == 1
    assert world.stored("req-1").status == "expired"


def test_with_the_queue_disabled_an_unreadable_catalog_keeps_the_existing_path(inline_world):
    """Queue disabled is Plan 1: an unreadable catalog must not turn into "do nothing"."""
    world = inline_world
    row = _scheduled_row(world, status="approved")

    with patch(
        "src.core.sandbox_gate.is_sandbox_pool_account",
        side_effect=Transient("catalog down", reason_code="sandbox_gate_unavailable"),
    ):
        result = app_revoke.lambda_handler(_event(row), None)

    assert result == {"statusCode": 200, "body": "ok"}
    assert world.sqs.sent == []
    assert len(world.provider.revokes) == 1


def test_an_expiry_covered_by_a_current_lease_row_is_not_queued(world):
    """Coverage runs first: the old row is closed locally and the shared assignment stays."""
    world.lease("L2")
    old = _scheduled_row(world, "req-old", status="approved", lease_id="L1", expires_in=timedelta(minutes=1))
    _scheduled_row(world, "req-new", status="approved", lease_id="L2", expires_in=timedelta(hours=4))

    result = app_revoke.lambda_handler(_event(old), None)

    assert result == {"statusCode": 200, "body": "covered"}
    assert world.sqs.sent == []
    assert world.provider.revokes == []
    assert world.stored("req-old").status == "expired"
    assert world.stored("req-new").status == "approved"


def test_a_queued_scheduled_expiry_ends_the_row_expired_with_the_expiry_attribution(world):
    """Producer to consumer: the row ends ``expired`` (not ``revoked``), audited and told as an expiry."""
    row = _scheduled_row(world, status="approved")

    with patch("src.core.audit.put_audit_event") as put:
        assert app_revoke.lambda_handler(_event(row), None)["body"] == "revoke_queued"
        assert world.run_queue() == ["revoked"]

    stored = world.stored("req-1")
    assert stored.status == "expired"
    assert len(world.provider.revokes) == 1
    rows = [call.args[0] for call in put.call_args_list]
    assert [r["action"] for r in rows] == ["grant.expired"]
    assert rows[0]["actor"] == "system" and rows[0]["actor_type"] == "system"
    assert rows[0]["details"]["reason"] == "expired after 4 hours"
    [dm] = world.dms()
    assert dm["text"].endswith("has ended \u2014 expired after 4 hours.")


def test_a_grant_pending_row_keeps_its_reconciliation_step_and_is_not_deleted_inline(world):
    row = _scheduled_row(
        world,
        status="grant_pending",
        grant_expiry_due_at="2026-10-25T00:00:00+00:00",
        reconciliation_generation=1,
    )

    with (
        patch("src.app_revoke.mark_grant_expiry_due", return_value=True) as mark_due,
        patch("src.app_revoke.enqueue_grant_reconciliation") as reconcile,
    ):
        result = app_revoke.lambda_handler(_event(row), None)

    assert result == {"statusCode": 202, "body": "pending_reconciliation"}
    mark_due.assert_called_once()
    reconcile.assert_called_once()
    assert world.provider.revokes == []
    assert [m[0] for m in world.sqs.messages()] == ["sandbox_retire_request"]
    # The consumer defers it on the row until the grant settles.
    assert world.run_queue() == ["deferred"]
    assert world.stored("req-1").retire_final_status == "expired"


def _failing_enqueue(action, payload, *, group):
    raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")


def test_an_enqueue_failure_alerts_once_and_fails_the_invocation_without_an_inline_delete(world):
    row = _scheduled_row(world, status="approved")
    work_hook.register(_failing_enqueue)

    with patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert:
        with pytest.raises(Transient):
            app_revoke.lambda_handler(_event(row), None)
        with pytest.raises(Transient):  # the scheduler retries the same event
            app_revoke.lambda_handler(_event(row), None)

    alert.assert_called_once()
    assert alert.call_args.kwargs["reason"] == "sandbox_check_incomplete"
    assert "req-1" in alert.call_args.kwargs["detail"]
    assert world.provider.revokes == []  # an inline delete here would be the second writer
    assert world.stored("req-1").status == "approved"


def test_each_request_gets_its_own_enqueue_failure_alert(world):
    first = _scheduled_row(world, "req-1", status="approved")
    second = _scheduled_row(world, "req-2", status="approved")
    work_hook.register(_failing_enqueue)

    with patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert:
        for row in (first, second):
            with pytest.raises(Transient):
                app_revoke.lambda_handler(_event(row), None)

    assert alert.call_count == 2


def test_an_unregistered_hook_alerts_and_fails_the_invocation_without_an_inline_delete(world):
    row = _scheduled_row(world, status="approved")
    work_hook.register(None)

    with patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert:
        with pytest.raises(RuntimeError, match="no sandbox work enqueuer registered"):
            app_revoke.lambda_handler(_event(row), None)

    alert.assert_called_once()
    assert world.provider.revokes == []


def test_a_grant_pending_row_that_settles_between_the_reads_is_queued_not_expired_locally(world):
    """X2: the row settles after ``request_before`` and before the post-skip re-read. The provider delete was
    skipped (the row was grant_pending), so writing ``expired`` here would end the record with access live."""
    row = _scheduled_row(world, status="grant_pending")
    reads = {"n": 0}
    real = app_revoke.get_access_request

    def flipping(request_id, **kwargs):
        reads["n"] += 1
        found = real(request_id, **kwargs)
        if reads["n"] == 1:
            world.set_status(request_id, "granted")  # reconciliation commits right after the first read
        return found

    with patch("src.app_revoke.get_access_request", side_effect=flipping):
        result = app_revoke.lambda_handler(_event(row), None)

    assert result == {"statusCode": 200, "body": "revoke_queued"}
    assert world.stored("req-1").status == "granted"  # never expired locally
    assert world.provider.revokes == []

    assert world.run_queue() == ["revoked"]  # the queued retire sees a settled row and removes the access

    assert len(world.provider.revokes) == 1
    assert world.stored("req-1").status == "expired"


def test_an_unreadable_pool_check_with_the_queue_enabled_alerts_once_and_raises_with_no_inline_delete(world):
    row = _scheduled_row(world, status="approved")

    with (
        patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")),
        patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert,
    ):
        with pytest.raises(Transient):
            app_revoke.lambda_handler(_event(row), None)
        with pytest.raises(Transient):
            app_revoke.lambda_handler(_event(row), None)

    alert.assert_called_once()
    assert world.provider.revokes == []  # an inline delete here is out of group and ownership-blind
    assert world.stored("req-1").status == "approved"


def test_with_the_queue_disabled_an_unreadable_accounts_table_does_not_block_the_expiry(inline_world):
    world = inline_world
    row = _scheduled_row(world, status="approved")

    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
        result = app_revoke.lambda_handler(_event(row), None)

    assert result["statusCode"] == 200
    assert len(world.provider.revokes) == 1
    assert world.stored("req-1").status == "expired"


# --- R5-20: an unreadable pool check is made durable, not left to the schedule's retries ------------------------


def test_an_unreadable_pool_check_writes_the_marker_alerts_accurately_once_and_raises(world):
    row = _scheduled_row(world, status="approved")

    with (
        patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")),
        patch("src.services.grant_reconciliation.notify_reconciliation_operators") as alert,
    ):
        with pytest.raises(Transient):
            app_revoke.lambda_handler(_event(row), None)
        with pytest.raises(Transient):  # the schedule retries the same event
            app_revoke.lambda_handler(_event(row), None)

    stored = world.stored("req-1")
    assert stored.status == "approved"  # nothing deleted, nothing expired locally
    assert (stored.retire_requested_by, stored.retire_actor_type) == ("system", "system")
    assert (stored.retire_source, stored.retire_final_status, stored.retire_reason) == (
        "scheduler",
        "expired",
        "expired",
    )
    assert world.provider.revokes == []
    alert.assert_called_once()
    assert alert.call_args.kwargs["reason"] == "sandbox_check_incomplete"
    detail = alert.call_args.kwargs["detail"]
    assert "pool check could not be read" in detail
    assert "retried by the schedule" in detail and "marked-row retry" in detail
    assert "convergence" not in detail.lower()  # it must not promise that for an account that may not be a pool


def test_a_marked_non_pool_row_is_retired_by_a_plain_revoke_and_ends_expired(world, audit_rows):
    from src.core.sandbox import retire

    _scheduled_row(world, "req-n", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)
    world.set_marker("req-n", source="scheduler", final_status="expired", reason="expired")

    outcome = retire.retire_marked_row("req-n", client=world.client)

    assert outcome == "revoked"
    assert len(world.provider.revokes) == 1  # a single provider revoke
    stored = world.stored("req-n")
    assert stored.status == "expired" and stored.retire_requested_at is None
    assert len(audit_rows("grant.expired")) == 1 and audit_rows("grant.revoked") == []


def test_a_marked_pool_row_still_follows_ownership(world):
    from src.core.sandbox import retire

    world.lease("L2")
    _scheduled_row(world, "req-a", status="approved", lease_id="L1")
    world.row("req-b", status="approved", lease_id="L2")
    world.set_marker("req-a", source="scheduler", final_status="expired", reason="expired")

    assert retire.retire_marked_row("req-a", client=world.client) == "retired_local"

    assert world.provider.revokes == []
    assert world.stored("req-a").status == "expired"


def test_with_the_queue_disabled_the_unreadable_pool_check_writes_no_marker_and_reads_nothing_extra(inline_world):
    world = inline_world
    row = _scheduled_row(world, status="approved")

    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
        result = app_revoke.lambda_handler(_event(row), None)

    assert result["statusCode"] == 200
    assert world.stored("req-1").retire_requested_at is None  # expired inline; nothing was ever marked


@pytest.fixture
def audit_rows():
    with patch("src.core.audit.put_audit_event") as put:
        yield lambda action=None: [
            c.args[0] for c in put.call_args_list if action is None or c.args[0]["action"] == action
        ]
