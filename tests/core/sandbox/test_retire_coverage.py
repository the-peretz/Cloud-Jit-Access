"""A marked row on a NORMAL account keeps Plan 1's covering-grant behaviour (Plan 2 Task 5a fix round 4, R5-21/R5-22).

On a normal account two rows can share one (principal, permission set) assignment, and an expiry must not
delete an assignment a still-valid later row covers. ``retire_request`` therefore runs the same fail-closed
``find_covering_grant`` check Plan 1's scheduled expiry runs, for an expiry of a row with no lease. A pool
account owns nothing without a lease, so it goes straight to the provider.
"""

from datetime import timedelta
from unittest.mock import patch

import pytest

from src import app_revoke
from src.core import approvals, grant_coverage
from src.core.errors import Transient
from src.core.sandbox import retire, work_hook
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
        yield built


@pytest.fixture
def audit_rows():
    with patch("src.core.audit.put_audit_event") as put:
        yield lambda action=None: [
            c.args[0] for c in put.call_args_list if action is None or c.args[0]["action"] == action
        ]


def _scheduled(world, request_id, **fields):
    name = f"revoke-{request_id}"
    fields.setdefault("lease_id", None)
    fields.setdefault("account_id", NORMAL_ACCOUNT)
    return world.row(
        request_id,
        scheduler_name=name,
        scheduler_arn=f"arn:aws:scheduler:us-east-1:1:schedule/g/{name}",
        **fields,
    )


def _retry_marked(world, request_id):
    return retire.retire_marked_row(request_id, client=world.client)


def test_a_marked_non_pool_row_covered_by_a_later_row_is_retired_locally_with_no_provider_call(world, audit_rows):
    _scheduled(world, "req-early", expires_in=-timedelta(minutes=1))
    _scheduled(world, "req-later", expires_in=timedelta(hours=4))
    world.set_marker("req-early", source="scheduler", final_status="expired", reason="expired", by="system")

    outcome = _retry_marked(world, "req-early")

    assert outcome == "retired_local"
    assert world.provider.revokes == []  # the later row still needs the assignment
    early = world.stored("req-early")
    assert early.status == "expired" and early.retire_requested_at is None
    assert world.stored("req-later").status == "approved"
    assert len(world.dms()) == 1  # exactly one DM
    [row] = audit_rows("sandbox.grant_retired_local")
    assert row["details"]["final_status"] == "expired"


def test_a_marked_non_pool_row_with_no_covering_row_is_revoked_exactly_once(world, audit_rows):
    _scheduled(world, "req-early", expires_in=-timedelta(minutes=1))
    world.set_marker("req-early", source="scheduler", final_status="expired", reason="expired", by="system")

    assert _retry_marked(world, "req-early") == "revoked"

    assert len(world.provider.revokes) == 1
    assert world.stored("req-early").status == "expired"
    assert len(audit_rows("grant.expired")) == 1


def test_a_different_pair_does_not_cover(world):
    _scheduled(world, "req-early", expires_in=-timedelta(minutes=1))
    _scheduled(world, "req-later", expires_in=timedelta(hours=4), principal="someone-else")
    world.set_marker("req-early", source="scheduler", final_status="expired", reason="expired", by="system")

    assert _retry_marked(world, "req-early") == "revoked"
    assert len(world.provider.revokes) == 1


def test_a_coverage_read_error_deletes_nothing_keeps_the_marker_and_raises(world):
    _scheduled(world, "req-early", expires_in=-timedelta(minutes=1))
    world.set_marker("req-early", source="scheduler", final_status="expired", reason="expired", by="system")

    with patch.object(grant_coverage, "query_requests_by_status_created_after", side_effect=OSError("index down")):
        with pytest.raises(OSError):
            _retry_marked(world, "req-early")

    assert world.provider.revokes == []
    stored = world.stored("req-early")
    assert stored.status == "approved" and stored.retire_requested_at  # still marked: the next pass retries


def test_a_revoke_by_a_person_is_not_a_coverage_question(world):
    """Only an EXPIRY consults coverage; an explicit revoke deletes regardless (Plan 1)."""
    _scheduled(world, "req-a", expires_in=timedelta(hours=1))
    _scheduled(world, "req-b", expires_in=timedelta(hours=4))

    outcome = retire.retire_request("req-a", client=world.client, actor="U-ADMIN", actor_type="user", source="api")

    assert outcome == "revoked" and len(world.provider.revokes) == 1


def test_a_pool_row_with_no_lease_owns_nothing_so_a_sibling_cannot_cover_it(world):
    _scheduled(world, "req-early", account_id=POOL_ACCOUNT, expires_in=-timedelta(minutes=1))
    _scheduled(world, "req-later", account_id=POOL_ACCOUNT, expires_in=timedelta(hours=4))

    outcome = retire.retire_request(
        "req-early", client=world.client, reason="expired", final_status="expired", source="scheduler"
    )

    assert outcome == "revoked" and len(world.provider.revokes) == 1


def test_an_unreadable_pool_check_during_the_coverage_decision_deletes_nothing(world):
    _scheduled(world, "req-early", expires_in=-timedelta(minutes=1))

    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
        with pytest.raises(Transient):
            retire.retire_request("req-early", client=world.client, reason="expired", final_status="expired")

    assert world.provider.revokes == [] and world.stored("req-early").status == "approved"


# --- R5-22: the queue-disabled path reads no accounts table ----------------------------------------------------


def test_with_the_queue_disabled_a_normal_account_expiry_is_plan_1_even_under_an_accounts_throttle(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as world:
        early = _scheduled(world, "req-early", expires_in=-timedelta(minutes=1))
        _scheduled(world, "req-later", expires_in=timedelta(hours=4))
        event = {
            "request_id": early.request_id,
            "account_id": early.account_id,
            "user_email": early.user_email,
            "role_name": early.permission,
            "cloud_provider": "aws",
            "duration_hours": 4,
            "schedule_name": early.scheduler_name,
            "expires_at": early.expires_at,
            "provider_principal_id": early.provider_principal_id,
            "provider_permission_id": early.provider_permission_id,
        }

        with (
            patch("src.services.dynamo.get_account", side_effect=AssertionError("accounts table must not be read")),
            patch("src.app_revoke.get_provider", return_value=world.provider),
            patch("src.app_revoke._get_slack_client", return_value=world.client),
        ):
            result = app_revoke.lambda_handler(event, None)

        # Plan 1: the later row covers, so the assignment is NOT deleted and the earlier row expires locally.
        assert result == {"statusCode": 200, "body": "covered"}
        assert world.provider.revokes == []
        assert world.stored("req-early").status == "expired"


def test_the_coverage_pool_lookup_is_skipped_with_the_queue_disabled(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False):
        with patch("src.services.dynamo.get_account", side_effect=AssertionError("must not be read")):
            assert grant_coverage._pool_lease_for_coverage("aws", POOL_ACCOUNT) == (False, None)


def test_with_the_queue_enabled_a_transient_pool_read_in_the_coverage_check_propagates(world):
    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("throttled")):
        with pytest.raises(Transient):
            grant_coverage._pool_lease_for_coverage("aws", POOL_ACCOUNT)


# --- the approve-route recheck asks the switch first -------------------------------------------------------------


def test_the_recheck_asks_the_queue_switch_before_it_calls_the_enqueuer(world):
    world.lease("L2")
    world.row("req-1", lease_id="L1", status="approved", finalization_attempt_id="att-1")
    calls = []
    work_hook.register(lambda *a, **k: calls.append(a), lambda: False)  # switch off, enqueuer would "succeed"

    class _Presenter:
        def notify_actor(self, *a):
            pass

        def render_status(self, *a):
            pass

    approvals._revoke_if_sandbox_closed(world.stored("req-1"), "U-APPROVER", world.client, _Presenter())

    assert calls == []  # the enqueuer was never asked
    assert world.stored("req-1").status == "revoked"  # Plan 1's inline revoke ran
    assert len(world.provider.revokes) == 1


# --- F2: a superseded schedule event never writes a marker ---------------------------------------------------------


def test_a_stale_schedule_event_under_an_accounts_throttle_writes_no_marker(world):
    row = _scheduled(world, "req-1", account_id=POOL_ACCOUNT, lease_id="L1", expires_in=timedelta(hours=8))
    stale_event = {
        "request_id": row.request_id,
        "account_id": row.account_id,
        "user_email": row.user_email,
        "role_name": row.permission,
        "cloud_provider": "aws",
        "duration_hours": 4,
        "schedule_name": row.scheduler_name,
        "expires_at": "2026-01-01T00:00:00+00:00",  # the schedule the row had BEFORE it was extended
    }

    with (
        patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")),
        patch("src.services.grant_reconciliation.notify_reconciliation_operators"),
        patch("src.app_revoke._get_slack_client", return_value=world.client),
    ):
        with pytest.raises(Transient):
            app_revoke.lambda_handler(stale_event, None)

    assert world.stored("req-1").retire_requested_at is None
