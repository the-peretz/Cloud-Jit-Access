"""Plan 2 Task 2 (F2 + the lease-end clamp) through the real approve/finalize path.

The gate, the lease store (moto) and ``execute_assign_role`` are real. Only the
leaves are faked: the in-memory request row (and its conditional lease stamp),
the provider, the scheduler client and the revoke's durable write.
"""

from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import Transient
from src.core.policies import RuleDecision
from src.models.request import AccessRequest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")

ACCOUNT = "222222222222"
ALLOW = RuleDecision(action="allow", rule_id="r_ok")
TABLE = "test-sandbox-leases-binding"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here."""
    yield


@pytest.fixture
def lease_table(monkeypatch):
    import boto3
    from moto import mock_aws

    monkeypatch.setenv("SANDBOX_LEASES_TABLE", TABLE)
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        )
        from src.services import sandbox_lease_store

        sandbox_lease_store.reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1").Table(TABLE)
        sandbox_lease_store.reset_dynamodb()


class _Presenter:
    def __init__(self):
        self.notify_actor_calls = []

    def notify_actor(self, actor_id, text):
        self.notify_actor_calls.append((actor_id, text))

    def __getattr__(self, name):  # every other presenter hook is a no-op
        return lambda *a, **k: None


class _World:
    def __init__(self, table, *, status="pending", stamp=None):
        self.table = table
        self.request = AccessRequest(
            request_id="req-1",
            user_email="user@example.com",
            slack_user_id="U123",
            account_id=ACCOUNT,
            cloud_provider="aws",
            permission="ReadOnly",
            justification="testing",
            status=status,
            created_at=datetime.now(UTC).isoformat(),
            sandbox_lease_id=stamp,
        )
        self.account = {
            "account_id": ACCOUNT,
            "account_name": "Pool-1",
            "cloud_provider": "aws",
            "sandbox_pool": True,
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
        }
        self.provider = MagicMock()
        without_existing_assignment(self.provider)
        self.provider.assign_role.return_value = {"success": True}
        self.provider.revoke_role.return_value = {"success": True}
        self.client = MagicMock()
        self.presenter = _Presenter()
        self.schedules = []
        self.stamp_calls = []
        self.events = []
        self.fail_next_create = False
        self.fail_next_update = False
        self.live_schedule_expiry = None  # the schedule that actually exists, as the scheduler sees it

    def lease(self, lease_id, *, ends_in=timedelta(hours=2), status="active"):
        end = datetime.now(UTC) + ends_in
        self.table.put_item(
            Item={
                "pk": f"lease#{lease_id}",
                "kind": "lease",
                "lease_id": lease_id,
                "account_id": ACCOUNT,
                "status": status,
                "expires_at": end.isoformat(timespec="microseconds"),
            }
        )
        self.table.put_item(
            Item={"pk": f"account#{ACCOUNT}", "kind": "account", "current_lease_id": lease_id, "generation": 1}
        )
        return end

    def _stamp(self, _request_id, lease_id):
        self.stamp_calls.append(lease_id)
        if self.request.sandbox_lease_id not in (None, lease_id):
            return False
        self.request.sandbox_lease_id = lease_id
        return True

    def _transition(self, _request_id, *, expected_statuses, status, **_kwargs):
        if self.request.status not in expected_statuses:
            return False
        self.request.status = status
        return True

    def _revoke_write(self, _request_id, *, actor, expected_statuses, revoked_at):
        if self.request.status not in expected_statuses:
            return False
        self.request.status = "revoked"
        return True

    def _cancel(self, arn):
        self.events.append(("cancel", arn))
        self.live_schedule_expiry = None
        return True

    def _create_schedule(self, **kwargs):
        if self.fail_next_create:
            self.fail_next_create = False
            raise RuntimeError("scheduler down")
        self.events.append(("create", kwargs["execute_at"]))
        self.schedules.append(kwargs)
        self.live_schedule_expiry = kwargs["execute_at"]
        expires = kwargs["execute_at"].isoformat()
        return f"arn:aws:scheduler:us-east-1:1:schedule/g/revoke-{kwargs['request_id']}", expires

    def _update_schedule(self, **kwargs):
        if self.fail_next_update:
            self.fail_next_update = False
            raise RuntimeError("scheduler down")
        self.events.append(("update", kwargs["execute_at"]))
        self.schedules.append(kwargs)
        self.live_schedule_expiry = kwargs["execute_at"]
        return f"arn:aws:scheduler:us-east-1:1:schedule/g/revoke-{kwargs['request_id']}", kwargs[
            "execute_at"
        ].isoformat()

    def patches(self, stack: ExitStack):
        enter = stack.enter_context
        mocks = {}
        enter(patch("src.core.approvals.uuid4", return_value="attempt-1"))
        enter(patch("src.core.approvals.claim_request_processing", return_value=True))
        enter(patch("src.core.approvals.transition_processing_request", return_value=True))
        mocks["persist"] = enter(patch("src.core.approvals.persist_processing_grant_safety", return_value=True))
        enter(patch("src.core.approvals.claim_request_finalization", return_value=True))
        enter(patch("src.core.approvals.update_request_schedule_metadata", return_value=True))
        enter(patch("src.core.approvals.get_access_request", return_value=self.request))
        enter(patch("src.core.approvals.evaluate_request", return_value=ALLOW))
        enter(patch("src.core.approvals.get_account", return_value=self.account))
        enter(patch("src.core.approvals.get_provider", return_value=self.provider))
        enter(patch("src.core.approvals.transition_request_status", side_effect=self._transition))
        enter(patch("src.core.approvals.stamp_sandbox_lease_id", side_effect=self._stamp))
        enter(patch("src.services.grant_execution.stamp_sandbox_lease_id", side_effect=self._stamp))
        enter(patch("src.services.revocation.create_revocation_schedule", side_effect=self._create_schedule))
        mocks["requester_result"] = enter(patch("src.core.approvals.send_request_result"))
        mocks["ops_alert"] = enter(patch("src.core.approvals.notify_reconciliation_operators"))
        enter(patch("src.services.dynamo.get_account", side_effect=lambda *a, **k: self.account))
        enter(patch("src.core.grants.get_access_request", return_value=self.request))
        enter(patch("src.core.grants.get_account", return_value=self.account))
        enter(patch("src.core.grants.get_provider", return_value=self.provider))
        enter(patch("src.core.grants.revoke_request_for_actor", side_effect=self._revoke_write))
        enter(patch("src.core.grants.cancel_revocation_schedule"))
        enter(patch("src.core.approvals.cancel_revocation_schedule", side_effect=self._cancel))
        enter(patch("src.services.revocation.update_revocation_schedule", side_effect=self._update_schedule))
        mocks["audit"] = enter(patch("src.core.audit.emit"))
        return mocks

    def approve(self, stack):
        from src.core.approvals import approve

        mocks = self.patches(stack)
        approve(request_id="req-1", approver_id="U_ADMIN", client=self.client, presenter=self.presenter)
        return mocks


def test_lease_ending_in_two_hours_yields_a_schedule_ending_within_two_hours(lease_table):
    world = _World(lease_table)
    end = world.lease("A", ends_in=timedelta(hours=2))
    with ExitStack() as stack:
        world.approve(stack)

    assert world.request.sandbox_lease_id == "A"
    assert world.schedules, "a revoke schedule must exist before the grant"
    assert world.schedules[0]["execute_at"] <= end
    assert datetime.fromisoformat(world.request.expires_at) <= end
    world.provider.assign_role.assert_called_once()
    assert world.request.status == "approved"


def test_grant_started_under_lease_a_is_revoked_when_finishing_under_lease_b(lease_table):
    world = _World(lease_table)
    world.lease("A")

    def swap_lease(*_a, **_k):
        world.lease("B")  # A ended, B started on the same account while the grant was in flight
        return {"success": True}

    world.provider.assign_role.side_effect = swap_lease
    with ExitStack() as stack:
        mocks = world.approve(stack)

    assert world.request.sandbox_lease_id == "A"
    world.provider.revoke_role.assert_called_once()
    assert world.request.status == "revoked"
    approved_dms = [c for c in mocks["requester_result"].call_args_list if c.kwargs.get("status") == "approved"]
    assert approved_dms == []


def test_a_grant_finishing_under_its_own_lease_is_kept(lease_table):
    world = _World(lease_table)
    world.lease("A")
    with ExitStack() as stack:
        world.approve(stack)

    world.provider.revoke_role.assert_not_called()
    assert world.request.status == "approved"


def test_a_lease_swap_between_approval_and_grant_is_refused_before_assign(lease_table):
    world = _World(lease_table)
    world.lease("A")

    def swap_after_the_schedule(*_a, **_k):
        world.lease("B")
        return True

    with ExitStack() as stack:
        mocks = world.patches(stack)
        mocks["persist"].side_effect = swap_after_the_schedule
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    world.provider.assign_role.assert_not_called()
    assert world.request.sandbox_lease_id == "A"
    assert world.request.status != "approved"


def test_a_request_stamped_under_another_lease_is_refused_at_the_approve_door(lease_table):
    world = _World(lease_table, stamp="OLD")
    world.lease("A")
    with ExitStack() as stack:
        mocks = world.approve(stack)

    world.provider.assign_role.assert_not_called()
    assert world.request.status == "pending"
    assert world.request.sandbox_lease_id == "OLD"
    assert world.presenter.notify_actor_calls
    blocked = [c for c in mocks["audit"].call_args_list if c.args[0] == "request.approve_blocked"]
    assert blocked and blocked[0].kwargs["details"]["reason"] == "sandbox_lease_changed"


def test_the_approve_door_stamps_the_authorizing_lease(lease_table):
    world = _World(lease_table)
    world.lease("A")
    with ExitStack() as stack:
        world.approve(stack)
    assert world.stamp_calls[0] == "A"


def test_a_non_pool_account_is_never_stamped(lease_table):
    world = _World(lease_table)
    world.account.pop("sandbox_pool")
    with ExitStack() as stack:
        world.approve(stack)
    assert world.stamp_calls == []
    assert world.request.sandbox_lease_id is None
    assert world.request.status == "approved"


def test_a_stamp_write_failure_refuses_the_approval_retryably(lease_table):
    world = _World(lease_table)
    world.lease("A")
    with ExitStack() as stack:
        world.patches(stack)
        stack.enter_context(patch("src.core.approvals.stamp_sandbox_lease_id", side_effect=RuntimeError("throttle")))
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    world.provider.assign_role.assert_not_called()
    assert world.request.status == "pending"
    assert "Try again" in world.presenter.notify_actor_calls[-1][1]


def test_deadline_read_error_raises_and_grant_not_completed(lease_table):
    """The cap read fails before the schedule: no assignment, never approved."""
    world = _World(lease_table)
    world.lease("A")
    with ExitStack() as stack:
        mocks = world.patches(stack)
        stack.enter_context(
            patch(
                "src.core.approvals.lease_end_for_grant",
                side_effect=Transient("down", reason_code="sandbox_gate_unavailable"),
            )
        )
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    world.provider.assign_role.assert_not_called()
    assert world.schedules == []
    assert world.request.status != "approved"
    mocks["requester_result"].assert_not_called()


def test_a_pool_account_with_a_permanent_role_is_refused_not_left_uncapped(lease_table):
    world = _World(lease_table)
    world.account["available_roles"] = [{"name": "ReadOnly", "time_limited": False}]
    world.lease("A")
    with ExitStack() as stack:
        world.approve(stack)

    world.provider.assign_role.assert_not_called()
    assert world.request.status != "approved"


def test_the_finalize_path_does_not_complete_the_grant_when_the_cap_read_fails(lease_table):
    from src.core.approvals import finalize_approval

    world = _World(lease_table, status="granted", stamp="A")
    world.request.grant_started_at = datetime.now(UTC).isoformat()
    world.lease("A")
    with ExitStack() as stack:
        mocks = world.patches(stack)
        stack.enter_context(
            patch(
                "src.core.approvals.lease_end_for_grant",
                side_effect=Transient("down", reason_code="sandbox_gate_unavailable"),
            )
        )
        finalize_approval(world.request, "U_ADMIN", world.client, world.presenter)

    assert world.request.status == "granted"  # recovered to retryable, never "approved"
    assert world.schedules == []
    mocks["requester_result"].assert_not_called()


def test_the_finalize_path_revokes_a_grant_it_cannot_cap_because_the_lease_changed(lease_table):
    """A definite refusal (stamped for A, B holds the account): the live access is pulled back, not left uncapped."""
    from src.core.approvals import finalize_approval

    world = _World(lease_table, status="granted", stamp="A")
    world.request.grant_started_at = datetime.now(UTC).isoformat()
    world.lease("B")
    with ExitStack() as stack:
        mocks = world.patches(stack)
        finalize_approval(world.request, "U_ADMIN", world.client, world.presenter)

    world.provider.revoke_role.assert_called_once()
    assert world.request.status == "revoked"
    assert world.schedules == []
    approved_dms = [c for c in mocks["requester_result"].call_args_list if c.kwargs.get("status") == "approved"]
    assert approved_dms == []


def test_the_finalize_path_caps_its_schedule_at_the_lease_end(lease_table):
    from src.core.approvals import finalize_approval

    world = _World(lease_table, status="granted", stamp="A")
    world.request.grant_started_at = datetime.now(UTC).isoformat()
    end = world.lease("A", ends_in=timedelta(hours=2))
    with ExitStack() as stack:
        world.patches(stack)
        finalize_approval(world.request, "U_ADMIN", world.client, world.presenter)

    assert world.schedules[0]["execute_at"] <= end


@pytest.mark.parametrize(
    ("stamp", "current", "revoked"),
    [("A", "A", False), ("A", "B", True), (None, "A", True), (None, None, False)],
    ids=["same_lease", "other_lease_even_though_active", "unstamped_then_pooled", "ordinary_account"],
)
def test_post_assign_recheck_compares_the_lease_id_not_just_open(stamp, current, revoked):
    from src.core import approvals

    request = AccessRequest(
        request_id="req-1",
        user_email="u@example.com",
        slack_user_id="U1",
        account_id=ACCOUNT,
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        status="approved",
        created_at="2026-10-25T00:00:00+00:00",
        sandbox_lease_id=stamp,
    )
    with (
        patch("src.core.approvals.require_sandbox_access_allowed", return_value=current),
        patch("src.core.approvals.core_grants.revoke_now") as revoke,
        patch("src.core.approvals.refresh_and_render"),
    ):
        result = approvals._revoke_if_sandbox_closed(request, "U_ADMIN", MagicMock(), _Presenter())

    assert result is revoked
    assert revoke.called is revoked


def test_provider_ids_persisted_before_assign(lease_table):
    """Convergence matches assignments by these ids, so they are durable before the assignment exists."""
    world = _World(lease_table)
    world.lease("A")
    order = []

    class _Provider:
        def has_direct_assignment(self, **_kwargs):
            return False

        def prepare_role_assignment(self, *_a):
            return {"success": True, "provider_principal_id": "pr-1", "provider_permission_id": "ps-1"}

        def assign_role(self, *_a, **kwargs):
            order.append(("assign", kwargs))
            return {"success": True}

    world.provider = _Provider()
    with ExitStack() as stack:
        mocks = world.patches(stack)
        stack.enter_context(patch("src.core.approvals.get_provider", return_value=world.provider))
        mocks["persist"].side_effect = lambda *a, **k: order.append(("persist", k)) or True
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    kinds = [kind for kind, _ in order]
    assert kinds.index("persist") < kinds.index("assign")
    persisted = dict(order)["persist"]
    assert persisted["provider_principal_id"] == "pr-1"
    assert persisted["provider_permission_id"] == "ps-1"


def test_approve_for_actor_raises_for_a_request_bound_to_another_lease(lease_table):
    """The headless wrapper must raise, not answer 200/pending through a silent presenter."""
    from src.core.approvals import approve_for_actor
    from src.core.errors import PolicyViolation

    world = _World(lease_table, stamp="OLD")
    world.lease("A")
    with ExitStack() as stack:
        world.patches(stack)
        claim = stack.enter_context(patch("src.core.approvals.claim_request_processing"))
        stack.enter_context(patch("src.core.approvals.require_provider_enabled"))
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            approve_for_actor(request_id="req-1", approver_id="U_ADMIN", client=world.client)

    claim.assert_not_called()
    world.provider.assign_role.assert_not_called()
    assert world.request.status == "pending"
    assert world.request.sandbox_lease_id == "OLD"


def test_approve_for_actor_lets_a_request_bound_to_the_current_lease_through(lease_table):
    from src.core.approvals import approve_for_actor

    world = _World(lease_table, stamp="A")
    world.lease("A")
    with ExitStack() as stack:
        world.patches(stack)
        stack.enter_context(patch("src.core.approvals.require_provider_enabled"))
        result = approve_for_actor(request_id="req-1", approver_id="U_ADMIN", client=world.client)

    assert result.status == "approved"


# --- C1: a reclaimed `processing` grant that reuses an existing schedule is capped too ------------

REUSED_ARN = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-1"


def _reclaimed_world(table, *, reused_hours=11.5, time_limited=True):
    """A `processing` request whose first attempt persisted an UNCAPPED schedule before dying."""
    world = _World(table, status="processing")
    started = datetime.now(UTC) - timedelta(minutes=30)
    world.request.grant_started_at = started.isoformat()
    world.request.granted_at = started.isoformat()
    world.request.scheduler_arn = REUSED_ARN
    world.request.scheduler_name = "revoke-req-1"
    world.request.expires_at = (datetime.now(UTC) + timedelta(hours=reused_hours)).isoformat()
    world.live_schedule_expiry = datetime.fromisoformat(world.request.expires_at)
    if not time_limited:
        world.account["available_roles"] = [{"name": "ReadOnly", "time_limited": False}]
    return world


def test_reclaim_reusing_a_schedule_later_than_the_lease_end_updates_it_in_place_capped(lease_table):
    world = _reclaimed_world(lease_table)
    old_expiry = world.request.expires_at
    end = world.lease("A", ends_in=timedelta(hours=2))
    with ExitStack() as stack:
        mocks = world.approve(stack)

    assert world.request.status == "approved"
    assert world.request.sandbox_lease_id == "A"
    assert datetime.fromisoformat(world.request.expires_at) <= end
    assert world.request.expires_at != old_expiry
    # one UPDATE of the same schedule: there is never a moment without one (no cancel, no create)
    assert [kind for kind, _ in world.events] == ["update"]
    assert world.schedules[0]["execute_at"] <= end
    # the new expiry is made durable before the assignment
    persisted = mocks["persist"].call_args.kwargs
    assert persisted["expires_at"] == world.request.expires_at
    world.provider.assign_role.assert_called_once()


def test_reclaim_reusing_a_schedule_earlier_than_the_lease_end_keeps_it(lease_table):
    world = _reclaimed_world(lease_table, reused_hours=1)
    kept = world.request.expires_at
    world.lease("A", ends_in=timedelta(hours=2))
    with ExitStack() as stack:
        world.approve(stack)

    assert world.events == []
    assert world.request.expires_at == kept
    assert world.request.status == "approved"
    world.provider.assign_role.assert_called_once()


def test_reclaim_update_failure_leaves_the_old_schedule_in_place_and_alerts_ops_once(lease_table):
    """No window without a schedule: a failed update changes nothing, and ops are told the access is not capped."""
    world = _reclaimed_world(lease_table)
    old_expiry = world.request.expires_at
    world.lease("A", ends_in=timedelta(hours=2))
    world.fail_next_update = True
    with ExitStack() as stack:
        mocks = world.approve(stack)

    assert world.events == []  # no cancel was ever issued
    assert world.request.scheduler_arn == REUSED_ARN and world.request.expires_at == old_expiry  # no dangling ARN
    world.provider.assign_role.assert_not_called()
    assert world.request.status == "processing"
    mocks["ops_alert"].assert_called_once()
    assert mocks["ops_alert"].call_args.kwargs["reason"] == "sandbox_check_incomplete"
    detail = mocks["ops_alert"].call_args.kwargs["detail"]
    assert "req-1" in detail and "NOT" in detail

    with ExitStack() as stack:  # the next reclaim repairs it
        world.approve(stack)
    assert [kind for kind, _ in world.events] == ["update"]
    assert world.request.status == "approved"


def test_reclaim_crash_after_the_update_before_the_row_write_is_reconciled_by_the_next_reclaim(lease_table):
    world = _reclaimed_world(lease_table)
    stale = world.request.expires_at
    end = world.lease("A", ends_in=timedelta(hours=2))
    with ExitStack() as stack:
        mocks = world.patches(stack)
        mocks["persist"].return_value = False  # the row write is lost
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    assert [kind for kind, _ in world.events] == ["update"]
    assert world.live_schedule_expiry <= end  # the schedule IS capped
    assert world.request.expires_at == stale  # the row still carries the stale, later expiry
    world.provider.assign_role.assert_not_called()
    mocks["ops_alert"].assert_called_once()
    assert mocks["ops_alert"].call_args.kwargs["reason"] == "sandbox_check_incomplete"

    with ExitStack() as stack:
        world.approve(stack)
    assert [kind for kind, _ in world.events] == ["update", "update"]  # idempotent
    assert world.request.status == "approved"
    assert datetime.fromisoformat(world.request.expires_at) <= end


def test_a_schedule_exists_at_every_moment_of_the_recap_including_the_assign(lease_table):
    """The old flow cancelled first, so the scheduler briefly held nothing. The assign must never see that."""
    world = _reclaimed_world(lease_table)
    end = world.lease("A", ends_in=timedelta(hours=2))
    seen_at_assign = []
    world.provider.assign_role.side_effect = lambda *a, **k: (
        seen_at_assign.append(world.live_schedule_expiry) or {"success": True}
    )
    with ExitStack() as stack:
        world.approve(stack)

    assert len(seen_at_assign) == 1
    assert seen_at_assign[0] is not None and seen_at_assign[0] <= end


def test_a_failed_update_never_leaves_the_scheduler_empty(lease_table):
    world = _reclaimed_world(lease_table)
    original = world.live_schedule_expiry
    world.lease("A", ends_in=timedelta(hours=2))
    world.fail_next_update = True
    with ExitStack() as stack:
        world.approve(stack)

    assert world.live_schedule_expiry == original


def test_reclaim_cap_read_error_never_keeps_the_uncapped_schedule(lease_table):
    world = _reclaimed_world(lease_table)
    world.lease("A")
    with ExitStack() as stack:
        mocks = world.patches(stack)
        stack.enter_context(
            patch(
                "src.core.approvals.lease_end_for_grant",
                side_effect=Transient("down", reason_code="sandbox_gate_unavailable"),
            )
        )
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    world.provider.assign_role.assert_not_called()
    assert world.events == []
    assert world.request.status != "approved"
    mocks["ops_alert"].assert_called_once()
    assert mocks["ops_alert"].call_args.kwargs["reason"] == "sandbox_check_incomplete"
    assert "req-1" in mocks["ops_alert"].call_args.kwargs["detail"]


def test_reclaim_on_a_non_pool_account_is_unchanged(lease_table):
    world = _reclaimed_world(lease_table)
    world.account.pop("sandbox_pool")
    kept = world.request.expires_at
    with ExitStack() as stack:
        world.approve(stack)

    assert world.events == []
    assert world.stamp_calls == []
    assert world.request.expires_at == kept
    assert world.request.status == "approved"


def test_reclaim_with_a_permanent_role_on_a_leased_account_is_refused_before_the_assign(lease_table):
    world = _reclaimed_world(lease_table, time_limited=False)
    world.request.scheduler_arn = world.request.scheduler_name = world.request.expires_at = None
    world.lease("A")
    with ExitStack() as stack:
        world.approve(stack)

    world.provider.assign_role.assert_not_called()
    assert world.request.status != "approved"


def test_reclaim_schedule_persist_failure_assigns_nothing(lease_table):
    world = _reclaimed_world(lease_table)
    world.lease("A", ends_in=timedelta(hours=2))
    with ExitStack() as stack:
        mocks = world.patches(stack)
        mocks["persist"].return_value = False
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    world.provider.assign_role.assert_not_called()
    assert world.request.status != "approved"


# --- M7: a grant that could not be capped AND could not be revoked is not left `approved` ----------


@pytest.mark.parametrize("revoke_failure", ["declined", "raises"])
def test_finalize_that_cannot_cap_or_revoke_leaves_the_row_for_convergence_with_one_alert(lease_table, revoke_failure):
    from src.core.approvals import finalize_approval

    world = _World(lease_table, status="granted", stamp="A")
    world.request.grant_started_at = datetime.now(UTC).isoformat()
    world.lease("B")  # the request is bound to A, B holds the account: cannot be capped
    if revoke_failure == "declined":
        world.provider.revoke_role.return_value = {"success": False}
    else:
        world.provider.revoke_role.side_effect = RuntimeError("provider down")
    with ExitStack() as stack:
        mocks = world.patches(stack)
        finalize_approval(world.request, "U_ADMIN", world.client, world.presenter)

    world.provider.revoke_role.assert_called_once()
    assert world.request.status == "granted"  # not `approved`: convergence retires `granted` rows
    mocks["requester_result"].assert_not_called()
    mocks["ops_alert"].assert_called_once()
    assert mocks["ops_alert"].call_args.kwargs["reason"] == "sandbox_check_incomplete"
    detail = mocks["ops_alert"].call_args.kwargs["detail"]
    assert "req-1" in detail and ACCOUNT in detail
    assert world.presenter.notify_actor_calls  # the approver is told it needs manual review


def test_approve_for_actor_raises_for_a_stamped_request_on_an_account_that_is_no_longer_leased(lease_table):
    from src.core.approvals import approve_for_actor
    from src.core.errors import PolicyViolation

    world = _World(lease_table, stamp="A")
    world.account.pop("sandbox_pool")  # left the pool: the gate returns no lease id
    with ExitStack() as stack:
        world.patches(stack)
        claim = stack.enter_context(patch("src.core.approvals.claim_request_processing"))
        stack.enter_context(patch("src.core.approvals.require_provider_enabled"))
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            approve_for_actor(request_id="req-1", approver_id="U_ADMIN", client=world.client)

    claim.assert_not_called()
    world.provider.assign_role.assert_not_called()


def test_a_refused_grant_whose_pre_grant_schedule_is_already_gone_still_fails_cleanly_through_the_real_cancel(
    lease_table,
):
    """The reclaim/refusal path cancels a pre-grant schedule that may already be absent (it fired, or an
    update fell back). The REAL cancel helper treats ResourceNotFound as a no-op; a mocked cancel would not
    catch a regression there, so this runs the real one through the approve path."""
    from botocore.exceptions import ClientError

    from src.services.scheduler import cancel_revocation_schedule

    world = _World(lease_table)
    world.lease("A")
    scheduler = MagicMock()
    scheduler.delete_schedule.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "gone"}}, "DeleteSchedule"
    )

    def swap_after_the_schedule(*_a, **_k):
        world.lease("B")  # the lease changes after the schedule was made: execute_assign_role refuses
        return True

    with ExitStack() as stack:
        mocks = world.patches(stack)
        mocks["persist"].side_effect = swap_after_the_schedule
        stack.enter_context(
            patch("src.core.approvals.cancel_revocation_schedule", side_effect=cancel_revocation_schedule)
        )
        stack.enter_context(patch("src.services.scheduler.boto3")).client.return_value = scheduler
        transition = stack.enter_context(patch("src.core.approvals.transition_processing_request", return_value=True))
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    scheduler.delete_schedule.assert_called_once()
    world.provider.assign_role.assert_not_called()
    assert transition.call_args.kwargs["status"] == "failed"
    assert transition.call_args.kwargs.get("clear_schedule") is True


def test_reclaim_whose_reused_schedule_already_fired_is_recreated_capped_by_the_real_update(lease_table):
    """The real `update_revocation_schedule` through the reclaim path: UpdateSchedule says the schedule is gone,
    so it falls back to a create, still capped at the lease end."""
    from botocore.exceptions import ClientError

    from src.services.scheduler import create_revocation_schedule, update_revocation_schedule

    world = _reclaimed_world(lease_table)
    end = world.lease("A", ends_in=timedelta(hours=2))
    scheduler = MagicMock()
    scheduler.update_schedule.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "gone"}}, "UpdateSchedule"
    )
    scheduler.create_schedule.return_value = {"ScheduleArn": REUSED_ARN}
    with ExitStack() as stack:
        mocks = world.patches(stack)
        stack.enter_context(
            patch("src.services.revocation.update_revocation_schedule", side_effect=update_revocation_schedule)
        )
        stack.enter_context(
            patch("src.services.revocation.create_revocation_schedule", side_effect=create_revocation_schedule)
        )
        stack.enter_context(patch("src.services.scheduler.boto3")).client.return_value = scheduler
        from src.core.approvals import approve

        approve(request_id="req-1", approver_id="U_ADMIN", client=world.client, presenter=world.presenter)

    scheduler.update_schedule.assert_called_once()
    scheduler.create_schedule.assert_called_once()
    assert datetime.fromisoformat(world.request.expires_at) <= end + timedelta(seconds=1)
    assert world.request.status == "approved"
    mocks["ops_alert"].assert_not_called()
