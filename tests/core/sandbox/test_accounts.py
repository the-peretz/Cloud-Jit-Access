"""``converge_account``: the only code that makes a pool account's Identity Center state match its lease
(Plan 2 Task 5b, spec R3/R4, F2, G3, H2).

Runs on moto (access requests, accounts, lease table) with a fake Identity Center that really adds and removes
assignments and can crash right after its n-th side effect. A simulated crash is a ``BaseException``: nothing in
the code under test may swallow it, exactly like a dead process.
"""

from datetime import UTC, datetime, timedelta

from unittest.mock import patch

import boto3
import pytest

from src.core.sandbox import accounts, retire
from src.services import dynamo
from tests.core.sandbox.pool_world import (
    ADMIN_GROUP,
    DOORWAY_GROUP,
    KEEP_ADMIN,
    OTHER_PERMISSION_SET,
    PERMISSION_SET,
    POOL_ACCOUNT,
    PRINCIPAL,
    Crash,
    assignment,
    converge_world,
)

KEEP_GROUPS = {("GROUP", "g-admin", KEEP_ADMIN), ("GROUP", "g-door", "arn:aws:sso:::permissionSet/ssoins-1/ps-d00a1")}
OTHER_POOL_PS = "arn:aws:sso:::permissionSet/ssoins-1/ps-0a0b1"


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
    with converge_world(monkeypatch, queue_enabled=True) as built:
        yield built


def _seed(world, *extra, account_id=POOL_ACCOUNT):
    """The ISB keep-list groups plus ``extra`` are what Identity Center holds on the account."""
    world.provider.assignments[account_id] = [dict(ADMIN_GROUP), dict(DOORWAY_GROUP), *[dict(a) for a in extra]]


def _scheduled(request_id: str) -> dict:
    """The schedule fields a granted row carries: ``expired`` is a schedule-fenced write, so it needs them."""
    name = f"revoke-{request_id}"
    return {"scheduler_name": name, "scheduler_arn": f"arn:aws:scheduler:us-east-1:1:schedule/g/{name}"}


def _converge(world, **kwargs):
    return accounts.converge_account(POOL_ACCOUNT, client=world.client, **kwargs)


def _roles(account_id=POOL_ACCOUNT):
    return dynamo.get_account(account_id, consistent=True).get("available_roles")


def _set_roles(roles, account_id=POOL_ACCOUNT):
    boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").update_item(
        Key={"account_id": account_id},
        UpdateExpression="SET available_roles = :r",
        ExpressionAttributeValues={":r": roles},
    )


# --- open mode: what stays, what goes ------------------------------------------------------------


def test_open_mode_never_deletes_user_pool_role_assignments(world):
    """A pool-role USER assignment a live row of the current lease justifies is never touched, settled or in flight."""
    world.lease("L1")
    world.row("settled", status="approved", principal="u-settled", permission_id=PERMISSION_SET)
    world.row(
        "flight",
        status="processing",
        principal="u-flight",
        permission_id=OTHER_PERMISSION_SET,
        expires_in=None,
        grant_started_ago=timedelta(minutes=5),
        processing_attempt_id="a1",
    )
    group_on_pool_role = assignment("g-stray", PERMISSION_SET, "GROUP")
    user_on_foreign_set = assignment("u-foreign", OTHER_POOL_PS, "USER")
    _seed(
        world,
        assignment("u-settled", PERMISSION_SET),
        assignment("u-flight", OTHER_PERMISSION_SET),
        group_on_pool_role,
        user_on_foreign_set,
    )

    result = _converge(world)

    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS | {
        ("USER", "u-settled", PERMISSION_SET),
        ("USER", "u-flight", OTHER_PERMISSION_SET),
    }
    assert result["mode"] == "enforce"
    assert (result["stray_found"], result["stray_deleted"], result["clean"]) == (2, 2, True)
    assert world.stored("settled").status == "approved" and world.stored("flight").status == "processing"


def test_open_mode_deletes_a_pool_role_user_assignment_left_over_from_an_earlier_lease(world):
    """F2: only an assignment a current-lease row justifies is protected; a leftover is stray."""
    world.lease("L2")
    world.row("ended-a", status="expired", lease_id="L1", principal="u-old", expires_in=-timedelta(hours=1))
    _seed(world, assignment("u-old", PERMISSION_SET))

    result = _converge(world)

    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS
    assert (result["stray_found"], result["stray_deleted"], result["clean"]) == (1, 1, True)


def test_open_mode_sets_the_pool_roles_and_keeps_the_stash(world):
    world.lease("L1")
    _seed(world)
    boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").update_item(
        Key={"account_id": POOL_ACCOUNT},
        UpdateExpression="SET available_roles = :empty, available_roles_stash = :stash",
        ExpressionAttributeValues={":empty": [], ":stash": [{"name": "Legacy"}]},
    )

    result = _converge(world)

    assert [r["name"] for r in _roles()] == ["DevAdminAccess", "ReadOnlyAccess"]
    assert dynamo.get_account(POOL_ACCOUNT, consistent=True)["available_roles_stash"] == [{"name": "Legacy"}]
    assert result["roles_changed"] is True
    assert _converge(world)["roles_changed"] is False


# --- closed mode ---------------------------------------------------------------------------------


@pytest.mark.parametrize("lease_status", ["frozen", "activating", "ended", None])
def test_closed_mode_deletes_everything_but_keep_list(world, lease_status):
    if lease_status is not None:
        world.lease("L1", status=lease_status)
    world.row("r-1", status="approved", principal="u-1", permission_id=PERMISSION_SET)
    world.row("r-2", status="granted", principal="u-2", permission_id=OTHER_PERMISSION_SET)
    _seed(
        world,
        assignment("u-1", PERMISSION_SET),
        assignment("u-2", OTHER_PERMISSION_SET),
        assignment("u-9", PERMISSION_SET),
        assignment("g-9", OTHER_PERMISSION_SET, "GROUP"),
    )
    _set_roles([{"name": "DevAdminAccess"}])

    result = _converge(world)

    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS
    assert world.stored("r-1").status == "revoked" and world.stored("r-2").status == "revoked"
    assert len(world.dms()) == 2  # the revoke sends each grantee one DM
    assert _roles() == []
    assert result == {
        "mode": "enforce",
        "clean": True,
        "grants_revoked": 2,
        "stray_found": 2,
        "stray_deleted": 2,
        "roles_changed": True,
    }
    assert [row["details"]["revoked"] for row in world.audit_rows("sandbox.grants_swept")] == [2]


def test_closed_mode_pass_really_calls_the_provider(world):
    """P8: a closed pass is not an enqueue. It lists, deletes, waits and re-lists at the provider itself."""
    world.lease("L1", status="frozen")
    _seed(world, assignment("u-9", PERMISSION_SET))

    _converge(world)

    assert world.provider.list_calls == [POOL_ACCOUNT, POOL_ACCOUNT]  # before and after the deletes
    assert world.provider.deleted == [(POOL_ACCOUNT, PERMISSION_SET, "USER", "u-9")]
    assert world.provider.waited == ["del-1"]
    assert world.sqs.sent == []


@pytest.mark.parametrize("crash_at", [1, 2, 3, 4])
def test_frozen_account_never_retains_bot_grants_after_crash(monkeypatch, crash_at):
    """The frozen lease row is written directly; the process dies after each provider side effect; a re-run finishes."""
    with converge_world(monkeypatch, queue_enabled=True) as world:
        world.lease("L1", status="frozen")
        world.row("r-1", status="approved", principal="u-1", permission_id=PERMISSION_SET)
        world.row("r-2", status="granted", principal="u-2", permission_id=OTHER_PERMISSION_SET)
        _seed(
            world,
            assignment("u-1", PERMISSION_SET),
            assignment("u-2", OTHER_PERMISSION_SET),
            assignment("u-9", PERMISSION_SET),
            assignment("g-9", OTHER_PERMISSION_SET, "GROUP"),
        )
        world.provider.crash_after = crash_at

        with pytest.raises(Crash):
            _converge(world)
        world.provider.crash_after = None
        result = _converge(world)

        assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS
        assert world.stored("r-1").status == "revoked" and world.stored("r-2").status == "revoked"
        assert result["clean"] is True


def test_grant_on_lease_ending_inside_schedule_floor_is_closed_by_convergence(world):
    """A grant on a lease that ends less than the scheduler's 60 s floor from now. The REAL clamp caps the
    deadline at the lease end, the REAL schedule definition then lifts it to the floor, so the grant's own revoke
    fires AFTER the lease ended: only the closed account removes the access in that window."""
    from src.models.request import AccessRequest
    from src.services import revocation, scheduler

    now = datetime.now(UTC)
    lease_end = now + timedelta(seconds=30)
    assert lease_end < now + timedelta(seconds=scheduler.MIN_SCHEDULE_DELAY_SECONDS)
    request = AccessRequest.create(
        user_email="alice@example.com",
        slack_user_id="U-ALICE",
        account_id=POOL_ACCOUNT,
        cloud_provider="aws",
        permission="DevAdminAccess",
        justification="sandbox work",
        request_id="late",
    )
    request.grant_started_at = now.isoformat()
    clamped = revocation._revocation_deadline(request, 4, lease_end_cap=lease_end)
    assert clamped == lease_end  # the cap wins over now + 4 h
    _, payload, fire_at = scheduler._revocation_schedule_definition(
        "late", POOL_ACCOUNT, request.user_email, "DevAdminAccess", "aws", 4, "arn:l", "arn:r", clamped, None, None
    )
    assert fire_at > lease_end  # the floor lifts it past the lease end

    world.lease("L1", expires_in=lease_end - world.now)
    world.row(
        "late",
        status="approved",
        principal="u-1",
        expires_in=fire_at - world.now,
        scheduler_name="revoke-late",
        scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/g/revoke-late",
    )
    _seed(world, assignment("u-1", PERMISSION_SET))

    # Just after the lease end and before the schedule's (floored) fire time.
    result = accounts.converge_account(POOL_ACCOUNT, client=world.client, now=lease_end + timedelta(seconds=1))

    assert lease_end + timedelta(seconds=1) < fire_at
    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS
    assert world.stored("late").status == "revoked"
    assert result["clean"] is True and result["grants_revoked"] == 1


# --- report mode and the enforcement switch ----------------------------------------------------------


def test_report_mode_deletes_nothing_but_still_revokes_bot_grants_and_alerts(world):
    world.config["sandbox_idle_check_mode"] = "report"
    world.lease("L1", status="frozen")
    world.row("r-1", status="approved", principal="u-1")
    _seed(world, assignment("u-1", PERMISSION_SET), assignment("u-9", OTHER_PERMISSION_SET))

    result = _converge(world)

    assert world.provider.deleted == []
    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS | {("USER", "u-9", OTHER_PERMISSION_SET)}
    assert world.stored("r-1").status == "revoked"
    assert (result["mode"], result["clean"], result["stray_found"], result["stray_deleted"]) == ("report", False, 1, 0)
    assert [reason for reason, _ in world.alerts()] == ["sandbox_stray_assignment"]


def test_enforce_argument_overrides_the_configured_mode(world):
    world.config["sandbox_idle_check_mode"] = "report"
    world.lease("L1", status="activating")
    _seed(world, assignment("u-9", PERMISSION_SET))

    forced = _converge(world, enforce=True)

    assert forced["mode"] == "enforce" and forced["clean"] is True
    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS

    world.config["sandbox_idle_check_mode"] = "enforce"
    _seed(world, assignment("u-9", PERMISSION_SET))
    held = _converge(world, enforce=False)
    assert held["mode"] == "report" and held["clean"] is False


@pytest.mark.parametrize("configured", [None, [], ["ISB-AdminAccess"]])
def test_an_empty_or_malformed_keep_list_refuses_deletion(world, configured):
    world.config["sandbox_keep_permission_set_arns"] = configured
    world.lease("L1", status="frozen")
    _seed(world, assignment("u-9", PERMISSION_SET))

    result = _converge(world, enforce=True)

    assert world.provider.deleted == []
    assert result["mode"] == "report" and result["clean"] is False
    # One alert per PASS comes from the dispatcher; one per account message would be noise (M-9).
    assert "sandbox_check_incomplete" not in [reason for reason, _ in world.alerts()]


def test_an_account_that_cannot_be_confirmed_as_pool_gets_no_destructive_call(world):
    world.provider.tagged = set()  # no pool tag, and the OU listing has no members
    world.lease("L1", status="frozen")
    world.row("r-1", status="approved")
    _seed(world, assignment("u-9", PERMISSION_SET))

    result = _converge(world)

    assert world.provider.deleted == [] and world.provider.revokes == []
    assert world.stored("r-1").status == "approved"
    assert result["clean"] is False
    assert [reason for reason, _ in world.alerts()] == ["sandbox_check_incomplete"]


# --- rows of an older lease and recovery (G3, H2, F2) ---------------------------------------------------


def test_an_old_lease_row_is_retired_through_retire_request_and_a_fresh_in_flight_one_is_left(world):
    world.lease("L2")
    world.row("old-settled", status="approved", lease_id="L1", principal="u-old", permission_id=PERMISSION_SET)
    world.row(
        "old-flight",
        status="processing",
        lease_id="L1",
        principal="u-fly",
        permission_id=OTHER_PERMISSION_SET,
        expires_in=None,
        processing_attempt_id="a1",
    )
    _seed(world, assignment("u-old", PERMISSION_SET), assignment("u-fly", OTHER_PERMISSION_SET))

    _converge(world)

    assert world.stored("old-settled").status == "revoked"
    assert [call[3]["provider_principal_id"] for call in world.provider.revokes] == ["u-old"]
    # Still being granted: left until it settles. Its pair is not owned, so it is stray but the row is not closed.
    assert world.stored("old-flight").status == "processing"


def test_same_pair_old_row_is_retired_locally_and_the_current_row_keeps_the_assignment(world):
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", expires_in=timedelta(hours=1))
    world.row("req-b", status="approved", lease_id="L2", expires_in=timedelta(hours=4))
    _seed(world, assignment(PRINCIPAL, PERMISSION_SET))

    result = _converge(world)

    assert world.provider.revokes == [] and world.provider.deleted == []
    assert world.stored("req-a").status == "revoked" and world.stored("req-b").status == "approved"
    assert ("USER", PRINCIPAL, PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
    assert result["clean"] is True


def test_crash_between_provider_delete_and_row_write_recovers_and_recreates_b(world):
    """A delayed retire of A (lease L1) deleted the pair B (lease L2) owns; the process died before A's row write."""
    world.lease("L1")
    world.row("req-a", status="approved", lease_id="L1", expires_in=timedelta(hours=1))
    _seed(world, assignment(PRINCIPAL, PERMISSION_SET))
    world.provider.crash_after = 1
    with pytest.raises(Crash):
        retire.retire_request("req-a", client=world.client)  # the delete happens: B was not visible to it yet
    world.provider.crash_after = None
    assert ("USER", PRINCIPAL, PERMISSION_SET) not in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("req-a").status == "approved"
    world.lease("L2")  # the account's current lease is now L2 and B holds the pair
    b = world.row(
        "req-b",
        status="approved",
        lease_id="L2",
        expires_in=timedelta(hours=4),
        scheduler_name="revoke-req-b",
        scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-b",
    )
    world.provider.revokes.clear()

    result = _converge(world)

    assert world.provider.revokes == []  # A is retired locally: B owns the pair
    assert world.stored("req-a").status == "revoked"
    assert world.provider.assigned == [(b.user_email, POOL_ACCOUNT, "DevAdminAccess", PRINCIPAL, PERMISSION_SET)]
    assert ("USER", PRINCIPAL, PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
    stored = world.stored("req-b")
    assert (stored.status, stored.expires_at, stored.scheduler_name, stored.scheduler_arn) == (
        "approved",
        b.expires_at,
        "revoke-req-b",
        "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-b",
    )
    assert result["clean"] is True
    assert [row["details"]["recreated"] for row in world.audit_rows("sandbox.grants_swept")] == [1]


def test_provider_delete_then_crash_before_row_update_expired_row_not_recreated(world):
    world.lease("L1")
    world.row("req-e", status="approved", lease_id="L1", expires_in=-timedelta(minutes=10), **_scheduled("req-e"))
    _seed(world, assignment(PRINCIPAL, PERMISSION_SET))
    world.provider.crash_after = 1
    with pytest.raises(Crash):
        retire.retire_request("req-e", client=world.client, final_status="expired")
    world.provider.crash_after = None
    assert world.stored("req-e").status == "approved"

    result = _converge(world)

    assert world.provider.assigned == []
    assert ("USER", PRINCIPAL, PERMISSION_SET) not in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("req-e").status == "expired"
    assert result["clean"] is True


def test_valid_unexpired_row_recovers_with_original_expiry_and_schedule(world):
    world.lease("L1")
    row = world.row(
        "req-v",
        status="granted",
        expires_in=timedelta(hours=3),
        scheduler_name="revoke-req-v",
        scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-v",
    )
    _seed(world)  # its assignment is missing

    _converge(world)

    assert world.provider.assigned == [(row.user_email, POOL_ACCOUNT, "DevAdminAccess", PRINCIPAL, PERMISSION_SET)]
    stored = world.stored("req-v")
    assert (stored.status, stored.expires_at, stored.scheduler_name, stored.scheduler_arn) == (
        "granted",
        row.expires_at,
        "revoke-req-v",
        "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-v",
    )


@pytest.mark.parametrize("assignment_present", [True, False])
def test_expired_row_with_active_lease_is_not_recreated_or_preserved(world, assignment_present):
    """The expiry message is delayed; convergence runs first and restores and preserves nothing."""
    world.lease("L1")
    world.row("req-x", status="approved", expires_in=-timedelta(minutes=10), **_scheduled("req-x"))
    _seed(world, *([assignment(PRINCIPAL, PERMISSION_SET)] if assignment_present else []))

    _converge(world)

    assert world.provider.assigned == []
    assert ("USER", PRINCIPAL, PERMISSION_SET) not in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("req-x").status == "expired"


def test_grant_crash_before_post_check_is_revoked_by_convergence_without_touching_b_grants(world):
    """F2: a grant that started under lease L1 reached the provider and the process died before its post-check.
    Under L2, convergence removes that grant and only that grant."""
    world.lease("L2")
    world.row("req-g", status="approved", lease_id="L1", principal="u-g", permission_id=OTHER_PERMISSION_SET)
    world.row("req-b", status="approved", lease_id="L2", principal="u-b", permission_id=PERMISSION_SET)
    _seed(world, assignment("u-g", OTHER_PERMISSION_SET), assignment("u-b", PERMISSION_SET))

    _converge(world)

    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS | {("USER", "u-b", PERMISSION_SET)}
    assert [call[3]["provider_principal_id"] for call in world.provider.revokes] == ["u-g"]
    assert world.stored("req-g").status == "revoked" and world.stored("req-b").status == "approved"


# --- stale in-flight rows (ledger hand-off, R5-5) ----------------------------------------------------


def _stale_processing(world, request_id="stale", minutes=31, **fields):
    world.row(
        request_id,
        status="processing",
        principal="u-s",
        permission_id=PERMISSION_SET,
        expires_in=None,
        grant_started_ago=timedelta(minutes=minutes),
        processing_attempt_id="attempt-1",
        **fields,
    )


def test_stale_processing_row_on_pool_account_loses_its_assignment_after_30_minutes(world):
    world.lease("L1")
    _stale_processing(world)
    _seed(world, assignment("u-s", PERMISSION_SET))

    result = _converge(world)

    assert ("USER", "u-s", PERMISSION_SET) not in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("stale").status == "failed"
    assert result["clean"] is True
    alerts = [(reason, detail) for reason, detail in world.alerts() if reason == "sandbox_check_incomplete"]
    assert len(alerts) == 1 and "stale" in alerts[0][1] and POOL_ACCOUNT in alerts[0][1]
    rows = world.audit_rows("sandbox.stale_processing_failed")
    assert len(rows) == 1 and rows[0]["request_id"] == "stale"
    assert rows[0]["details"]["error_code"] == "sandbox_stale_processing"

    again = _converge(world)  # the row is closed: it neither re-alerts nor stays stuck
    assert again["clean"] is True
    assert len([r for r, _ in world.alerts() if r == "sandbox_check_incomplete"]) == 1
    assert len(world.audit_rows("sandbox.stale_processing_failed")) == 1


def test_a_processing_row_inside_the_window_is_untouched(world):
    world.lease("L1")
    _stale_processing(world, minutes=29)
    _seed(world, assignment("u-s", PERMISSION_SET))

    result = _converge(world)

    assert ("USER", "u-s", PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("stale").status == "processing"
    assert world.alerts() == [] and world.audit_rows("sandbox.stale_processing_failed") == []
    assert result["clean"] is True


def test_a_stale_row_is_not_failed_while_its_assignment_is_still_live(world):
    """Report mode deletes nothing, so the row stays: no row is failed while its access is still live."""
    world.config["sandbox_idle_check_mode"] = "report"
    world.lease("L1")
    _stale_processing(world)
    _seed(world, assignment("u-s", PERMISSION_SET))

    _converge(world)

    assert world.stored("stale").status == "processing"
    assert world.audit_rows("sandbox.stale_processing_failed") == []


def test_a_stale_row_whose_pair_a_current_row_owns_keeps_the_assignment_and_is_failed(world):
    world.lease("L1")
    _stale_processing(world)
    world.row("owner", status="approved", principal="u-s", permission_id=PERMISSION_SET)
    _seed(world, assignment("u-s", PERMISSION_SET))

    _converge(world)

    assert ("USER", "u-s", PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("stale").status == "failed"


def test_a_stale_initializing_row_alerts_and_is_left_as_it_is(world):
    world.lease("L1")
    world.row(
        "init",
        status="initializing",
        principal="u-i",
        expires_in=None,
        grant_started_ago=timedelta(minutes=45),
    )
    _seed(world, assignment("u-i", PERMISSION_SET))

    _converge(world)

    assert world.stored("init").status == "initializing"
    assert any(reason == "sandbox_sweep_failed" and "init" in detail for reason, detail in world.alerts())


# --- more of the contract ----------------------------------------------------------------------------------


def test_an_old_lease_row_that_carries_a_marker_ends_with_the_attribution_it_was_marked_with(world):
    """A fired schedule marked the row ``expired``; convergence reaching it first must not rewrite that as a sweep."""
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", principal="u-a", **_scheduled("req-a"))
    world.set_marker("req-a", source="scheduler", final_status="expired", reason="expired", by="system")
    _seed(world, assignment("u-a", PERMISSION_SET))

    _converge(world)

    ended = world.stored("req-a")
    assert ended.status == "expired" and ended.retire_requested_at is None
    assert world.audit_rows("grant.expired") and not world.audit_rows("grant.revoked")


def test_an_in_flight_row_owns_its_pair_but_never_causes_a_recreate(world):
    """H2: a row still being granted is protected for 30 minutes, and its missing assignment is not recreated:
    the grant worker that is making it is the one that creates it."""
    world.lease("L1")
    world.row(
        "req-1",
        status="processing",
        expires_in=None,
        grant_started_ago=timedelta(minutes=5),
        processing_attempt_id="a1",
    )
    _seed(world)  # nothing assigned yet

    result = _converge(world)

    assert world.provider.assigned == []
    assert world.stored("req-1").status == "processing"
    assert result["clean"] is True


def test_a_marked_row_is_not_recreated(world):
    world.lease("L1")
    world.row("req-1", status="approved", **_scheduled("req-1"))
    world.set_marker("req-1")
    _seed(world)

    _converge(world)

    assert world.provider.assigned == []


def test_a_failed_recreate_is_alerted_and_the_account_is_not_clean(world):
    world.lease("L1")
    world.row("req-1", status="approved")
    _seed(world)
    world.provider.assign_role = lambda *args, **kwargs: {"success": False, "status": "failure"}

    result = _converge(world)

    assert result["clean"] is False
    assert [reason for reason, _ in world.alerts()] == ["sandbox_sweep_failed"]


def test_a_failing_row_retire_is_alerted_and_the_rest_of_the_pass_still_runs(world):
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", principal="u-a", permission_id=PERMISSION_SET)
    world.row("req-b", status="approved", lease_id="L1", principal="u-b", permission_id=OTHER_PERMISSION_SET)
    _seed(world, assignment("u-a", PERMISSION_SET), assignment("u-b", OTHER_PERMISSION_SET), assignment("u-9"))
    real = world.provider.revoke_role
    seen = []

    def revoke(email, account_id, permission, **kwargs):
        seen.append(kwargs["provider_principal_id"])
        if kwargs["provider_principal_id"] == "u-a":
            raise RuntimeError("provider down")
        return real(email, account_id, permission, **kwargs)

    world.provider.revoke_role = revoke

    result = _converge(world)

    assert sorted(seen) == ["u-a", "u-b"]
    assert world.stored("req-b").status == "revoked" and world.stored("req-a").status == "approved"
    assert result["clean"] is False
    assert any(reason == "sandbox_sweep_failed" and "req-a" in detail for reason, detail in world.alerts())
    assert world.provider.deleted  # the strays were still cleaned


def test_a_failed_stray_delete_is_alerted_and_the_account_is_not_clean(world):
    world.lease("L1", status="frozen")
    world.provider.delete_fails = {"u-9"}
    _seed(world, assignment("u-9", PERMISSION_SET))

    result = _converge(world)

    assert result["clean"] is False and result["stray_deleted"] == 0
    assert "sandbox_sweep_failed" in [reason for reason, _ in world.alerts()]


def test_a_stray_that_a_row_came_to_own_after_the_listing_is_not_deleted(world, monkeypatch):
    """Every row is re-read consistently before a delete: the index view is only a locator. Here the index still
    shows the row without the provider ids that were persisted before its assign."""
    from src.core.sandbox import ownership

    world.lease("L1")
    row = world.row("req-1", status="processing", expires_in=None, processing_attempt_id="a1")
    _seed(world, assignment(PRINCIPAL, PERMISSION_SET))
    stale_view = world.stored("req-1")
    stale_view.provider_principal_id = None
    stale_view.provider_permission_id = None
    monkeypatch.setattr(ownership, "pool_rows_for_account", lambda account_id: [stale_view])

    result = _converge(world)

    assert row.provider_principal_id == PRINCIPAL
    assert world.provider.deleted == []
    assert ("USER", PRINCIPAL, PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
    assert result["clean"] is True


def test_fail_stale_processing_row_is_fenced_on_the_attempt_and_the_status(world):
    world.lease("L1")
    _stale_processing(world)
    stale = world.stored("stale")
    world.set_status("stale", "approved")  # the grant completed first

    assert accounts.fail_stale_processing_row(stale, client=world.client) is False

    assert world.stored("stale").status == "approved"
    assert world.alerts() == [] and world.audit_rows("sandbox.stale_processing_failed") == []


def test_an_expired_settled_row_with_no_usable_expiry_is_retired_not_left_approved(world):
    world.lease("L1")
    world.row("req-1", status="approved", expires_in=None)
    _seed(world, assignment(PRINCIPAL, PERMISSION_SET))

    _converge(world)

    assert world.stored("req-1").status == "revoked"  # no schedule to fence an ``expired`` write on
    assert ("USER", PRINCIPAL, PERMISSION_SET) not in world.provider.pairs(POOL_ACCOUNT)


def test_a_stale_row_whose_assignment_survives_a_failed_delete_is_not_failed(world):
    """Enforce mode, the delete fails: the access is still live, so the row must stay as it is."""
    world.lease("L1")
    _stale_processing(world)
    world.provider.delete_fails = {"u-s"}
    _seed(world, assignment("u-s", PERMISSION_SET))

    result = _converge(world)

    assert world.stored("stale").status == "processing"
    assert world.audit_rows("sandbox.stale_processing_failed") == []
    assert result["clean"] is False


def test_report_mode_closes_no_stale_row_even_when_its_assignment_is_already_gone(world):
    world.config["sandbox_idle_check_mode"] = "report"
    world.lease("L1")
    _stale_processing(world)
    _seed(world)  # nothing assigned: the pair is absent

    _converge(world)

    assert world.stored("stale").status == "processing"
    assert any(reason == "sandbox_check_incomplete" and "stale" in detail for reason, detail in world.alerts())


def test_a_row_that_could_not_be_retired_is_not_recreated_either(world):
    """The old-lease row's retire fails (provider down) so the row stays settled; it owns nothing and its
    missing assignment is never restored."""
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", principal="u-a", permission_id=PERMISSION_SET)
    _seed(world)  # its assignment is missing
    world.provider.fail = RuntimeError("provider down")

    result = _converge(world)

    assert world.provider.assigned == []
    assert world.stored("req-a").status == "approved"
    assert result["clean"] is False


def test_a_marked_expiry_arriving_as_the_account_closes_ends_expired_not_revoked(world):
    """R5-13: Task 2 clamps a grant to the lease end, so a scheduled expiry racing the close is the normal case.
    The sweep must honour who asked and why (a fired schedule, an admin, SCIM), not rewrite it as its own revoke."""
    world.lease("L1", status="frozen")
    world.row("req-m", status="approved", principal="u-m", permission_id=PERMISSION_SET, **_scheduled("req-m"))
    world.row("req-p", status="approved", principal="u-p", permission_id=OTHER_PERMISSION_SET)
    world.set_marker("req-m", source="scheduler", final_status="expired", reason="expired", by="system")
    _seed(world, assignment("u-m", PERMISSION_SET), assignment("u-p", OTHER_PERMISSION_SET))

    result = _converge(world)

    marked, plain = world.stored("req-m"), world.stored("req-p")
    assert (marked.status, marked.retire_requested_at) == ("expired", None)
    assert plain.status == "revoked"  # an unmarked row is the sweep's own revoke
    assert [row["request_id"] for row in world.audit_rows("grant.expired")] == ["req-m"]
    assert [row["request_id"] for row in world.audit_rows("grant.revoked")] == ["req-p"]
    assert world.provider.pairs(POOL_ACCOUNT) == KEEP_GROUPS
    assert result["clean"] is True and result["grants_revoked"] == 2


@pytest.mark.parametrize(
    ("lease_status", "walks"),
    [("active", 1), ("frozen", 2)],  # frozen revokes the row, which refreshes the listing: one locate per listing
)
def test_converge_account_locates_the_accounts_rows_once_per_listing(world, monkeypatch, lease_status, walks):
    """M-4 / R5-26: the locator walks every SETTLED and IN_FLIGHT partition; a pass walks it once per assignment
    listing (the retire executors' own ownership checks are the only other walks)."""
    from src.core.sandbox import ownership

    world.lease("L1", status=lease_status)
    world.row("req-1", status="approved", principal="u-1")
    _seed(world, assignment("u-1", PERMISSION_SET))
    real = ownership.pool_rows_for_account
    calls = []
    monkeypatch.setattr(
        ownership, "pool_rows_for_account", lambda account_id: calls.append(account_id) or real(account_id)
    )
    if lease_status == "frozen":
        monkeypatch.setattr("src.core.sandbox.retire.pool_rows_for_account", lambda account_id: [])  # the revoke's own

    _converge(world)

    assert calls == [POOL_ACCOUNT] * walks


def test_the_listing_is_refreshed_when_rows_were_retired_before_the_strays_are_judged(world):
    """Rows are located once, right after the first listing; a retire in between changes what the provider holds,
    so the listing is taken again before anything is classified (no false stray for an assignment just revoked)."""
    world.config["sandbox_idle_check_mode"] = "report"
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", principal="u-a", permission_id=PERMISSION_SET)
    _seed(world, assignment("u-a", PERMISSION_SET))

    result = _converge(world)

    assert world.stored("req-a").status == "revoked"
    assert result["stray_found"] == 0 and result["clean"] is True
    assert world.alerts() == []


def test_the_stale_close_alert_says_the_assignment_was_removed_only_when_it_was(world):
    world.lease("L1")
    _stale_processing(world)
    _seed(world, assignment("u-s", PERMISSION_SET))

    _converge(world)

    [(_, removed)] = [a for a in world.alerts() if a[0] == "sandbox_check_incomplete"]
    assert "was removed" in removed and "left in place" not in removed


def test_the_stale_close_alert_says_the_assignment_was_kept_when_a_current_row_owns_it(world):
    world.lease("L1")
    _stale_processing(world)
    world.row("owner", status="approved", principal="u-s", permission_id=PERMISSION_SET)
    _seed(world, assignment("u-s", PERMISSION_SET))

    _converge(world)

    [(_, kept)] = [a for a in world.alerts() if a[0] == "sandbox_check_incomplete"]
    assert "left in place" in kept and "was removed" not in kept
    assert ("USER", "u-s", PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)


# --- stale-row alerts are deduplicated per row per hour (M-9) --------------------------------------------------------


def test_a_stale_initializing_rows_alert_is_sent_once_per_hour(world):
    world.lease("L1")
    world.row("init", status="initializing", principal="u-i", expires_in=None, grant_started_ago=timedelta(minutes=45))
    _seed(world, assignment("u-i", PERMISSION_SET))
    now = datetime.now(UTC)

    def stale_alerts():
        return [r for r, d in world.alerts() if r == "sandbox_sweep_failed" and "init" in d]

    accounts.converge_account(POOL_ACCOUNT, client=world.client, now=now)
    accounts.converge_account(POOL_ACCOUNT, client=world.client, now=now + timedelta(minutes=15))
    assert len(stale_alerts()) == 1

    accounts.converge_account(POOL_ACCOUNT, client=world.client, now=now + timedelta(minutes=61))
    assert len(stale_alerts()) == 2


def test_report_modes_stale_processing_alert_is_sent_once_per_hour(world):
    world.config["sandbox_idle_check_mode"] = "report"
    world.lease("L1")
    _stale_processing(world)
    _seed(world, assignment("u-s", PERMISSION_SET))
    now = datetime.now(UTC)

    def alerts():
        return [r for r, d in world.alerts() if r == "sandbox_check_incomplete" and "stale" in d]

    accounts.converge_account(POOL_ACCOUNT, client=world.client, now=now)
    accounts.converge_account(POOL_ACCOUNT, client=world.client, now=now + timedelta(minutes=15))
    assert len(alerts()) == 1
    accounts.converge_account(POOL_ACCOUNT, client=world.client, now=now + timedelta(minutes=61))
    assert len(alerts()) == 2


def test_a_dedup_claim_that_cannot_be_written_still_alerts(world):
    world.lease("L1")
    world.row("init", status="initializing", principal="u-i", expires_in=None, grant_started_ago=timedelta(minutes=45))
    _seed(world, assignment("u-i", PERMISSION_SET))

    with patch("src.core.sandbox.accounts.claim_row_alert", side_effect=RuntimeError("ddb down")):
        _converge(world)

    assert any(r == "sandbox_sweep_failed" and "init" in d for r, d in world.alerts())


def test_a_grant_made_during_the_retire_phase_keeps_its_assignment(world):
    """R5-26: the row is located BEFORE the retire phase, and a grant is not serialised into the account group. A
    grant approved while an old-lease row is being revoked has its row created after that first locate, yet its
    assignment is in the refreshed listing. The rows must be re-located whenever the listing is refreshed, or the
    new assignment looks stray and is deleted."""
    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", principal="u-a", permission_id=PERMISSION_SET)
    _seed(world, assignment("u-a", PERMISSION_SET))
    real_revoke = world.provider.revoke_role

    def revoke_while_a_grant_lands(email, account_id, permission, **kwargs):
        result = real_revoke(email, account_id, permission, **kwargs)
        # A different approver's grant completes now: its row and its assignment both appear.
        world.row("req-new", status="approved", lease_id="L2", principal="u-new", permission_id=OTHER_PERMISSION_SET)
        world.provider.assignments[POOL_ACCOUNT].append(assignment("u-new", OTHER_PERMISSION_SET))
        return result

    world.provider.revoke_role = revoke_while_a_grant_lands

    result = _converge(world)

    assert world.stored("req-a").status == "revoked"
    assert world.provider.deleted == []  # the new grant was never judged a stray
    assert ("USER", "u-new", OTHER_PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
    assert world.stored("req-new").status == "approved"
    assert result["stray_found"] == 0 and result["clean"] is True
    assert "sandbox_stray_assignment" not in [reason for reason, _ in world.alerts()]


def test_the_rows_are_located_after_the_refreshed_listing_not_before(world, monkeypatch):
    """R5-26's order (list, THEN locate): a grant that lands between the two is invisible to the listing, so its
    assignment is never judged. Locate-then-list would see the assignment with no candidate row and delete it."""
    from src.core.sandbox import ownership

    world.lease("L2")
    world.row("req-a", status="approved", lease_id="L1", principal="u-a", permission_id=PERMISSION_SET)
    _seed(world, assignment("u-a", PERMISSION_SET))
    real = ownership.pool_rows_for_account
    calls = []

    def locate_then_a_grant_lands(account_id):
        located = real(account_id)
        calls.append(account_id)
        if len(calls) == 2:  # the re-locate that follows the refreshed listing
            world.row(
                "req-new", status="approved", lease_id="L2", principal="u-new", permission_id=OTHER_PERMISSION_SET
            )
            world.provider.assignments[POOL_ACCOUNT].append(assignment("u-new", OTHER_PERMISSION_SET))
        return located

    monkeypatch.setattr(ownership, "pool_rows_for_account", locate_then_a_grant_lands)

    _converge(world)

    assert len(calls) == 2
    assert world.provider.deleted == []
    assert ("USER", "u-new", OTHER_PERMISSION_SET) in world.provider.pairs(POOL_ACCOUNT)
