"""Who owns a pool account's Identity Center assignment (Plan 2 Task 5a, spec G3/H2).

``owns_assignment`` is a pure rule: no read, no clock of its own. Every clause is parametrized off one owner
that satisfies all of them, so each case flips exactly one thing.
"""

from datetime import UTC, datetime, timedelta

import pytest

from src.core.sandbox import ownership
from src.models.request import AccessRequest

NOW = datetime(2026, 10, 25, 12, 0, 0, tzinfo=UTC)
ACCOUNT = "111122223333"


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def _lease(**overrides) -> dict:
    lease = {
        "lease_id": "L1",
        "account_id": ACCOUNT,
        "status": "active",
        "expires_at": _iso(NOW + timedelta(days=3)),
    }
    lease.update(overrides)
    return lease


def _row(**overrides) -> AccessRequest:
    request = AccessRequest.create(
        user_email="alice@example.com",
        slack_user_id="U1",
        account_id=ACCOUNT,
        cloud_provider="aws",
        permission="DevAdminAccess",
        justification="j",
        request_id="req-1",
    )
    request.status = "approved"
    request.sandbox_lease_id = "L1"
    request.provider_principal_id = "principal-1"
    request.provider_permission_id = "ps-1"
    request.expires_at = _iso(NOW + timedelta(hours=2))
    request.grant_started_at = _iso(NOW - timedelta(minutes=1))
    for name, value in overrides.items():
        setattr(request, name, value)
    return request


def test_the_status_sets_are_exactly_the_ones_5b_and_5c_rely_on():
    assert ownership.SETTLED == frozenset({"approved", "granted", "finalizing"})
    assert ownership.IN_FLIGHT == frozenset({"processing", "initializing", "grant_pending"})
    assert ownership.IN_FLIGHT_WINDOW == timedelta(minutes=30)
    assert ownership.SETTLED.isdisjoint(ownership.IN_FLIGHT)


@pytest.mark.parametrize("status", sorted(ownership.SETTLED))
def test_a_settled_row_with_a_future_deadline_owns_the_pair(status):
    assert ownership.owns_assignment(_row(status=status), _lease(), NOW) is True


@pytest.mark.parametrize("status", sorted(ownership.IN_FLIGHT))
def test_an_in_flight_row_started_recently_owns_the_pair(status):
    row = _row(status=status, expires_at=None, grant_started_at=_iso(NOW - timedelta(minutes=5)))

    assert ownership.owns_assignment(row, _lease(), NOW) is True


# (case id, row overrides, lease overrides, expected)
CASES = [
    # lease clauses
    ("no lease at all", {}, "NO_LEASE", False),
    ("lease frozen", {}, {"status": "frozen"}, False),
    ("lease ended", {}, {"status": "ended"}, False),
    ("lease activating", {}, {"status": "activating"}, False),
    ("lease status missing", {}, {"status": None}, False),
    ("lease expired", {}, {"expires_at": _iso(NOW - timedelta(seconds=1))}, False),
    ("lease expires exactly now", {}, {"expires_at": _iso(NOW)}, False),
    ("lease expiry missing", {}, {"expires_at": None}, False),
    ("lease expiry unparseable", {}, {"expires_at": "soon"}, False),
    ("lease expiry naive", {}, {"expires_at": "2026-10-28T12:00:00"}, False),
    ("lease for another account", {}, {"account_id": "999999999999"}, False),
    # row <-> lease binding
    ("row bound to another lease", {"sandbox_lease_id": "L0"}, {}, False),
    ("row bound to no lease", {"sandbox_lease_id": None}, {}, False),
    ("row on another account", {"account_id": "999999999999"}, {}, False),
    # provider ids
    ("principal id missing", {"provider_principal_id": None}, {}, False),
    ("principal id empty", {"provider_principal_id": ""}, {}, False),
    ("permission id missing", {"provider_permission_id": None}, {}, False),
    ("permission id empty", {"provider_permission_id": ""}, {}, False),
    # settled rows need their own future deadline
    ("settled, deadline passed", {"expires_at": _iso(NOW - timedelta(minutes=1))}, {}, False),
    ("settled, deadline exactly now", {"expires_at": _iso(NOW)}, {}, False),
    ("settled, deadline missing", {"expires_at": None}, {}, False),
    ("settled, deadline unparseable", {"expires_at": "tomorrow"}, {}, False),
    ("settled, deadline naive", {"expires_at": "2026-10-25T14:00:00"}, {}, False),
    # in-flight rows own the pair only inside the window
    (
        "in flight, started 31 minutes ago",
        {"status": "processing", "grant_started_at": _iso(NOW - timedelta(minutes=31))},
        {},
        False,
    ),
    (
        "in flight, started exactly 30 minutes ago",
        {"status": "processing", "grant_started_at": _iso(NOW - timedelta(minutes=30))},
        {},
        True,
    ),
    ("in flight, no start time", {"status": "grant_pending", "grant_started_at": None}, {}, False),
    ("in flight, unparseable start", {"status": "grant_pending", "grant_started_at": "now-ish"}, {}, False),
    ("in flight, naive start", {"status": "initializing", "grant_started_at": "2026-10-25T11:59:00"}, {}, False),
    (
        "in flight, start far in the future never owns",
        {"status": "processing", "grant_started_at": _iso(NOW + timedelta(days=2))},
        {},
        False,
    ),
    # a settled row's start time is irrelevant, an in-flight row's deadline is irrelevant
    ("settled, no start time", {"grant_started_at": None}, {}, True),
    (
        "in flight, deadline in the past",
        {"status": "processing", "expires_at": _iso(NOW - timedelta(days=1))},
        {},
        True,
    ),
    # terminal and not-yet-started rows never own anything
    ("revoked", {"status": "revoked"}, {}, False),
    ("expired", {"status": "expired"}, {}, False),
    ("failed", {"status": "failed"}, {}, False),
    ("denied", {"status": "denied"}, {}, False),
    ("pending", {"status": "pending"}, {}, False),
]


@pytest.mark.parametrize(("case", "row_overrides", "lease_overrides", "expected"), CASES, ids=[c[0] for c in CASES])
def test_owns_assignment_truth_table(case, row_overrides, lease_overrides, expected):
    lease = None if lease_overrides == "NO_LEASE" else _lease(**lease_overrides)

    assert ownership.owns_assignment(_row(**row_overrides), lease, NOW) is expected


def test_the_same_inputs_flip_to_not_owner_when_only_the_clock_moves():
    row = _row(status="processing", grant_started_at=_iso(NOW))
    lease = _lease()

    assert ownership.owns_assignment(row, lease, NOW + timedelta(minutes=29)) is True
    assert ownership.owns_assignment(row, lease, NOW + timedelta(minutes=31)) is False


def test_in_flight_row_owns_pair_only_within_30_minutes_and_never_recreates():
    """The ownership half. 5b's open-mode recreate asserts the other half: an in-flight row is never the
    reason an assignment is recreated, because only a SETTLED row justifies one."""
    inside = _row(status="grant_pending", grant_started_at=_iso(NOW - timedelta(minutes=29)), expires_at=None)
    outside = _row(status="grant_pending", grant_started_at=_iso(NOW - timedelta(minutes=31)), expires_at=None)

    assert ownership.owns_assignment(inside, _lease(), NOW) is True
    assert ownership.owns_assignment(outside, _lease(), NOW) is False
    assert inside.status in ownership.IN_FLIGHT
    assert inside.status not in ownership.SETTLED


def test_a_naive_now_is_refused_rather_than_guessed():
    with pytest.raises(ValueError):
        ownership.owns_assignment(_row(), _lease(), datetime(2026, 10, 25, 12, 0, 0))


# --- pool_rows_for_account ---------------------------------------------------


@pytest.fixture
def world(monkeypatch):
    from tests.core.sandbox.pool_world import pool_world

    with pool_world(monkeypatch, queue_enabled=True) as built:
        yield built


def test_pool_rows_for_account_returns_every_settled_and_in_flight_row_of_exactly_that_account(world):
    for index, status in enumerate(sorted(ownership.SETTLED | ownership.IN_FLIGHT)):
        world.row(f"r-{index}", status=status)
    world.row("r-revoked", status="revoked")
    world.row("r-expired", status="expired")
    world.row("r-pending", status="pending")
    world.row("r-other-account", account_id="111122223334")  # a longer/shorter id sharing a prefix
    world.row("r-substring", account_id="9" + ACCOUNT)

    found = ownership.pool_rows_for_account(ACCOUNT)

    assert {row.request_id for row in found} == {f"r-{i}" for i in range(6)}
    assert all(row.account_id == ACCOUNT for row in found)


def test_pool_rows_for_account_walks_every_page_to_a_none_cursor(world, monkeypatch):
    monkeypatch.setattr(ownership, "PAGE_LIMIT", 2)
    for index in range(7):
        world.row(f"r-{index}", status="approved", account_id=ACCOUNT if index % 2 == 0 else "555566667777")

    found = ownership.pool_rows_for_account(ACCOUNT)

    assert sorted(row.request_id for row in found) == ["r-0", "r-2", "r-4", "r-6"]


def test_pool_rows_for_account_ignores_non_aws_rows_that_share_the_id(world):
    world.row("r-aws")
    world.row("r-gov", provider_name="aws-gov")

    assert [row.request_id for row in ownership.pool_rows_for_account(ACCOUNT)] == ["r-aws"]
