"""The status of a team request, from its stored rows."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from src.github_jit import team_entitlement_store as team_store
from src.github_jit.decision_status import TeamDecisionSnapshot, derive_team_status
from src.github_jit.team_entitlement_store import TeamGrant

NOW = datetime(2026, 12, 15, 14, 5, tzinfo=UTC)
APPROVE = {"decision": "approve"}


def grant(state, *, granted=False, reason=None, mode="temporary") -> TeamGrant:
    return TeamGrant(
        entitlement_key="team/10000001/123/42",
        grant_id="g-gh_team",
        intent_id="gh_team",
        organization_id="10000001",
        team_id="123",
        github_user_id="42",
        grant_mode=mode,
        state=state,
        reason=reason,
        granted_at=NOW if granted else None,
        expires_at=NOW + timedelta(hours=9) if mode == "temporary" else None,
        observed_absent_at=None,
        schedule_name=None,
        superseded_by=None,
        attempts=0,
        due_at=None,
        updated_at=NOW,
    )


def status(row, *, submitted=True, decision=APPROVE, cancellation=None):
    return derive_team_status(TeamDecisionSnapshot(submitted, decision, cancellation, row))


TABLE = [
    ("reserved", False, None, ("approved_dispatching", None)),
    ("adding", False, None, ("unconfirmed", None)),
    ("unclear", False, None, ("unconfirmed", "unclear")),
    ("active", True, None, ("granted", None)),
    ("removing", True, "remove_team_grant", ("granted", None)),
    ("removing", False, "remove_team_grant", ("unconfirmed", None)),
    ("ended", True, "removed", ("access_ended", None)),
    ("ended", False, "removed", ("not_granted", "removed")),
    ("failed", False, "team_blocked", ("not_granted", "team_blocked")),
    ("superseded", True, "remove_team_grant", ("access_ended", "superseded")),
]


@pytest.mark.parametrize(("state", "granted", "reason", "expected"), TABLE)
def test_the_status_table(state, granted, reason, expected):
    assert status(grant(state, granted=granted, reason=reason)) == expected


def test_the_status_table_covers_every_grant_state():
    # The store's state constants are its one-word private strings, bar the two kinds of lock.
    states = {
        value
        for name, value in vars(team_store).items()
        if name.startswith("_") and name.isupper() and isinstance(value, str) and re.fullmatch("[a-z]+", value)
    } - {team_store._BUSY_ADD, team_store._BUSY_REMOVE}

    assert {row[0] for row in TABLE} == states


def test_a_state_the_table_does_not_name_is_an_error():
    with pytest.raises(ValueError):
        status(grant("invented"))


@pytest.mark.parametrize(
    ("submitted", "decision", "cancellation", "expected"),
    [
        (False, None, None, ("awaiting_submit", None)),
        (True, None, None, ("awaiting_approval", None)),
        (True, APPROVE, None, ("approved_dispatching", None)),
        (True, None, {"reason": "denied"}, ("denied", None)),
        (True, None, {"reason": "approval_expired"}, ("expired", "approval_expired")),
        (True, APPROVE, {"reason": "granting_paused"}, ("expired", "granting_paused")),
        (True, APPROVE, {"reason": "ineligible_request"}, ("not_granted", "ineligible_request")),
    ],
)
def test_without_a_grant_row_the_status_is_as_for_a_repository(submitted, decision, cancellation, expected):
    assert status(None, submitted=submitted, decision=decision, cancellation=cancellation) == expected


def test_the_grant_row_outranks_a_cancellation():
    assert status(grant("active", granted=True), cancellation={"reason": "grant_failed"}) == ("granted", None)


def test_a_cancellation_wins_over_a_reservation_that_reached_nothing():
    assert status(grant("reserved"), cancellation={"reason": "granting_paused"}) == ("expired", "granting_paused")


@pytest.mark.parametrize("state", ["adding", "unclear", "removing"])
def test_a_cancellation_does_not_win_once_an_add_may_have_been_sent(state):
    assert status(grant(state), cancellation={"reason": "granting_paused"})[0] == "unconfirmed"
