# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""Which teams a person holds, as the web list, the MCP list and the Slack form show it."""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest
from src.github_jit.team_entitlement_store import TeamEntitlementStore
from src.services.dynamo import reset_dynamodb

from tests.github_jit.test_app_authority_teams import IDENTITY, TEAM
from tests.github_jit.test_team_catalog import FakeGitHub, run, standard_members, standard_teams
from tests.github_jit.test_team_grant import make_intent
from tests.github_jit.test_team_policy_evaluation import _inputs
from tests.security.test_github_mcp_team_tools import LIST_TEAMS, mcp  # noqa: F401 -- fixture
from tests.security.test_team_email_submit import USER_ID, _real_kill_switch_seam, web  # noqa: F401 -- fixtures
from tests.security.test_team_modal_flow import EMPTY_200, EVERY_TEAM, _error, flow  # noqa: F401 -- fixture
from tests.security.test_web_github_boundary import asserted_human  # noqa: F401 -- fixture
from tests.security.test_web_github_teams import _get, _json, api  # noqa: F401 -- fixture


@pytest.fixture(autouse=True)
def _fresh_dynamodb_client():
    reset_dynamodb()
    yield
    reset_dynamodb()


def _intent(harness, intent_id: str, team_id: str = TEAM):
    return dataclasses.replace(make_intent(intent_id, team_id=team_id), identity=IDENTITY)


def _finished_grants(harness, count: int = 50) -> None:
    for number in range(count):
        intent = _intent(harness, f"gh_old{number}", team_id=(TEAM, "8")[number % 2])
        harness.world.real_store.record_refused(intent=intent, reason="x", now=harness.now)


def _overdue_add_under_removal(harness) -> None:
    """An add that was never recorded as done, and that its removal now holds."""
    intent, store = _intent(harness, "gh_earlier"), harness.world.real_store
    key, then = intent.entitlement_key(), harness.now - timedelta(hours=1)
    grant, _ = store.reserve(intent=intent, hours=4, now=then)
    store.record_schedule(key, grant.grant_id, schedule_name="s", now=then)
    store.mark_adding(key, grant.grant_id, observed_absent=True, now=then)
    store.begin_removal(key, grant.grant_id, reason="expired", early=False, now=harness.now)


def _list_says_member(harness) -> None:
    members = standard_members(standard_teams())
    members[int(TEAM)] = [int(USER_ID)]
    run(harness.catalog, FakeGitHub(members=members), now=harness.now + timedelta(seconds=1))


def _web_teams() -> dict:
    return {team["team_id"]: team["temporary_until"] for team in _json(_get("/v1/github/teams"))["teams"]}


def _mcp_teams(mcp) -> set[str]:
    return {team["team_id"] for team in mcp.ok(LIST_TEAMS)["teams"]}


# -- a held team behind a long history ------------------------------------------


def test_web_offers_a_held_team(api):
    _finished_grants(api)
    grant = api.hold_temporary()
    _list_says_member(api)

    assert _web_teams()[TEAM] == grant.expires_at.isoformat()


def test_mcp_offers_a_held_team(mcp):
    _finished_grants(mcp.web)
    mcp.web.hold_temporary()
    _list_says_member(mcp.web)

    assert TEAM in _mcp_teams(mcp)


def test_the_slack_form_offers_a_held_team(flow):
    flow.team_inputs = _inputs(rules=EVERY_TEAM)
    _finished_grants(flow)
    flow.held_temporary(expires_in=timedelta(hours=1))
    flow.publish_members([TEAM], at=flow.now + timedelta(seconds=1))

    assert flow.options() == [TEAM, "8"]


def test_a_failed_read_shows_no_held_team_on_the_web(api, monkeypatch):
    api.hold_temporary()

    def broken(self, github_user_id):
        raise RuntimeError("index gone")

    monkeypatch.setattr(TeamEntitlementStore, "held_temporary_for_user", broken)

    assert _web_teams()[TEAM] is None


# -- an overdue add under removal is not held -----------------------------------


@pytest.mark.parametrize("member", [True, False])
def test_the_web_list_does_not_hold_an_overdue_add(api, member):
    _overdue_add_under_removal(api)
    if member:
        _list_says_member(api)
        assert TEAM not in _web_teams()
    else:
        assert _web_teams()[TEAM] is None


def test_the_mcp_list_does_not_hold_an_overdue_add(mcp):
    _overdue_add_under_removal(mcp.web)
    _list_says_member(mcp.web)

    assert TEAM not in _mcp_teams(mcp)


def test_a_submit_over_an_overdue_add_refuses_a_listed_member(flow):
    flow.team_inputs = _inputs(rules=EVERY_TEAM)
    _overdue_add_under_removal(flow)
    flow.publish_members([TEAM], at=flow.now + timedelta(seconds=1))

    assert flow.options() == ["8"]
    assert _error(flow.submit_team()) == "You're already in this team."
    assert flow.stored_intents() == []


def test_a_submit_over_an_overdue_add_is_accepted_for_a_non_member(flow):
    """The removal lock does not refuse a submit; the worker waits for it."""
    flow.team_inputs = _inputs(rules=EVERY_TEAM)
    _overdue_add_under_removal(flow)

    assert flow.options() == [TEAM, "8"]
    assert flow.submit_team() == EMPTY_200
    assert len(flow.stored_intents()) == 1
