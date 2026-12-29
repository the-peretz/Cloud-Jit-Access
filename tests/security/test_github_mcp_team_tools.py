# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""The two GitHub team MCP tools, and team entries in the two request tools.

Team calls go through the boundary's own services and MCP app, with the real
submit core and stores on moto. The signed-in identity, the Slack lookup, the
two Lambda invokes and the policy documents are stood in for. The repository
answers are literals copied from before teams reached the tools.
"""

from __future__ import annotations

import json
import types
from datetime import timedelta

import boto3
import pytest
from mcp import Client
from src import app_identity_boundary as boundary
from src.core import github_mcp_contract as contract
from src.core.flags import env_var_name
from src.github_jit.team_models import PERMANENT, TEMPORARY
from src.handlers import github_jit as handler
from src.security import github_mcp_app, web_ingress
from src.security.decision_dispatch import DecisionRefused
from src.security.evidence import Action

from tests.github_jit.test_app_authority_teams import APPROVER, TEAM
from tests.github_jit.test_team_catalog import FakeGitHub, run, standard_members, standard_teams, team_row
from tests.github_jit.test_team_policy_evaluation import _inputs, _rule, _workflow
from tests.security.test_github_email_submit import REPO, _snapshot
from tests.security.test_github_mcp_interception import _event, _rpc
from tests.security.test_github_mcp_tools import World, _call, _record
from tests.security.test_team_modal_flow import (
    CAUSES,
    EVERY_TEAM,
    INELIGIBLE,
    RULED,
    RULED_TEAMS,
    _break_list,
    assert_log_holds_no_names,
    assert_log_says,
    ruled_teams,
)
from tests.security.test_team_email_submit import (  # noqa: F401 -- fixtures
    BLOCKED_TEXT,
    EMAIL,
    USER_ID,
    _real_kill_switch_seam,
    assert_no_ordinary_team_clients,
    web,
)

LIST_TEAMS = "list_github_teams"
REQUEST_TEAM = "request_github_team_access"
TEAM_TOOLS = (LIST_TEAMS, REQUEST_TEAM)
UNAVAILABLE_TEAM = "github_team_requests_disabled"
SLACK_REQUESTER = "U0REQUESTER"
TEAM_NAME = f"team{TEAM}"
TEAM_KEYS = {
    "target_kind",
    "request_id",
    "organization_id",
    "organization_login",
    "team_id",
    "team_name",
    "grant_mode",
    "status",
    "status_reason",
    "source",
    "requested_at",
    "requested_duration_hours",
    "approved_duration_hours",
    "expires_at",
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


# -- repositories are unchanged ------------------------------------------------


def _nullable(kind: str, title: str) -> dict:
    return {"anyOf": [{"type": kind}, {"type": "null"}], "default": None, "title": title}


REPOSITORY_INPUT_SCHEMAS = {
    "list_github_repositories": {
        "type": "object",
        "properties": {
            "organization": _nullable("string", "Organization"),
            "query": _nullable("string", "Query"),
        },
        "title": "list_github_repositoriesArguments",
    },
    "request_github_access": {
        "type": "object",
        "properties": {
            "repository": {"title": "Repository", "type": "string"},
            "role": {"title": "Role", "type": "string"},
            "justification": {"title": "Justification", "type": "string"},
            "duration_hours": _nullable("integer", "Duration Hours"),
        },
        "required": ["repository", "role", "justification"],
        "title": "request_github_accessArguments",
    },
    "list_my_github_requests": {
        "type": "object",
        "properties": {"limit": _nullable("integer", "Limit")},
        "title": "list_my_github_requestsArguments",
    },
    "get_github_request_status": {
        "type": "object",
        "properties": {"request_id": {"title": "Request Id", "type": "string"}},
        "required": ["request_id"],
        "title": "get_github_request_statusArguments",
    },
}

REPOSITORY_ENTRY = {
    "request_id": "gh_1",
    "organization_id": "5550001",
    "organization_login": "acmesecurity",
    "repository_id": "9990001",
    "repository_name": "Repo-A",
    "role": "write",
    "status": "denied",
    "status_reason": None,
    "source": "mcp",
    "requested_at": "2026-12-20T12:00:00+00:00",
    "requested_duration_hours": 2,
    "approved_duration_hours": None,
    "expires_at": None,
}


@pytest.mark.anyio
async def test_repository_inputs_are_unchanged():
    async with Client(github_mcp_app.build_github_mcp_server()) as client:
        schemas = {tool.name: tool.input_schema for tool in (await client.list_tools()).tools}

    assert {name: schemas[name] for name in REPOSITORY_INPUT_SCHEMAS} == REPOSITORY_INPUT_SCHEMAS


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "arguments", "expected"),
    [
        (
            contract.LIST_MY_REQUESTS,
            {},
            {"requests": [REPOSITORY_ENTRY], "count": 1, "truncated": False},
        ),
        (contract.GET_REQUEST_STATUS, {"request_id": "gh_1"}, REPOSITORY_ENTRY),
    ],
    ids=["list", "status"],
)
async def test_a_repository_entry_has_exactly_todays_keys(tool, arguments, expected):
    world = World([_record(REPO, "Repo-A")])
    mine = _snapshot(surface="mcp")
    mine.stored_intent = types.SimpleNamespace(intent=mine.intent, grant_deadline=None)
    mine.operation = None
    world.states["gh_1"] = mine
    world.listed = [("gh_1", "2026-12-20T12:00:00+00:00")]

    result = await _call(world, tool, arguments)

    assert not result.is_error
    # The text pins the keys, their order and the absence of a ``result`` wrapper.
    assert result.structured_content == expected
    assert result.content[0].text == json.dumps(expected, indent=2)


# -- the harness -----------------------------------------------------------------


def _person(**changes) -> web_ingress.WebIdentity:
    values = {
        "email": EMAIL,
        "session_id": "s",
        "client_id": "mcpc_people",
        "actor_type": "oauth_user",
        "is_admin": False,
        "first_party": False,
        "agent_context": False,
        "scopes": ("requests:create",),
    }
    values.update(changes)
    return web_ingress.WebIdentity(**values)


class Mcp:
    """One person's MCP calls against the boundary's real services."""

    def __init__(self, harness, monkeypatch):
        self.web = harness
        self.monkeypatch = monkeypatch
        monkeypatch.setenv(env_var_name("github_jit.mcp_requests"), "true")
        monkeypatch.delenv("AGENT_OAUTH_CLIENT_IDS", raising=False)
        self.slack_id(SLACK_REQUESTER)

    def slack_id(self, user_id):
        gateway = types.SimpleNamespace(lookup_user_by_email=lambda **_: user_id)
        self.monkeypatch.setattr(boundary, "_email_lookup_gateway", lambda *a, **k: gateway)

    def raw(self, tool, arguments=None, *, identity=None) -> dict:
        response = github_mcp_app.serve_github_mcp_call(
            _event(_rpc(name=tool, arguments=arguments or {})),
            identity or _person(),
            boundary._github_mcp_services(),
        )
        return json.loads(response["body"])["result"]

    def ok(self, tool, arguments=None) -> dict:
        result = self.raw(tool, arguments)
        assert result["isError"] is False, result
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
        return result["structuredContent"]

    def refused(self, tool, arguments=None, *, identity=None) -> str:
        result = self.raw(tool, arguments, identity=identity)
        assert result["isError"] is True, result
        text = result["content"][0]["text"]
        return text.split(": ", 1)[1] if text.startswith("Error executing tool ") else text


@pytest.fixture
def mcp(web, monkeypatch):
    return Mcp(web, monkeypatch)


def _ask(**changes) -> dict:
    return {"team": TEAM, "justification": "need it", **changes}


def _claims() -> list:
    table = boto3.resource("dynamodb", region_name="us-east-1").Table("replay")
    return [item for item in table.scan()["Items"] if "GHMCPT#" in str(item["replay_key"])]


def _nothing_stored(mcp):
    assert mcp.web.stored_intents() == 0
    assert _claims() == []


# -- requesting ------------------------------------------------------------------


def test_a_team_request(mcp):
    answer = mcp.ok(REQUEST_TEAM, _ask(duration_hours=4))

    assert answer == {
        "request_id": answer["request_id"],
        "status": "awaiting_approval",
        "organization": "acmesecurity",
        "team": TEAM_NAME,
        "team_id": TEAM,
        "grant_mode": TEMPORARY,
        "github_login": "octo",
        "requested_duration_hours": 4,
        "replayed": False,
    }
    assert mcp.web.raw_row(answer["request_id"])["target_kind"] == "team"
    assert mcp.web.resolved[-1][2] == "mcp"
    assert [key["replay_key"].count("GHMCPT#") for key in _claims()] == [1]
    assert_no_ordinary_team_clients()


@pytest.mark.parametrize("slack_id", [APPROVER, SLACK_REQUESTER, None], ids=["approver", "other", "not_in_slack"])
@pytest.mark.parametrize("permanent", [True, False], ids=["permanent", "temporary"])
def test_permanent_needs_approval_even_for_an_approver(mcp, permanent, slack_id):
    mcp.web.team_inputs = _inputs(
        rules=[_rule(accounts=[TEAM])], auto_approve=True, approvers=[APPROVER], workflows=[_workflow("member")]
    )
    mcp.slack_id(slack_id)

    answer = mcp.ok(REQUEST_TEAM, _ask(permanent=permanent))

    assert answer["status"] == "awaiting_approval"
    assert answer["grant_mode"] == (PERMANENT if permanent else TEMPORARY)
    assert answer["requested_duration_hours"] == (None if permanent else 9)
    evaluation = mcp.web.store.read_evidence(answer["request_id"], "evaluation")
    assert evaluation["requester_slack_user_id"] == slack_id
    assert evaluation["approval_floor"] == ("permanent" if permanent else "mcp")
    assert evaluation["requires_human"] is True
    assert mcp.web.decision(answer["request_id"]) is None
    assert mcp.web.invoked == [("followup", answer["request_id"])]


@pytest.mark.parametrize(
    ("approver_email", "refusal"), [(EMAIL, "self_approval"), ("boss@corp.example", None)], ids=["own", "another"]
)
def test_an_approver_cannot_approve_their_own_mcp_team_request(mcp, monkeypatch, approver_email, refusal):
    monkeypatch.setattr(boundary, "_approver_email_resolver", lambda user_id, timeout: approver_email)
    mcp.web.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])], auto_approve=True, approvers=[APPROVER])
    mcp.slack_id(APPROVER)
    request_id = mcp.ok(REQUEST_TEAM, _ask())["request_id"]
    intent = mcp.web.store.read_intent_for_action(request_id).intent

    if refusal is None:
        mcp.web.decide(intent, Action.APPROVE)
        assert mcp.web.decision(request_id)["decision"] == "approve"
        return
    with pytest.raises(DecisionRefused) as refused:
        mcp.web.decide(intent, Action.APPROVE)

    assert refused.value.reason == refusal
    assert mcp.web.decision(request_id) is None


def test_both_duration_and_permanent_are_refused(mcp):
    text = mcp.refused(REQUEST_TEAM, _ask(duration_hours=4, permanent=True))

    assert text == "invalid_request: Pass duration_hours or permanent, not both."
    _nothing_stored(mcp)


@pytest.mark.parametrize(
    "arguments",
    [
        _ask(team="  "),
        _ask(justification="   "),
        _ask(justification="x" * 1001),
        _ask(duration_hours=0),
        _ask(duration_hours=169),
    ],
    ids=["team", "justification", "long", "zero_hours", "too_many_hours"],
)
def test_bad_arguments(mcp, arguments):
    assert mcp.refused(REQUEST_TEAM, arguments).startswith("invalid_request: ")
    _nothing_stored(mcp)


def test_the_id_the_slug_and_the_name_are_one_request(mcp):
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    mcp.web.publish(*others, team_row(int(TEAM), "Blue Team", slug="blue"), at=mcp.web.now + timedelta(seconds=1))

    first = mcp.ok(REQUEST_TEAM, _ask())
    by_slug = mcp.ok(REQUEST_TEAM, _ask(team="blue"))
    by_name = mcp.ok(REQUEST_TEAM, _ask(team=" Blue Team "))

    assert first["team"] == "Blue Team"
    assert [a["replayed"] for a in (first, by_slug, by_name)] == [False, True, True]
    assert {a["request_id"] for a in (first, by_slug, by_name)} == {first["request_id"]}
    assert mcp.web.stored_intents() == 1


def test_another_mode_or_duration_is_another_request(mcp):
    asked = [_ask(), _ask(duration_hours=4), _ask(permanent=True)]

    answers = [mcp.ok(REQUEST_TEAM, arguments) for arguments in asked]
    again = [mcp.ok(REQUEST_TEAM, arguments) for arguments in asked]

    assert len({a["request_id"] for a in answers}) == 3
    assert [a["request_id"] for a in again] == [a["request_id"] for a in answers]
    assert all(a["replayed"] for a in again)


def test_a_decided_replay_carries_the_resubmit_hint(mcp):
    first = mcp.ok(REQUEST_TEAM, _ask())
    mcp.web.decide(mcp.web.store.read_intent_for_action(first["request_id"]).intent, Action.DENY)

    again = mcp.ok(REQUEST_TEAM, _ask())

    assert again["status"] == "denied"
    assert again["hint"] == github_mcp_app.ALREADY_DECIDED_HINT


@pytest.mark.parametrize(
    "ref", ["no-such-team", "999999", "TEAM7", "twin"], ids=["name", "id", "other_case", "ambiguous"]
)
def test_an_ambiguous_or_unlisted_team_name(mcp, ref):
    mcp.web.publish(
        *standard_teams(team_row(8001, "twin", slug="first"), team_row(8002, "Second", slug="twin")),
        at=mcp.web.now + timedelta(seconds=1),
    )

    text = mcp.refused(REQUEST_TEAM, _ask(team=ref))

    assert text == ("team_unavailable: That team could not be identified. Use an id or slug from list_github_teams.")
    _nothing_stored(mcp)


@pytest.mark.parametrize("by", ["id", "slug", "name"])
def test_a_blocked_team_name(mcp, by):
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    blocked = team_row(int(TEAM), "Hidden Team", slug="hidden", team_type="enterprise")
    mcp.web.publish(*others, blocked, at=mcp.web.now + timedelta(seconds=1))

    text = mcp.refused(REQUEST_TEAM, _ask(team={"id": TEAM, "slug": "hidden", "name": "Hidden Team"}[by]))

    assert text == f"team_blocked: {BLOCKED_TEXT}"
    assert mcp.web.stored_intents() == 0


# -- secret teams ----------------------------------------------------------------

#: An id, slug and name of the secret team, each beside one that no team has.
SECRET_REFS = {"id": ("8100", "999999"), "slug": ("shh", "nope"), "name": ("Quiet Team", "No Team")}


def _publish_secret(mcp, *extra, **secret):
    hidden = team_row(8100, "Quiet Team", slug="shh", privacy="secret", **secret)
    mcp.web.publish(*standard_teams(hidden, *extra), at=mcp.web.now + timedelta(seconds=1))


@pytest.mark.parametrize("linked", [True, False], ids=["resolved", "no_github_link"])
@pytest.mark.parametrize("by", SECRET_REFS)
def test_a_secret_team_answers_like_one_that_does_not_exist(mcp, linked, by):
    _publish_secret(mcp)
    mcp.web.unresolved = None if linked else "no_saml_identity"
    secret, unknown = SECRET_REFS[by]

    answer = mcp.raw(REQUEST_TEAM, _ask(team=secret))

    assert answer == mcp.raw(REQUEST_TEAM, _ask(team=unknown))
    assert answer["isError"] is True
    assert "team_unavailable: That team could not be identified." in answer["content"][0]["text"]
    assert mcp.web.resolved == []
    _nothing_stored(mcp)


@pytest.mark.parametrize("ref", ["twin", "second"])
def test_a_secret_team_makes_no_name_ambiguous(mcp, ref):
    # The secret team's name is one visible team's slug, and its slug another's name.
    visible = [team_row(8001, "First", slug="twin"), team_row(8002, "second", slug="other")]
    hidden = team_row(8100, "twin", slug="second", privacy="secret")
    mcp.web.publish(*standard_teams(*visible, hidden), at=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=[_rule(accounts=["8001", "8002"])])

    answer = mcp.ok(REQUEST_TEAM, _ask(team=ref))

    assert answer["team_id"] == {"twin": "8001", "second": "8002"}[ref]


def test_the_list_neither_shows_nor_counts_a_secret_team(mcp):
    _publish_secret(mcp)

    assert mcp.ok(LIST_TEAMS, {"query": "quiet"}) == {"teams": [], "count": 0, "truncated": False}


@pytest.mark.parametrize("by", SECRET_REFS)
def test_repeating_a_request_for_a_team_now_secret_makes_nothing_new(mcp, by):
    visible = team_row(8100, "Quiet Team", slug="shh")
    mcp.web.publish(*standard_teams(visible), at=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=[_rule(accounts=["8100"])])
    secret, unknown = SECRET_REFS[by]
    first = mcp.ok(REQUEST_TEAM, _ask(team=secret))
    hidden = team_row(8100, "Renamed Quietly", slug="shh", privacy="secret")
    mcp.web.publish(*standard_teams(hidden), at=mcp.web.now + timedelta(seconds=2))

    again = mcp.raw(REQUEST_TEAM, _ask(team=secret))

    assert again == mcp.raw(REQUEST_TEAM, _ask(team=unknown))
    assert again["isError"] is True
    assert mcp.web.stored_intents() == 1
    (row,) = mcp.ok(contract.LIST_MY_REQUESTS)["requests"]
    assert (row["request_id"], row["team_id"], row["team_name"]) == (first["request_id"], "8100", None)
    assert mcp.ok(contract.GET_REQUEST_STATUS, {"request_id": first["request_id"]})["team_name"] is None


@pytest.mark.parametrize("how", ["missing", "stale"])
@pytest.mark.parametrize("tool", TEAM_TOOLS)
def test_without_a_usable_team_list(mcp, monkeypatch, tool, how):
    if how == "missing":
        mcp.web.unpublish()
    else:
        monkeypatch.setattr(boundary, "_now", lambda: mcp.web.now + timedelta(days=30))

    text = mcp.refused(tool, _ask() if tool == REQUEST_TEAM else {})

    assert text.startswith("github_catalog_unavailable: ")
    assert "repository" not in text
    _nothing_stored(mcp)


@pytest.mark.parametrize("tool", TEAM_TOOLS)
def test_an_unresolved_person(mcp, tool):
    mcp.web.unresolved = "no_saml_identity"

    text = mcp.refused(tool, _ask() if tool == REQUEST_TEAM else {})

    assert text.startswith("github_identity_unresolved: ")
    assert "repository" not in text


# -- the gates -------------------------------------------------------------------


@pytest.mark.parametrize(
    "identity",
    [_person(actor_type="api_key"), _person(agent_context=True)],
    ids=["api_key", "agent"],
)
@pytest.mark.parametrize("tool", TEAM_TOOLS)
def test_api_keys_and_agents_are_refused(mcp, tool, identity):
    text = mcp.refused(tool, _ask() if tool == REQUEST_TEAM else {}, identity=identity)

    assert text == contract.TEAM_REQUIRES_PERSON_MESSAGE
    assert "repository" not in text
    assert mcp.web.resolved == []
    _nothing_stored(mcp)


@pytest.mark.parametrize("how", ["on", "never_enabled", "killed"])
@pytest.mark.parametrize(
    ("tool", "arguments"),
    [(contract.LIST_MY_REQUESTS, {}), (contract.GET_REQUEST_STATUS, {"request_id": "gh_1"})],
    ids=["list", "status"],
)
def test_an_agent_gets_the_history_text(mcp, tool, arguments, how):
    if how != "on":
        mcp.web.turn_off(how)

    text = mcp.refused(tool, arguments, identity=_person(agent_context=True))

    assert text == (
        "github_requires_person: GitHub access requests can be viewed only by a person signed in with "
        "OAuth (for example claude mcp add with OAuth). API keys cannot view them."
    )


@pytest.mark.parametrize("how", ["never_enabled", "killed"])
@pytest.mark.parametrize("tool", TEAM_TOOLS)
def test_flag_states_off(mcp, tool, how):
    mcp.web.turn_off(how)

    text = mcp.refused(tool, _ask() if tool == REQUEST_TEAM else {})

    assert text.startswith(f"{UNAVAILABLE_TEAM}: ")
    assert mcp.web.resolved == []
    _nothing_stored(mcp)


@pytest.mark.parametrize("tool", TEAM_TOOLS)
def test_the_person_and_surface_gates_come_before_the_team_flag(mcp, monkeypatch, tool):
    mcp.web.turn_off("killed")
    monkeypatch.setenv(env_var_name("github_jit.mcp_requests"), "false")
    arguments = _ask() if tool == REQUEST_TEAM else {}

    assert mcp.refused(tool, arguments).startswith("github_mcp_requests_disabled: ")
    assert mcp.refused(tool, arguments, identity=_person(agent_context=True)).startswith("github_requires_person: ")


# -- the list of teams -----------------------------------------------------------


def test_the_teams_this_person_may_request(mcp):
    teams = standard_teams(
        team_row(8001, "Mine"), team_row(8002, "Held Open", slug="ho"), team_row(8003, privacy="secret")
    )
    members = standard_members(teams)
    members[8001] = [int(USER_ID)]
    run(mcp.web.catalog, FakeGitHub(teams=teams, members=members), now=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=EVERY_TEAM)

    answer = mcp.ok(LIST_TEAMS)

    listed = {team["team_id"] for team in answer["teams"]}
    assert {TEAM, "8002"} <= listed
    assert listed.isdisjoint({"8001", "8003"})
    assert answer["count"] == len(answer["teams"]) and answer["truncated"] is False
    assert {"team_id": "8002", "name": "Held Open", "slug": "ho"} in answer["teams"]
    assert [t["name"] for t in mcp.ok(LIST_TEAMS, {"query": " HELD "})["teams"]] == ["Held Open"]
    assert_no_ordinary_team_clients()


def test_a_team_held_temporarily_is_still_listed(mcp):
    mcp.web.hold_temporary()
    members = standard_members(standard_teams())
    members[int(TEAM)] = [int(USER_ID)]
    run(mcp.web.catalog, FakeGitHub(members=members), now=mcp.web.now + timedelta(seconds=1))

    assert TEAM in {team["team_id"] for team in mcp.ok(LIST_TEAMS)["teams"]}


def test_at_most_200_teams(mcp):
    teams = standard_teams(*[team_row(9000 + i, f"bulk{i:03}") for i in range(205)])
    run(mcp.web.catalog, FakeGitHub(teams=teams), now=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=EVERY_TEAM)

    answer = mcp.ok(LIST_TEAMS, {"query": "bulk"})

    assert (answer["count"], answer["truncated"]) == (200, True)


# -- team entries ----------------------------------------------------------------


@pytest.mark.parametrize("permanent", [False, True], ids=["temporary", "permanent"])
def test_a_team_entry(mcp, permanent):
    request_id = mcp.ok(REQUEST_TEAM, _ask(permanent=permanent))["request_id"]

    listed = mcp.ok(contract.LIST_MY_REQUESTS)
    status = mcp.ok(contract.GET_REQUEST_STATUS, {"request_id": request_id})

    assert listed == {"requests": [status], "count": 1, "truncated": False}
    assert set(status) == TEAM_KEYS
    assert (status["target_kind"], status["team_id"], status["team_name"]) == ("team", TEAM, TEAM_NAME)
    assert status["grant_mode"] == (PERMANENT if permanent else TEMPORARY)
    assert status["requested_duration_hours"] == (None if permanent else 9)
    assert_no_ordinary_team_clients()


def test_team_entries_stay_listed_with_the_team_flag_off(mcp):
    request_id = mcp.ok(REQUEST_TEAM, _ask())["request_id"]
    mcp.web.turn_off("killed")

    assert [row["request_id"] for row in mcp.ok(contract.LIST_MY_REQUESTS)["requests"]] == [request_id]


def _stored_repository_request(mcp, monkeypatch) -> str:
    record = types.SimpleNamespace(repository_id="R_1", name="repo-one", archived=False, writable=True)
    monkeypatch.setattr(handler, "_catalog_record_reader", lambda store: lambda **_: record)
    monkeypatch.setattr(handler, "_production_entitlement_reader", lambda region, **_: lambda **_kwargs: None)
    monkeypatch.setattr(github_mcp_app, "resolve_repository", lambda ref, **_: ("10000001", record), raising=True)
    return mcp.ok(
        contract.REQUEST_ACCESS, {"repository": "acmesecurity/repo-one", "role": "write", "justification": "need it"}
    )["request_id"]


@pytest.mark.parametrize("how", ["on", "never_enabled"])
def test_a_persons_repository_history_is_unchanged(mcp, monkeypatch, how):
    request_id = _stored_repository_request(mcp, monkeypatch)
    before = (mcp.ok(contract.LIST_MY_REQUESTS), mcp.ok(contract.GET_REQUEST_STATUS, {"request_id": request_id}))
    if how != "on":
        mcp.web.turn_off(how)

    listed = mcp.ok(contract.LIST_MY_REQUESTS)
    status = mcp.ok(contract.GET_REQUEST_STATUS, {"request_id": request_id})

    assert (listed, status) == before
    assert listed == {"requests": [status], "count": 1, "truncated": False}
    assert status["repository_id"] == "R_1" and "target_kind" not in status


def test_one_failed_team_read_does_not_hide_the_repository_entries(mcp, monkeypatch):
    repository = _stored_repository_request(mcp, monkeypatch)
    mcp.ok(REQUEST_TEAM, _ask())
    before = mcp.ok(contract.LIST_MY_REQUESTS)
    assert (before["count"], before["truncated"]) == (2, False)

    def broken(*_a, **_k):
        raise RuntimeError("team table unreadable")

    monkeypatch.setattr(handler, "_email_surface_team_entitlement_store", broken)
    after = mcp.ok(contract.LIST_MY_REQUESTS)

    assert after["truncated"] is True
    assert [row["request_id"] for row in after["requests"]] == [repository]


@pytest.mark.parametrize("cause", CAUSES)
@pytest.mark.parametrize("tool", TEAM_TOOLS)
def test_the_mcp_tools_log_why_the_list_is_unavailable(mcp, monkeypatch, caplog, tool, cause):
    with monkeypatch.context() as broken:
        _break_list(mcp.web, broken, CAUSES[cause])
        caplog.clear()

        text = mcp.refused(tool, _ask() if tool == REQUEST_TEAM else {})

    assert text.startswith("github_catalog_unavailable: ")
    assert_log_says(caplog, f"github_mcp.team_list_unavailable cause={cause}")
    assert_log_holds_no_names(caplog)


# -- the list follows the access rules -----------------------------------------


def _listed(mcp) -> list[str]:
    return [team["team_id"] for team in mcp.ok(LIST_TEAMS)["teams"]]


@pytest.mark.parametrize(
    ("rules", "listed"), [(RULED, [TEAM, "8"]), (EVERY_TEAM, list(RULED_TEAMS))], ids=["ruled", "every_team"]
)
def test_the_list_follows_the_rules(mcp, rules, listed):
    mcp.web.publish(*ruled_teams(), at=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=rules)

    assert _listed(mcp) == listed


def test_the_list_agrees_with_the_submit(mcp):
    mcp.web.publish(*ruled_teams(), at=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=RULED)
    listed = set(_listed(mcp))

    for team_id in RULED_TEAMS:
        result = mcp.raw(REQUEST_TEAM, _ask(team=team_id))

        assert (team_id in listed) == (INELIGIBLE not in result["content"][0]["text"]), (team_id, result)
    assert mcp.web.stored_intents() == len(listed)


def test_an_inactive_person_sees_no_teams(mcp):
    mcp.web.team_inputs = _inputs(rules=EVERY_TEAM, group_ids=None)

    assert mcp.ok(LIST_TEAMS) == {"teams": [], "count": 0, "truncated": False}


@pytest.mark.parametrize("error", [RuntimeError, LookupError, KeyError])
def test_unreadable_rules_never_show_an_unfiltered_list(mcp, monkeypatch, caplog, error):
    def broken(**kwargs):
        raise error("secret-detail")

    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", broken)

    assert mcp.refused(LIST_TEAMS).startswith("github_busy: ")
    assert "secret-detail" not in caplog.text


def test_a_held_team_no_rule_opens_is_left_out(mcp):
    mcp.web.hold_temporary()
    members = standard_members(standard_teams())
    members[int(TEAM)] = [int(USER_ID)]
    run(mcp.web.catalog, FakeGitHub(members=members), now=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=[_rule(accounts=["8"])])

    assert _listed(mcp) == ["8"]


def test_the_rules_are_loaded_once(mcp):
    mcp.web.publish(*ruled_teams(), at=mcp.web.now + timedelta(seconds=1))
    mcp.web.team_inputs = _inputs(rules=EVERY_TEAM)
    mcp.web.loaded.clear()

    assert len(_listed(mcp)) == 4

    (load,) = mcp.web.loaded
    assert (load["role"], load["requester_email"], load["provider"]) == ("member", EMAIL, "github-team")
