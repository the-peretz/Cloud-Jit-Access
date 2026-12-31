# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""The web routes on GitHub teams: the body, the list of teams, the identity answer and the errors.

The real routes, submit core and stores run on moto. The signed-in person is a real web assertion.
"""

from __future__ import annotations

import json
import types
from datetime import timedelta

import pytest
from botocore.client import BaseClient
from src.core.flags import env_var_name
from src.github_jit.team_models import PERMANENT, TEMPORARY
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.handlers import github_jit as handler
from src.security import web_github

from tests.github_jit.test_team_catalog import FakeGitHub, run, standard_members, standard_teams, team_row
from tests.github_jit.test_team_policy_evaluation import _inputs, _rule
from tests.github_jit.test_app_authority_teams import REPOSITORY_ID, TEAM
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
    KEY,
    LOGIN,
    USER_ID,
    _real_kill_switch_seam,
    assert_no_ordinary_team_clients,
    web,
)
from tests.security.test_web_github_boundary import _web_event, asserted_human  # noqa: F401 -- fixture

SHOWN = {"shown_github_user_id": USER_ID, "shown_github_login": LOGIN}

#: Today's bytes, copied from the routes before teams reached them.
IDENTITY_BYTES = (
    '{"web_requests_enabled": true, "organizations": [{"organization_id": "10000001", '
    '"organization_login": "acmesecurity", "github_login": "octo", "github_user_id": "42", '
    '"unresolved_reason": null}]}'
)


def _team_body(**changes) -> dict:
    body = {
        "target_kind": "team",
        "organization_id": TEAM_ORGANIZATION_ID,
        "team_id": TEAM,
        "grant_mode": TEMPORARY,
        "duration_hours": 4,
        "justification": "need it",
        **SHOWN,
    }
    body.update(changes)
    return {name: value for name, value in body.items() if value is not ...}


def _repository_body(**changes) -> dict:
    return {
        "organization_id": TEAM_ORGANIZATION_ID,
        "repository_id": REPOSITORY_ID,
        "role": "write",
        "justification": "need it",
        "requested_duration_hours": 4,
        **SHOWN,
        **changes,
    }


def _post(body: dict, *, key: str = KEY) -> dict:
    from src import app_identity_boundary as boundary

    event = _web_event(body=json.dumps(body).encode())
    event["headers"]["idempotency-key"] = key
    return boundary.handle_web_request(event)


def _get(path: str) -> dict:
    from src import app_identity_boundary as boundary

    return boundary.handle_web_request(_web_event(method="GET", path=path, body=b""))


def _json(response: dict) -> dict:
    return json.loads(response["body"])


@pytest.fixture
def api(web, asserted_human, monkeypatch):
    """The harness behind the signed-in person, with one repository in the catalog."""
    record = types.SimpleNamespace(name="acmesecurity/repo-one", archived=False, writable=True)
    monkeypatch.setattr(handler, "_catalog_record_reader", lambda store: lambda **_: record)
    monkeypatch.setattr(handler, "_production_entitlement_reader", lambda region, **_: lambda **_kwargs: None)
    return web


# -- the body ------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        _team_body(repository_id=REPOSITORY_ID),
        _team_body(role="write"),
        _team_body(target_kind=...),
        _team_body(target_kind=..., organization_id=TEAM_ORGANIZATION_ID, repository_id=REPOSITORY_ID, role="write"),
        _repository_body(team_id=TEAM),
        _repository_body(target_kind="repository", team_id=TEAM),
        _team_body(grant_mode=PERMANENT, duration_hours=4),
        _team_body(duration_hours=0),
        _team_body(duration_hours=169),
        _team_body(duration_hours=-1),
        _team_body(duration_hours="4"),
        _team_body(duration_hours=4.0),
        _team_body(duration_hours=True),
        _team_body(requested_duration_hours=1),
        _team_body(grant_mode="forever"),
        _team_body(grant_mode=...),
        _team_body(team_id=7),
        _team_body(team_id=""),
        _team_body(team_id=...),
        _team_body(justification="  "),
        _team_body(justification="x" * 1001),
        _team_body(shown_github_user_id=...),
        _team_body(target_kind="org"),
        _team_body(target_kind=None),
        _team_body(target_kind=["team"]),
        _repository_body(target_kind="Team"),
    ],
)
def test_bad_bodies(api, body):
    response = _post(body)

    assert response["statusCode"] == 400, response
    assert _json(response)["code"] == "invalid_request"
    assert api.stored_intents() == 0


def test_only_the_team_organization(api):
    response = _post(_team_body(organization_id="4242"))

    assert (response["statusCode"], _json(response)["code"]) == (400, "invalid_request")
    assert api.stored_intents() == 0


@pytest.mark.parametrize("hours", [1, 168])
def test_the_duration_bounds_are_accepted_by_the_parser(hours):
    fields = web_github.parse_submit_body(json.dumps(_team_body(duration_hours=hours)).encode())

    assert fields["requested_duration_hours"] == hours


def test_the_team_fields_are_read_by_name():
    body = _team_body(duration_hours=..., requester_email="x@evil.example")

    fields = web_github.parse_submit_body(json.dumps(body).encode())

    assert fields == {
        "target_kind": "team",
        "organization_id": TEAM_ORGANIZATION_ID,
        "team_id": TEAM,
        "grant_mode": TEMPORARY,
        "requested_duration_hours": None,
        "justification": "need it",
        "shown_subject": {"github_user_id": USER_ID, "github_login": LOGIN},
    }


@pytest.mark.parametrize("value", [{"hours": 1}, [1]])
@pytest.mark.parametrize(
    "make_body,field",
    [
        (_repository_body, "requested_duration_hours"),
        (_team_body, "duration_hours"),
        (_repository_body, "extra"),
        (_team_body, "extra"),
    ],
)
def test_nested_fields_are_refused_before_target_parsing(make_body, field, value):
    body = make_body(**{field: value})
    with pytest.raises(ValueError, match="scalar"):
        web_github.parse_submit_body(json.dumps(body).encode())


def test_an_explicit_repository_is_the_same_as_absent():
    def parse(body):
        return web_github.parse_submit_body(json.dumps(body).encode())

    assert parse(_repository_body(target_kind="repository")) == parse(_repository_body())


# -- submit --------------------------------------------------------------------


def test_a_team_submit_answers_the_team_envelope(api):
    response = _post(_team_body())

    assert response["statusCode"] == 201, response
    body = _json(response)
    request_id = body.pop("request_id")
    assert request_id.startswith("gh_")
    assert body == {
        "status": "awaiting_approval",
        "route": "approval",
        "organization_id": TEAM_ORGANIZATION_ID,
        "organization_login": "acmesecurity",
        "target_kind": "team",
        "team_id": TEAM,
        "team_name": f"team{TEAM}",
        "grant_mode": TEMPORARY,
        "github_login": LOGIN,
        "requested_duration_hours": 4,
        "approved_duration_hours": 4,
        "replayed": False,
    }


def test_permanent_from_web_waits_for_a_human(api):
    api.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])], auto_approve=True)

    body = _json(_post(_team_body(grant_mode=PERMANENT, duration_hours=...)))

    assert (body["status"], body["grant_mode"]) == ("awaiting_approval", PERMANENT)
    assert (body["requested_duration_hours"], body["approved_duration_hours"]) == (None, None)


def test_replay_returns_the_same_team_request(api):
    first = _json(_post(_team_body()))

    response = _post(_team_body())

    assert response["statusCode"] == 200, response
    second = _json(response)
    assert second == {**first, "replayed": True}
    assert _post(_team_body(justification="other"))["statusCode"] == 409


def test_blocked_team_by_id(api):
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    api.publish(*others, team_row(int(TEAM), team_type="enterprise"), at=api.now + timedelta(seconds=1))

    response = _post(_team_body())

    assert response["statusCode"] == 403, response
    assert (_json(response)["code"], _json(response)["message"]) == ("team_blocked", BLOCKED_TEXT)


# -- a secret team -------------------------------------------------------------

#: No team has this id.
NO_TEAM = "999999"
PERSONS = ["resolved", "unresolved", "member", "holding"]


def _person_and_list(api, person: str, *, listed: bool) -> None:
    """Put the person in one state and publish a list with TEAM secret, or without it."""
    if person == "holding":
        api.hold_temporary()
    if person == "unresolved":
        api.unresolved = "no_saml_identity"
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    teams = others + ([team_row(int(TEAM), privacy="secret")] if listed else [])
    members = standard_members(teams)
    if person in ("member", "holding") and listed:
        members[int(TEAM)] = [int(USER_ID)]
    run(api.catalog, FakeGitHub(teams=teams, members=members), now=api.now + timedelta(seconds=1))


@pytest.mark.parametrize("person", PERSONS)
def test_a_secret_team_answers_as_an_unknown_one(api, person):
    _person_and_list(api, person, listed=True)
    before = api.stored_intents()

    answer = _post(_team_body(), key="a" * 16)

    assert answer == _post(_team_body(team_id=NO_TEAM), key="b" * 16)
    if person != "unresolved":
        assert (answer["statusCode"], _json(answer)["code"]) == (404, "team_unavailable")
    assert api.stored_intents() == before


def _aws_calls(monkeypatch, send) -> tuple:
    """What ``send`` answers, and every AWS call it makes, in order, by operation and table."""
    calls: list[tuple] = []
    real = BaseClient._make_api_call

    def record(client, operation, params):
        calls.append((operation, params.get("TableName")))
        return real(client, operation, params)

    with monkeypatch.context() as patch:
        patch.setattr(BaseClient, "_make_api_call", record)
        answer = send()
    return answer, calls


# Not ``holding``: a membership of their own adds one read, whatever the team now is.
@pytest.mark.parametrize("person", ["resolved", "unresolved", "member"])
def test_a_secret_team_is_read_like_an_unknown_one(api, monkeypatch, person):
    _person_and_list(api, person, listed=True)
    _post(_team_body(team_id=NO_TEAM), key="w" * 16)

    _, secret_calls = _aws_calls(monkeypatch, lambda: _post(_team_body(), key="a" * 16))
    _, unknown_calls = _aws_calls(monkeypatch, lambda: _post(_team_body(team_id=NO_TEAM), key="b" * 16))

    assert secret_calls and secret_calls == unknown_calls


@pytest.mark.parametrize("person", PERSONS)
def test_a_secret_team_is_read_like_one_that_was_removed(api, monkeypatch, person):
    # The same id both times, so only whether the list holds the secret team differs.
    _person_and_list(api, person, listed=True)
    # The first request of a process builds and caches things the later ones do not.
    _post(_team_body(team_id=NO_TEAM), key="w" * 16)
    secret, secret_calls = _aws_calls(monkeypatch, lambda: _post(_team_body(), key="a" * 16))
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    api.publish(*others, at=api.now + timedelta(seconds=2))

    removed, removed_calls = _aws_calls(monkeypatch, lambda: _post(_team_body(), key="b" * 16))

    assert secret == removed
    assert secret_calls and secret_calls == removed_calls


def test_refusal_statuses(api):
    assert _post(_team_body(team_id="999999"), key="a" * 16)["statusCode"] == 404
    api.unpublish()
    response = _post(_team_body(team_id="999999"), key="b" * 16)
    assert (response["statusCode"], _json(response)["code"]) == (503, "github_catalog_unavailable")


def test_the_codes_have_their_statuses():
    expected = {
        "team_blocked": 403,
        "not_org_member": 403,
        "team_unavailable": 404,
        "already_member": 409,
        "temporary_active": 409,
        "add_running": 409,
        "github_team_requests_disabled": 503,
    }
    assert {code: web_github.status_for_code(code) for code in expected} == expected


# -- the flag ------------------------------------------------------------------


@pytest.mark.parametrize("how", ["never_enabled", "killed"])
def test_flag_states_off(api, how):
    api.turn_off(how)

    assert _get("/v1/github/identity")["body"] == IDENTITY_BYTES
    assert _get("/v1/github/teams") == _get("/v1/github/nothing-here")
    response = _post(_team_body())
    assert (response["statusCode"], _json(response)["code"]) == (503, "github_team_requests_disabled")
    assert api.stored_intents() == 0


def test_flag_states_on(api):
    identity = _json(_get("/v1/github/identity"))

    assert identity == {**json.loads(IDENTITY_BYTES), "teams_enabled": True}
    assert _get("/v1/github/identity")["body"] == IDENTITY_BYTES[:-1] + ', "teams_enabled": true}'
    assert _get("/v1/github/teams")["statusCode"] == 200
    assert _post(_team_body())["statusCode"] == 201


def test_no_teams_key_for_a_person_who_is_not_resolved(api):
    api.unresolved = "no_saml_identity"

    assert "teams_enabled" not in _json(_get("/v1/github/identity"))


def test_no_teams_key_without_the_team_organization(api, monkeypatch):
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:elsewhere")

    assert "teams_enabled" not in _json(_get("/v1/github/identity"))
    assert _get("/v1/github/teams")["statusCode"] == 404


# -- the list of teams ---------------------------------------------------------


def test_the_teams_this_person_may_request(api):
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    api.publish(*others, team_row(int(TEAM), "Zed"), team_row(901, "alpha"), at=api.now + timedelta(seconds=1))
    api.team_inputs = _inputs(rules=EVERY_TEAM)

    response = _get("/v1/github/teams")

    assert response["statusCode"] == 200, response
    body = _json(response)
    assert set(body) == {"organization_id", "teams", "published_at", "duration_limits"}
    assert body["duration_limits"] == {"maximum_hours": 168, "default_hours": 9}
    assert body["organization_id"] == TEAM_ORGANIZATION_ID
    assert body["published_at"] == (api.now + timedelta(seconds=1)).isoformat()
    # Every pinned team is left out, and the rest are by name.
    assert body["teams"] == [
        {"team_id": "901", "name": "alpha", "slug": "alpha", "temporary_until": None},
        {"team_id": "8", "name": "team8", "slug": "team8", "temporary_until": None},
        {"team_id": TEAM, "name": "Zed", "slug": "zed", "temporary_until": None},
    ]


def test_a_team_held_temporarily_carries_its_end(api):
    grant = api.hold_temporary()
    members = standard_members(standard_teams())
    members[int(TEAM)] = [int(USER_ID)]
    run(api.catalog, FakeGitHub(members=members), now=api.now + timedelta(seconds=1))

    teams = {team["team_id"]: team["temporary_until"] for team in _json(_get("/v1/github/teams"))["teams"]}

    assert teams[TEAM] == grant.expires_at.isoformat()
    assert_no_ordinary_team_clients()


def test_a_team_they_are_in_for_good_is_left_out(api):
    members = standard_members(standard_teams())
    members[int(TEAM)] = [int(USER_ID)]
    run(api.catalog, FakeGitHub(members=members), now=api.now + timedelta(seconds=1))

    assert TEAM not in {team["team_id"] for team in _json(_get("/v1/github/teams"))["teams"]}


@pytest.mark.parametrize("how", ["missing", "stale", "cannot_write"])
def test_teams_without_a_usable_list(api, how):
    if how == "missing":
        api.unpublish()
    elif how == "stale":
        api.unpublish()
        api.publish(at=api.now - timedelta(days=30))
    else:
        run(api.catalog, FakeGitHub(), now=api.now + timedelta(seconds=1), members_write=False)

    response = _get("/v1/github/teams")

    assert (response["statusCode"], _json(response)["code"]) == (503, "github_catalog_unavailable")


def test_teams_needs_the_web_surface(api, monkeypatch):
    monkeypatch.setenv(env_var_name("github_jit.web_requests"), "false")

    response = _get("/v1/github/teams")

    assert (response["statusCode"], _json(response)["code"]) == (409, "github_confirm_in_slack")


def test_teams_for_an_unresolved_person(api):
    api.unresolved = "no_saml_identity"

    response = _get("/v1/github/teams")

    assert (response["statusCode"], _json(response)["code"]) == (409, "github_identity_unresolved")


# -- a team that is no longer visible ------------------------------------------


def test_a_team_now_secret_shows_no_name_on_the_web(api):
    first = _json(_post(_team_body()))
    assert first["team_name"] == f"team{TEAM}"
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    hidden = team_row(int(TEAM), "Renamed Quietly", privacy="secret")
    api.publish(*others, hidden, at=api.now + timedelta(seconds=1))

    replay = _json(_post(_team_body()))
    (row,) = _json(_get("/v1/github/requests"))["requests"]

    assert (replay["request_id"], replay["team_id"], replay["team_name"]) == (first["request_id"], TEAM, None)
    assert (row["request_id"], row["team_id"], row["team_name"]) == (first["request_id"], TEAM, None)
    # Slack messages keep the name.
    assert api.follow_up_deps().team_name(TEAM) == "Renamed Quietly"


# -- repositories are unchanged ------------------------------------------------


@pytest.mark.parametrize("state", ["on", "never_enabled", "killed"])
def test_a_repository_submit_and_list_are_byte_identical(api, state):
    if state != "on":
        api.turn_off(state)

    response = _post(_repository_body())
    request_id = _json(response)["request_id"]

    assert response["statusCode"] == 201
    assert response["body"] == (
        '{"request_id": "%s", "status": "awaiting_approval", "route": "approval", '
        '"organization_id": "10000001", "organization_login": "acmesecurity", "repository_id": "R_1", '
        '"repository_name": "acmesecurity/repo-one", "role": "write", "github_login": "octo", '
        '"requested_duration_hours": 4, "approved_duration_hours": 4, "replayed": false}' % request_id
    )
    requested_at = api.raw_row(request_id, "INTENT")["requested_at"].replace("Z", "+00:00")
    assert _get("/v1/github/requests")["body"] == (
        '{"requests": [{"request_id": "%s", "organization_id": "10000001", '
        '"organization_login": "acmesecurity", "repository_id": "R_1", '
        '"repository_name": "acmesecurity/repo-one", "role": "write", "status": "awaiting_approval", '
        '"status_reason": null, "source": "web", "requested_at": "%s", "requested_duration_hours": 4, '
        '"approved_duration_hours": 4, "expires_at": null}], "count": 1, "truncated": false}'
        % (request_id, requested_at)
    )


def test_the_list_of_teams_answers_busy_on_an_unexpected_failure(api, monkeypatch, caplog):
    def fail(**_kwargs):
        raise RuntimeError("boom-detail")

    monkeypatch.setattr(handler, "web_boundary_deps", fail)

    response = _get("/v1/github/teams")

    assert (response["statusCode"], _json(response)["code"]) == (503, "github_busy")
    assert "boom-detail" not in response["body"]
    assert "github_jit.web.unexpected_failure route=teams exception_class=RuntimeError" in caplog.text


@pytest.mark.parametrize("cause", CAUSES)
def test_the_list_of_teams_logs_why_it_is_unavailable(api, monkeypatch, caplog, cause):
    with monkeypatch.context() as broken:
        _break_list(api, broken, CAUSES[cause])
        caplog.clear()

        response = _get("/v1/github/teams")

    assert (response["statusCode"], _json(response)["code"]) == (503, "github_catalog_unavailable")
    assert_log_says(caplog, f"github_jit.web.team_list_unavailable cause={cause}")
    assert_log_holds_no_names(caplog)


# -- the list follows the access rules -----------------------------------------


def _listed() -> list[str]:
    response = _get("/v1/github/teams")
    assert response["statusCode"] == 200, response
    return [team["team_id"] for team in _json(response)["teams"]]


@pytest.mark.parametrize(
    ("rules", "listed"), [(RULED, [TEAM, "8"]), (EVERY_TEAM, list(RULED_TEAMS))], ids=["ruled", "every_team"]
)
def test_the_list_follows_the_rules(api, rules, listed):
    api.publish(*ruled_teams(), at=api.now + timedelta(seconds=1))
    api.team_inputs = _inputs(rules=rules)

    assert _listed() == listed


def test_the_list_agrees_with_the_submit(api):
    api.publish(*ruled_teams(), at=api.now + timedelta(seconds=1))
    api.team_inputs = _inputs(rules=RULED)
    listed = set(_listed())

    for team_id in RULED_TEAMS:
        answer = _post(_team_body(team_id=team_id), key=f"agreement-key-{team_id:0>4}")

        assert (team_id in listed) == (INELIGIBLE not in answer["body"]), (team_id, answer)
    assert api.stored_intents() == len(listed)


def test_an_inactive_person_sees_no_teams(api):
    api.team_inputs = _inputs(rules=EVERY_TEAM, group_ids=None)

    assert _listed() == []


@pytest.mark.parametrize("error", [RuntimeError, LookupError, KeyError])
def test_unreadable_rules_never_show_an_unfiltered_list(api, monkeypatch, caplog, error):
    def broken(**kwargs):
        raise error("secret-detail")

    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", broken)

    response = _get("/v1/github/teams")

    assert (response["statusCode"], _json(response)["code"]) == (503, "github_busy")
    assert "teams" not in _json(response)
    assert "secret-detail" not in caplog.text


def test_a_held_team_no_rule_opens_is_left_out(api):
    api.hold_temporary()
    members = standard_members(standard_teams())
    members[int(TEAM)] = [int(USER_ID)]
    run(api.catalog, FakeGitHub(members=members), now=api.now + timedelta(seconds=1))
    api.team_inputs = _inputs(rules=[_rule(accounts=["8"])])

    assert _listed() == ["8"]


def test_the_rules_are_loaded_once(api):
    api.publish(*ruled_teams(), at=api.now + timedelta(seconds=1))
    api.team_inputs = _inputs(rules=EVERY_TEAM)
    api.loaded.clear()

    assert len(_listed()) == 4

    (load,) = api.loaded
    assert (load["role"], load["provider"]) == ("member", "github-team")
    assert load["requester_email"] == api.resolved[-1][0]
