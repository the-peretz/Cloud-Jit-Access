"""The read-only team probe (team requests, release 0). Offline: the opener is faked."""

import email.message
import json
import logging
import subprocess
import sys
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import github_jit_probe as base
from scripts import github_team_probe as probe
from src.github_jit import team_policy
from src.github_jit.team_policy import PINNED_TEAM_IDS

ORG_ID = "10000001"
ORG_LOGIN = "acmesecurity"
LOGIN = "octo-person"
TOKEN = "probe-token"
ROOT = Path(__file__).resolve().parents[2]


def team_row(team_id, name, *, privacy="closed", team_type="organization", parent=None):
    return {
        "id": team_id,
        "name": name,
        "slug": name.lower().replace(" ", "-"),
        "privacy": privacy,
        "type": team_type,
        "parent": None if parent is None else {"id": parent},
    }


def gql_team(team_id, logins, *, total=None, more=False):
    return {
        "databaseId": team_id,
        "members": {
            "totalCount": len(logins) if total is None else total,
            "pageInfo": {"hasNextPage": more},
            "nodes": [{"login": login} for login in logins],
        },
    }


def gql_page(nodes, *, cursor=None, cost=1):
    return {
        "data": {
            "rateLimit": {"cost": cost},
            "organization": {
                "teams": {"nodes": nodes, "pageInfo": {"hasNextPage": cursor is not None, "endCursor": cursor}}
            },
        }
    }


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return json.dumps(self._payload).encode("utf-8")


class FakeGitHub:
    """Stands in for ``_OPENER.open``. An ``int`` in place of a payload raises
    that HTTP status, with the request URL in the error as urllib does."""

    def __init__(self):
        self.rest_pages = [
            [team_row(100, "DevOps"), team_row(200, "FinOps"), team_row(300, "Hidden", privacy="secret")],
            [
                team_row(400, "Corp", team_type="enterprise"),
                team_row(80000001, "gate-keepers-new"),
                team_row(80000035, "GH-Admins"),
            ],
        ]
        self.gql = [
            gql_page(
                [
                    gql_team(100, [LOGIN, "other-octo"]),
                    gql_team(200, ["third-octo"]),
                    gql_team(300, []),
                    gql_team(400, []),
                    gql_team(80000001, []),
                    gql_team(80000035, []),
                ]
            )
        ]
        self.team_by_id = None
        self.memberships = {(100, LOGIN): {"state": "active", "role": "member"}}
        self.org_membership = {"state": "active"}
        self.requests = []

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        url = urllib.parse.urlparse(request.full_url)
        payload = self._route(request, url)
        if isinstance(payload, int):
            raise urllib.error.HTTPError(request.full_url, payload, "nope", email.message.Message(), None)
        return _Response(payload)

    def _route(self, request, url):
        parts = url.path.strip("/").split("/")
        if parts == ["graphql"]:
            after = json.loads(request.data)["variables"]["after"]
            return self.gql[0 if after is None else int(after)]
        if parts == ["orgs", ORG_LOGIN, "teams"]:
            page = int(urllib.parse.parse_qs(url.query)["page"][0])
            if page > len(self.rest_pages):
                return []
            return self.rest_pages[page - 1]
        if parts[:3] == ["organizations", ORG_ID, "team"] and len(parts) == 4:
            team_id = int(parts[3])
            if self.team_by_id is not None:
                return self.team_by_id
            return {"id": team_id}
        if parts[:3] == ["organizations", ORG_ID, "team"] and parts[4] == "memberships":
            return self.memberships.get((int(parts[3]), parts[5]), 404)
        if parts[:3] == ["orgs", ORG_LOGIN, "memberships"]:
            return self.org_membership
        raise AssertionError("unexpected request path")


def run(fake):
    with patch.object(base._OPENER, "open", side_effect=fake):
        return probe.run_probe(token=TOKEN, organization_id=ORG_ID, organization_login=ORG_LOGIN)


def run_main(fake, monkeypatch):
    for name in ("SSM_GITHUB_JIT_PROBE_TOKEN", f"SSM_GITHUB_JIT_PROBE_TOKEN_{ORG_ID}"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv(f"GITHUB_JIT_PROBE_TOKEN_{ORG_ID}", raising=False)
    monkeypatch.setenv("GITHUB_JIT_PROBE_TOKEN", TOKEN)
    with patch.object(base._OPENER, "open", side_effect=fake):
        return probe.main(["--organization-id", ORG_ID, "--organization-login", ORG_LOGIN])


FULL_RESULT = {
    "teams_listed": 6,
    "secret_teams_listed": 1,
    "enterprise_teams_listed": 1,
    "requestable_teams": 2,
    "pinned_ids_missing": sorted(set(PINNED_TEAM_IDS) - {80000001, 80000035}),
    "pinned_ids_renamed": [80000001],
    "direct_members_query_ok": True,
    "max_direct_members": 2,
    "graphql_cost": 1,
    "team_by_id_ok": True,
    "membership_by_id_ok": True,
    "non_member_status": 404,
    "org_membership_ok": True,
}

LIST_KEYS = (
    "teams_listed",
    "secret_teams_listed",
    "enterprise_teams_listed",
    "requestable_teams",
    "pinned_ids_missing",
    "pinned_ids_renamed",
)
QUERY_KEYS = ("direct_members_query_ok", "max_direct_members", "graphql_cost")
PERSON_KEYS = ("membership_by_id_ok", "non_member_status", "org_membership_ok")
# Null whenever the requestable teams cannot be worked out.
MEMBER_KEYS = ("direct_members_query_ok", "max_direct_members")


def assert_null(result, *keys):
    """The named answers are ``None`` and every other one is as in the full run."""
    assert result == {**FULL_RESULT, **dict.fromkeys(keys)}


def test_the_probe_reports_every_answer(monkeypatch, capsys):
    assert run(FakeGitHub()) == FULL_RESULT
    assert run_main(FakeGitHub(), monkeypatch) == 0
    assert json.loads(capsys.readouterr().out) == FULL_RESULT


def test_the_membership_checks_use_one_direct_member_and_a_team_they_are_not_in():
    fake = FakeGitHub()
    run(fake)
    paths = [urllib.parse.urlparse(r.full_url).path for r in fake.requests]
    assert [p for p in paths if "memberships" in p] == [
        f"/organizations/{ORG_ID}/team/100/memberships/{LOGIN}",
        f"/organizations/{ORG_ID}/team/200/memberships/{LOGIN}",
        f"/orgs/{ORG_LOGIN}/memberships/{LOGIN}",
    ]


def test_a_refused_read_is_unknown_not_false(monkeypatch, capsys):
    fake = FakeGitHub()
    fake.gql = [403]
    assert run_main(fake, monkeypatch) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["direct_members_query_ok"] is None
    assert_null(result, *QUERY_KEYS, *PERSON_KEYS)


@pytest.mark.parametrize(
    "payload",
    [
        {**gql_page([gql_team(100, [LOGIN])]), "errors": [{"type": "FORBIDDEN"}]},
        {"data": {"organization": None}},
        gql_page([None]),
        gql_page([{"databaseId": 100, "members": None}]),
        gql_page([gql_team(100, [LOGIN, "other-octo"], total=1)]),
        gql_page([gql_team(100, [LOGIN], total=2)]),
    ],
    ids=["errors", "no-organization", "null-team", "null-members", "count-too-low", "count-without-a-page"],
)
def test_an_unusable_graphql_answer_is_unknown(payload):
    fake = FakeGitHub()
    fake.gql = [payload]
    assert_null(run(fake), *QUERY_KEYS, *PERSON_KEYS)


def test_a_team_larger_than_one_member_page_is_counted_in_full():
    fake = FakeGitHub()
    fake.gql[0]["data"]["organization"]["teams"]["nodes"][1] = gql_team(200, ["third-octo"], total=250, more=True)
    result = run(fake)
    assert result["max_direct_members"] == 250
    # 200's member page is incomplete, so it cannot be the "not in it" team.
    assert result["non_member_status"] is None


def test_the_team_query_is_followed_to_the_last_page():
    fake = FakeGitHub()
    nodes = fake.gql[0]["data"]["organization"]["teams"]["nodes"]
    fake.gql = [gql_page(nodes[1:], cursor="1", cost=1), gql_page(nodes[:1], cost=9)]
    assert run(fake) == FULL_RESULT


def test_a_failed_second_query_page_gives_no_maximum():
    fake = FakeGitHub()
    fake.gql = [gql_page(fake.gql[0]["data"]["organization"]["teams"]["nodes"], cursor="1"), 502]
    assert_null(run(fake), *QUERY_KEYS, *PERSON_KEYS)


def test_an_endless_team_query_gives_no_maximum():
    fake = FakeGitHub()
    fake.gql = [gql_page([gql_team(100, [LOGIN])], cursor="0")]
    assert_null(run(fake), *QUERY_KEYS, *PERSON_KEYS)


def test_a_team_missing_from_the_query_gives_no_maximum():
    fake = FakeGitHub()
    del fake.gql[0]["data"]["organization"]["teams"]["nodes"][3]
    assert_null(run(fake), "max_direct_members")


def _gql_nodes(fake):
    return fake.gql[0]["data"]["organization"]["teams"]["nodes"]


@pytest.mark.parametrize("no_teams", [False, True], ids=["every-team-empty", "no-teams"])
def test_a_query_that_shows_no_member_is_unknown_not_zero(no_teams, monkeypatch, capsys):
    fake = FakeGitHub()
    nodes = [] if no_teams else [gql_team(node["databaseId"], []) for node in _gql_nodes(fake)]
    fake.gql = [gql_page(nodes)]
    assert run_main(fake, monkeypatch) == 2
    result = json.loads(capsys.readouterr().out)
    assert_null(result, *MEMBER_KEYS, *PERSON_KEYS)
    assert result["graphql_cost"] == 1


def test_a_requestable_team_missing_from_the_query_is_unknown():
    fake = FakeGitHub()
    del _gql_nodes(fake)[1]
    assert_null(run(fake), *MEMBER_KEYS, "non_member_status")


def test_a_parent_missing_from_the_list_means_the_list_is_partial(monkeypatch, capsys):
    fake = FakeGitHub()
    # Team 400 is blocked anyway, so only the guard can null the count.
    fake.rest_pages[1][0]["parent"] = {"id": 999}
    assert run_main(fake, monkeypatch) == 2
    result = json.loads(capsys.readouterr().out)
    assert_null(result, "requestable_teams", "pinned_ids_missing", *MEMBER_KEYS)


def test_a_missing_parent_is_seen_even_when_another_row_lacks_a_block_fact():
    fake = FakeGitHub()
    fake.rest_pages[1][0]["parent"] = {"id": 999}
    del fake.rest_pages[0][0]["privacy"]
    assert run(fake)["pinned_ids_missing"] is None


def test_a_team_only_the_query_returns_means_the_list_is_partial(monkeypatch, capsys):
    fake = FakeGitHub()
    _gql_nodes(fake).append(gql_team(999, []))
    assert run_main(fake, monkeypatch) == 2
    result = json.loads(capsys.readouterr().out)
    assert_null(result, "requestable_teams", "pinned_ids_missing", *MEMBER_KEYS)


@pytest.mark.parametrize("page", [0, 1], ids=["first-page", "second-page"])
def test_a_partial_team_list_gives_no_list_answers(page):
    fake = FakeGitHub()
    fake.rest_pages[page] = 403
    result = run(fake)
    assert_null(result, *LIST_KEYS, *MEMBER_KEYS, "team_by_id_ok", *PERSON_KEYS)


def test_an_endless_team_list_gives_no_list_answers():
    fake = FakeGitHub()
    fake.rest_pages = [fake.rest_pages[0]] * (probe.MAX_PAGES + 1)
    assert_null(run(fake), *LIST_KEYS, *MEMBER_KEYS, "team_by_id_ok", *PERSON_KEYS)


@pytest.mark.parametrize("field", ["id", "name", "slug"])
def test_a_team_row_without_an_identity_field_spoils_the_list(field):
    fake = FakeGitHub()
    del fake.rest_pages[0][0][field]
    assert_null(run(fake), *LIST_KEYS, *MEMBER_KEYS, "team_by_id_ok", *PERSON_KEYS)


@pytest.mark.parametrize(
    "field, unknown",
    [
        ("privacy", ("secret_teams_listed",)),
        ("type", ("enterprise_teams_listed",)),
        ("parent", ()),
    ],
)
def test_a_missing_field_is_unknown_not_a_blocked_team(field, unknown):
    fake = FakeGitHub()
    del fake.rest_pages[0][0][field]
    result = run(fake)
    # Without block facts no team is known to be requestable, so nobody is chosen.
    assert_null(result, "requestable_teams", *MEMBER_KEYS, *unknown, *PERSON_KEYS)


def test_a_team_with_a_child_is_not_used_for_the_non_member_check():
    fake = FakeGitHub()
    fake.rest_pages[1].append(team_row(500, "Sub", parent=200))
    fake.gql[0]["data"]["organization"]["teams"]["nodes"].append(gql_team(500, []))
    fake.memberships[(200, LOGIN)] = {"state": "active"}
    result = run(fake)
    paths = [urllib.parse.urlparse(r.full_url).path for r in fake.requests]
    assert f"/organizations/{ORG_ID}/team/200/memberships/{LOGIN}" not in paths
    assert result["non_member_status"] == 404


def test_with_no_team_the_person_is_not_in_the_status_is_unknown():
    fake = FakeGitHub()
    fake.gql[0]["data"]["organization"]["teams"]["nodes"][1] = gql_team(200, [LOGIN, "other-octo"])
    result = run(fake)
    assert_null(result, "non_member_status")


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_a_refused_non_member_check_is_unknown(status):
    fake = FakeGitHub()
    fake.memberships[(200, LOGIN)] = status
    assert_null(run(fake), "non_member_status")


def test_an_unexpected_membership_of_the_other_team_is_reported_as_200():
    fake = FakeGitHub()
    fake.memberships[(200, LOGIN)] = {"state": "active"}
    assert run(fake)["non_member_status"] == 200


def test_a_404_proves_nothing_when_the_membership_route_did_not_work():
    fake = FakeGitHub()
    fake.memberships = {}
    assert_null(run(fake), "membership_by_id_ok", "non_member_status")


def test_a_refused_id_route_is_unknown():
    fake = FakeGitHub()
    fake.team_by_id = 404
    assert_null(run(fake), "team_by_id_ok", "non_member_status")


def test_an_answer_that_contradicts_the_route_is_false_and_known(monkeypatch, capsys):
    fake = FakeGitHub()
    fake.org_membership = {}
    assert run_main(fake, monkeypatch) == 0
    assert json.loads(capsys.readouterr().out)["org_membership_ok"] is False


def test_a_refused_org_membership_is_unknown():
    fake = FakeGitHub()
    fake.org_membership = 403
    assert_null(run(fake), "org_membership_ok")


def _refuse(route):
    fake = FakeGitHub()
    if route == "list":
        fake.rest_pages[1] = 403
    elif route == "graphql":
        fake.gql = [403]
    elif route == "team":
        fake.team_by_id = 500
    elif route == "membership":
        fake.memberships = {(100, LOGIN): 403}
    elif route == "non-member":
        fake.memberships[(200, LOGIN)] = 500
    else:
        fake.org_membership = 403
    return fake


def _transport_error(request, timeout=None):
    raise urllib.error.URLError(f"cannot reach {request.full_url} {LOGIN} {TOKEN}")


@pytest.mark.parametrize("route", [None, "list", "graphql", "team", "membership", "non-member", "org", "transport"])
def test_the_output_has_no_login_or_token(route, monkeypatch, capsys, caplog):
    fake = FakeGitHub() if route is None else _transport_error if route == "transport" else _refuse(route)
    with caplog.at_level(logging.DEBUG):
        code = run_main(fake, monkeypatch)
    captured = capsys.readouterr()
    output = captured.out + captured.err + caplog.text
    assert code == (0 if route is None else 2)
    for secret in (LOGIN, "other-octo", "third-octo", TOKEN, "REDACTED"):
        assert secret not in output
    assert set(json.loads(captured.out)) == set(FULL_RESULT)


def test_an_unexpected_failure_prints_only_its_class(monkeypatch, capsys):
    def boom(**_kwargs):
        raise KeyError(f"{LOGIN} {TOKEN}")

    monkeypatch.setattr(probe, "run_probe", boom)
    assert run_main(FakeGitHub(), monkeypatch) == 2
    captured = capsys.readouterr()
    assert "KeyError" in captured.err
    assert LOGIN not in captured.err and TOKEN not in captured.err


def test_every_request_is_a_get_or_a_graphql_query():
    fake = FakeGitHub()
    run(fake)
    assert len(fake.requests) > 5
    for request in fake.requests:
        assert urllib.parse.urlparse(request.full_url).hostname == "api.github.com"
        if request.get_method() == "GET":
            assert request.data is None
            continue
        assert request.get_method() == "POST"
        assert request.full_url == base.GITHUB_GRAPHQL_URL
        document = json.loads(request.data)["query"]
        assert document.lstrip().startswith("query")
        base.assert_read_only_document(document)


def test_a_mutation_refusal_is_never_reported_as_an_unknown_answer(monkeypatch):
    monkeypatch.setattr(probe, "DIRECT_MEMBERS_QUERY", "mutation { x }")
    fake = FakeGitHub()
    with pytest.raises(base.MutationRefused):
        run_main(fake, monkeypatch)
    assert all(r.get_method() == "GET" for r in fake.requests)


def test_no_credential_makes_no_request(monkeypatch, capsys):
    monkeypatch.setattr(base, "_get_credential", lambda organization_id=None: None)
    fake = FakeGitHub()
    assert run_main(fake, monkeypatch) == 2
    assert fake.requests == []
    assert "GITHUB_JIT_PROBE_TOKEN" in capsys.readouterr().err


def test_without_the_team_policy_the_probe_says_why(monkeypatch, capsys):
    monkeypatch.setattr(team_policy, "NAME_RULES", None)

    assert run_main(FakeGitHub(), monkeypatch) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out)["requestable_teams"] is None
    assert "GITHUB_BLOCKED_TEAM_NAME_RULES" in captured.err


def test_the_script_runs_from_outside_the_repository(tmp_path):
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "github_team_probe.py"), "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
