"""The GitHub calls behind team requests.

Anything incomplete, unexpected or mistyped is "unknown" (``None``), never
"absent" and never "success". The transport is ``test_client.py``'s fake
opener, so assertions are on the real requests the client built.
"""

from __future__ import annotations

import ast
import json
from collections import Counter
from pathlib import Path

import pytest
from src.github_jit import client as client_module
from src.github_jit import team_client
from src.github_jit.client import (
    GITHUB_GRAPHQL_URL,
    GITHUB_REST_BASE,
    MAX_GET_ATTEMPTS,
    ApiResult,
    CallOutcome,
)
from src.github_jit.config import GitHubJitConfig
from src.github_jit.team_client import (
    all_direct_members,
    direct_member_ids,
    is_direct_member,
    list_teams,
    membership_state,
    parse_team,
    team_with_ancestors,
)
from src.github_jit.team_policy import TeamFacts, block_reason

from tests.github_jit.test_client import FakeOpener, FakeResponse, http_error, json_response, make_client

ORG = "10000001"
LOGIN = "acme"


@pytest.fixture
def config() -> GitHubJitConfig:
    return GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)


def client_for(config, *script):
    opener = FakeOpener(*script)
    return make_client(config, opener), opener


def row(team_id=7, *, name="FinOps", slug="finops", privacy="closed", team_type="organization", parent=None):
    return {
        "id": team_id,
        "name": name,
        "slug": slug,
        "privacy": privacy,
        "type": team_type,
        "parent": None if parent is None else {"id": parent},
    }


# ---------------------------------------------------------------------------
# The five client calls
# ---------------------------------------------------------------------------

_MEMBERSHIP = f"{GITHUB_REST_BASE}/organizations/{ORG}/team/7/memberships/a%2Fb"

_CALLS = [
    ("get_team", {"organization_id": ORG, "team_id": 7}, "GET", f"{GITHUB_REST_BASE}/organizations/{ORG}/team/7", None),
    (
        "get_org_membership",
        {"organization_login": "ac/me", "username": "a/b"},
        "GET",
        f"{GITHUB_REST_BASE}/orgs/ac%2Fme/memberships/a%2Fb",
        None,
    ),
    (
        "add_team_member",
        {"organization_id": ORG, "team_id": 7, "username": "a/b"},
        "PUT",
        _MEMBERSHIP,
        b'{"role":"member"}',
    ),
    ("remove_team_member", {"organization_id": ORG, "team_id": 7, "username": "a/b"}, "DELETE", _MEMBERSHIP, None),
    ("get_team_membership", {"organization_id": ORG, "team_id": 7, "username": "a/b"}, "GET", _MEMBERSHIP, None),
    (
        "cancel_org_invitation",
        {"organization_login": "ac/me", "invitation_id": 55},
        "DELETE",
        f"{GITHUB_REST_BASE}/orgs/ac%2Fme/invitations/55",
        None,
    ),
]


@pytest.mark.parametrize(("name", "kwargs", "method", "url", "body"), _CALLS, ids=[c[0] for c in _CALLS])
def test_exact_requests(config, name, kwargs, method, url, body):
    client, opener = client_for(config, json_response(200, {"state": "active"}))

    result = getattr(client, name)(**kwargs)

    request = opener.only_request
    assert (request.get_method(), request.full_url, request.data) == (method, url, body)
    assert result.outcome is CallOutcome.SUCCESS
    assert result.data == {"state": "active"}


# Anything but a positive int or plain ASCII digits. ``int()`` would take most.
_BAD_IDS = ("x", "1/2", None, True, 1.5, " 7 ", "\t7", "7\n", "007", "+7", "1_2", "\uff17", "\u0667", "-7", "0", 0, -7)


@pytest.mark.parametrize(
    ("name", "field", "bad"),
    [
        (name, field, bad)
        for name, kwargs, *_ in _CALLS
        for field in kwargs
        for bad in (_BAD_IDS if field.endswith("_id") else ("", ".", "..", None, 5))
    ],
)
def test_a_bad_id_or_login_sends_nothing(config, name, field, bad):
    client, opener = client_for(config, json_response(200, {}))
    kwargs = next(c[1] for c in _CALLS if c[0] == name)

    result = getattr(client, name)(**{**kwargs, field: bad})

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == f"invalid_{field}"
    assert opener.requests == []


@pytest.mark.parametrize("name", ["add_team_member", "remove_team_member", "cancel_org_invitation"])
def test_writes_are_never_retried(config, name):
    client, opener = client_for(config, http_error(502))
    kwargs = next(c[1] for c in _CALLS if c[0] == name)

    result = getattr(client, name)(**kwargs)

    assert result.outcome is CallOutcome.UNKNOWN
    assert len(opener.requests) == 1


@pytest.mark.parametrize("name", ["remove_team_member", "cancel_org_invitation"])
def test_a_204_is_success_and_a_404_is_unknown(config, name):
    kwargs = next(c[1] for c in _CALLS if c[0] == name)
    client, _ = client_for(config, FakeResponse(204, b""))
    assert getattr(client, name)(**kwargs).outcome is CallOutcome.SUCCESS
    client, _ = client_for(config, http_error(404))
    assert getattr(client, name)(**kwargs).outcome is CallOutcome.UNKNOWN


# ---------------------------------------------------------------------------
# The only team writes (source scan)
# ---------------------------------------------------------------------------


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SENDERS = {"_json_call", "_attempt", "_attempt_with_safe_retries", "Request"}


def _parse(module):
    """The tree of ``module`` with docstrings removed."""
    tree = ast.parse(Path(module.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, *_FUNCTIONS)):
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                node.body = node.body[1:] or [ast.Pass()]
    return tree


def _strings(node) -> list[str]:
    values = [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes))]
    return [v.decode() if isinstance(v, bytes) else v for v in values]


def _writes(node, owner=None):
    """``(innermost function, method, call)`` for every call that is not
    provably a GET. A method that cannot be read here is ``?``."""
    if isinstance(node, _FUNCTIONS):
        owner = node
    if isinstance(node, ast.Call):
        name = getattr(node.func, "attr", getattr(node.func, "id", None))
        keywords = {k.arg: k.value for k in node.keywords}
        method = keywords.get("method")
        if method is not None or name in _SENDERS:
            value = method.value if isinstance(method, ast.Constant) else "?"
            if None in keywords:  # ``**kwargs`` can carry any method
                value = "?"
            if value != "GET":
                yield owner, value, node
    for child in ast.iter_child_nodes(node):
        yield from _writes(child, owner)


def test_the_only_team_writes():
    tree = _parse(client_module)
    writes = list(_writes(tree))

    # Exhaustive and counted, so a new write anywhere has to be listed here.
    assert Counter((f.name, m) for f, m, _ in writes) == Counter(
        [
            ("put_collaborator_permission", "PUT"),
            ("delete_collaborator", "DELETE"),
            ("delete_repository_invitation", "DELETE"),
            ("create_installation_access_token", "POST"),
            ("execute_graphql", "POST"),
            ("add_team_member", "PUT"),
            ("remove_team_member", "DELETE"),
            ("cancel_org_invitation", "DELETE"),
            # pass-through of the caller's method
            ("_json_call", "?"),
            ("_attempt_with_safe_retries", "?"),
            ("_attempt", "?"),
        ]
    )
    team_writes = {
        (f.name, m)
        for f, m, _ in writes
        if m != "?"
        and any(word in text for text in _strings(f) for word in ("team", "invitations", "memberships"))
        and not any("/repos/" in text for text in _strings(f))
    }
    assert team_writes == {
        ("add_team_member", "PUT"),
        ("remove_team_member", "DELETE"),
        ("cancel_org_invitation", "DELETE"),
    }

    # The add can only ever ask for a member: a constant body, no role to pass.
    [(add, _, call)] = [w for w in writes if w[0].name == "add_team_member"]
    body = next(k.value for k in call.keywords if k.arg == "body")
    assert isinstance(body, ast.Constant) and body.value == b'{"role":"member"}'
    args = add.args
    assert [a.arg for a in (*args.posonlyargs, *args.args)] == ["self"]
    assert [a.arg for a in args.kwonlyargs] == ["organization_id", "team_id", "username"]
    assert args.vararg is None and args.kwarg is None

    team_tree = _parse(team_client)
    assert not list(_writes(team_tree))
    used = {n.attr for n in ast.walk(team_tree) if isinstance(n, ast.Attribute)}
    assert not used & {"add_team_member", "remove_team_member", "cancel_org_invitation", "_json_call", "urllib"}
    assert not any("maintainer" in text for text in _strings(tree) + _strings(team_tree))


# ---------------------------------------------------------------------------
# membership_state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["active", "pending"])
def test_membership_state_reads_the_two_known_states(state):
    assert membership_state(ApiResult(CallOutcome.SUCCESS, data={"state": state})) == state


@pytest.mark.parametrize(
    "data",
    [None, {}, {"state": "Active"}, {"state": "invited"}, {"state": True}, {"state": ["active"]}, ["active"], "active"],
)
def test_any_other_body_is_unknown(data):
    assert membership_state(ApiResult(CallOutcome.SUCCESS, data=data)) == "unknown"


@pytest.mark.parametrize(
    "outcome",
    [CallOutcome.UNKNOWN, CallOutcome.REJECTED, CallOutcome.NOT_ATTEMPTED, CallOutcome.INVITATION],
)
def test_a_call_that_did_not_succeed_is_unknown_whatever_the_body_says(outcome):
    assert membership_state(ApiResult(outcome, data={"state": "active"})) == "unknown"


@pytest.mark.parametrize("state", ["pending", "something-new"])
def test_an_add_that_is_not_active_is_never_active(config, state):
    client, _ = client_for(config, json_response(200, {"state": state, "role": "member"}))

    result = client.add_team_member(organization_id=ORG, team_id=7, username="octocat")

    assert membership_state(result) != "active"


# ---------------------------------------------------------------------------
# parse_team
# ---------------------------------------------------------------------------


def test_parse_team_reads_a_row():
    assert parse_team(row(parent=3)) == TeamFacts(7, "FinOps", "finops", "closed", "organization", 3)
    assert parse_team(row()).parent_id is None


_BAD_ROWS = [
    None,
    [],
    *({k: v for k, v in row().items() if k != missing} for missing in row()),
    *({**row(), field: value} for field in ("name", "slug", "privacy", "type") for value in ("", None, 1)),
    *({**row(), "id": value} for value in (True, "7", 7.0, None)),
    *({**row(), "parent": value} for value in (3, False, {}, {"id": "3"}, {"id": True}, [])),
]


@pytest.mark.parametrize("bad", _BAD_ROWS)
def test_a_row_with_a_missing_or_mistyped_fact_is_not_parsed(bad):
    assert parse_team(bad) is None


# ---------------------------------------------------------------------------
# list_teams
# ---------------------------------------------------------------------------


def _next(page: int) -> dict:
    return {"Link": f'<{GITHUB_REST_BASE}/orgs/{LOGIN}/teams?per_page=100&page={page}>; rel="next"'}


def test_list_teams_reads_every_page(config):
    client, opener = client_for(
        config, json_response(200, [row(7, parent=8)], _next(2)), json_response(200, [row(8), row(8)])
    )

    teams = list_teams(client, organization_login=LOGIN)

    assert set(teams) == {7, 8}
    assert teams[7].parent_id == 8
    assert opener.requests[0].full_url == f"{GITHUB_REST_BASE}/orgs/{LOGIN}/teams?per_page=100"


@pytest.mark.parametrize(
    "script",
    [
        (json_response(200, [row(7)], _next(2)), http_error(403)),
        (json_response(200, [row(7, parent=99)]),),
        (json_response(200, [row(7), {"id": 8}]),),
        (json_response(200, [row(7), row(7, privacy="secret")]),),
        (json_response(200, {"message": "no"}),),
        (json_response(200, []),),
        (http_error(404),),
    ],
    ids=[
        "failed_second_page",
        "missing_parent",
        "bad_row",
        "conflicting_duplicate",
        "not_a_list",
        "empty",
        "not_found",
    ],
)
def test_a_partial_team_list_is_none(config, script):
    client, _ = client_for(config, *script)

    assert list_teams(client, organization_login=LOGIN) is None


@pytest.mark.parametrize("login", ["", ".", "..", None])
def test_listing_with_a_bad_login_sends_nothing(config, login):
    client, opener = client_for(config, json_response(200, []))

    assert list_teams(client, organization_login=login) is None
    assert opener.requests == []


# ---------------------------------------------------------------------------
# team_with_ancestors
# ---------------------------------------------------------------------------


def _chain(parents: int):
    """Team 1 and ``parents`` teams above it, in the order they are read."""
    return [json_response(200, row(i, parent=i + 1 if i <= parents else None)) for i in range(1, parents + 2)]


def test_the_parent_chain_is_read_by_id(config):
    client, opener = client_for(config, *_chain(2))

    teams = team_with_ancestors(client, organization_id=ORG, team_id=1)

    assert set(teams) == {1, 2, 3}
    assert [r.full_url.rsplit("/", 1)[1] for r in opener.requests] == ["1", "2", "3"]


def test_the_parent_chain_is_bounded(config):
    client, opener = client_for(config, json_response(200, row(1, parent=2)), json_response(200, row(2, parent=1)))

    teams = team_with_ancestors(client, organization_id=ORG, team_id=1)

    assert len(opener.requests) == 2
    assert block_reason(1, teams) == "ancestors_unresolved"


def test_twenty_parents_are_read_and_twenty_one_are_unknown(config):
    client, _ = client_for(config, *_chain(20))
    assert len(team_with_ancestors(client, organization_id=ORG, team_id=1)) == 21

    client, opener = client_for(config, *_chain(21))
    assert team_with_ancestors(client, organization_id=ORG, team_id=1) is None
    assert len(opener.requests) == 21


@pytest.mark.parametrize(
    "second",
    [http_error(404), json_response(200, {"id": 2}), json_response(200, row(3))],
    ids=["unreadable", "unparsable", "another_id"],
)
def test_a_parent_that_cannot_be_trusted_is_unknown(config, second):
    client, _ = client_for(config, json_response(200, row(1, parent=2)), second)

    assert team_with_ancestors(client, organization_id=ORG, team_id=1) is None


def test_a_team_answered_with_another_id_is_unknown(config):
    client, _ = client_for(config, json_response(200, row(2)))

    assert team_with_ancestors(client, organization_id=ORG, team_id=1) is None


# ---------------------------------------------------------------------------
# direct_member_ids
# ---------------------------------------------------------------------------

TEAM = TeamFacts(7, "FinOps", "finops", "closed", "organization", None)


def members_page(*ids, more=False, cursor=None, team_id=7, total=None, everyone=None):
    total = len(ids) if total is None else total
    return {
        "databaseId": team_id,
        "everyone": {"totalCount": total if everyone is None else everyone},
        "members": {
            "totalCount": total,
            "nodes": [{"databaseId": i} for i in ids],
            "pageInfo": {"hasNextPage": more, "endCursor": cursor},
        },
    }


def team_answer(team):
    return json_response(200, {"data": {"organization": {"team": team}}})


def test_direct_members_reads_every_page(config):
    client, opener = client_for(
        config, team_answer(members_page(1, 2, more=True, cursor="c1", total=3)), team_answer(members_page(3, total=3))
    )

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) == frozenset({"1", "2", "3"})

    sent = [json.loads(r.data) for r in opener.requests]
    assert [r.full_url for r in opener.requests] == [GITHUB_GRAPHQL_URL] * 2
    assert "membership: IMMEDIATE" in sent[0]["query"]
    assert "nodes { databaseId }" in sent[0]["query"]
    assert [s["variables"] for s in sent] == [
        {"login": LOGIN, "slug": "finops", "after": None},
        {"login": LOGIN, "slug": "finops", "after": "c1"},
    ]


def test_a_present_team_without_members_is_an_empty_set(config):
    client, _ = client_for(config, team_answer(members_page()))

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) == frozenset()


@pytest.mark.parametrize(
    "answer",
    [
        team_answer(None),
        json_response(200, {"data": {"organization": None}}),
        json_response(200, {"data": {"organization": {"team": members_page(1)}}, "errors": [{"type": "FORBIDDEN"}]}),
        http_error(403),
    ],
    ids=["no_team", "no_organization", "errors_with_data", "refused"],
)
def test_a_team_missing_from_graphql_is_unknown(config, answer):
    client, _ = client_for(config, answer)

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None


@pytest.mark.parametrize("team_id", [8, None, "7"])
def test_a_renamed_slug_is_not_trusted(config, team_id):
    client, _ = client_for(config, team_answer(members_page(1, team_id=team_id)))

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None


def test_the_team_id_is_checked_on_every_page(config):
    client, _ = client_for(
        config, team_answer(members_page(1, more=True, cursor="c1")), team_answer(members_page(2, team_id=8))
    )

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None


def _with(page: dict, **members) -> dict:
    return {**page, "members": {**page["members"], **members}}


_BAD_MEMBER_PAGES = [
    _with(members_page(), nodes=[None]),
    _with(members_page(), nodes=[{}]),
    _with(members_page(), nodes=[{"databaseId": "1"}]),
    _with(members_page(), nodes=[{"databaseId": True}]),
    _with(members_page(), nodes=None),
    _with(members_page(), nodes={}),
    _with(members_page(), nodes=""),
    _with(members_page(1), pageInfo={}),
    _with(members_page(1), pageInfo={"hasNextPage": None}),
    _with(members_page(1), pageInfo={"hasNextPage": 0}),
    members_page(1, more=True, cursor=None),
    members_page(1, more=True, cursor=""),
    members_page(1, more=True, cursor=5),
    {"databaseId": 7, "members": None},
]


@pytest.mark.parametrize("page", _BAD_MEMBER_PAGES)
def test_an_incomplete_member_page_is_unknown(config, page):
    # The second answer is good: a walk that skipped the fault would succeed.
    client, _ = client_for(config, team_answer(page), team_answer(members_page(2)))

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None


def test_a_repeated_cursor_is_unknown_at_once(config):
    client, opener = client_for(config, team_answer(members_page(1, more=True, cursor="c1")))

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None
    assert len(opener.requests) == 2


# ---------------------------------------------------------------------------
# all_direct_members
# ---------------------------------------------------------------------------


def teams_answer(*teams, more=False, cursor=None):
    page = {"nodes": list(teams), "pageInfo": {"hasNextPage": more, "endCursor": cursor}}
    return json_response(200, {"data": {"organization": {"teams": page}}})


def test_all_direct_members_is_keyed_by_team_id(config):
    client, opener = client_for(
        config,
        teams_answer(members_page(1, team_id=10), members_page(team_id=11), more=True, cursor="c1"),
        teams_answer(members_page(2, team_id=12, more=True, cursor="m1")),
    )

    assert all_direct_members(client, organization_login=LOGIN) == {
        10: frozenset({"1"}),
        11: frozenset(),
        12: None,
    }
    sent = [json.loads(r.data) for r in opener.requests]
    assert "membership: IMMEDIATE" in sent[0]["query"]
    # Half a page of teams: a page of 100 ran close to the HTTP timeout.
    assert "teams(first: 50, after: $after)" in sent[0]["query"]
    assert "members(first: 100, membership: IMMEDIATE)" in sent[0]["query"]
    assert [s["variables"] for s in sent] == [{"login": LOGIN, "after": None}, {"login": LOGIN, "after": "c1"}]


def teams_nodes(nodes):
    page = {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": None}}
    return json_response(200, {"data": {"organization": {"teams": page}}})


_GOOD = members_page(1, team_id=10)


@pytest.mark.parametrize(
    "script",
    [
        (teams_answer(_GOOD, more=True, cursor="c1"), http_error(403)),
        (teams_answer(_GOOD, None),),
        (teams_answer(_GOOD, members_page(team_id=None)),),
        (teams_answer(_GOOD, {"databaseId": 11, "members": None}),),
        (teams_answer(_GOOD, _with(members_page(team_id=11), nodes=[None])),),
        (teams_answer(_GOOD, _with(members_page(team_id=11), nodes={})),),
        (teams_answer(_GOOD, _with(members_page(team_id=11), nodes="")),),
        (teams_nodes({}),),
        (teams_nodes(""),),
        (teams_answer(_GOOD, _with(members_page(team_id=11), pageInfo={})),),
        (teams_answer(_GOOD, members_page(2, team_id=10)),),
        (teams_answer(_GOOD, _with(members_page(1, team_id=11), pageInfo={"hasNextPage": None})),),
        (teams_answer(_GOOD, more=True, cursor=None), teams_answer()),
        (teams_answer(more=True, cursor="c1"),),
        (teams_answer(_GOOD, more=None), teams_answer()),
        (json_response(200, {"data": {"organization": None}}),),
        (json_response(200, {"data": {"organization": {"teams": None}}}),),
    ],
    ids=[
        "failed_second_page",
        "null_team",
        "no_team_id",
        "no_members",
        "null_member",
        "members_empty_object",
        "members_empty_string",
        "teams_empty_object",
        "teams_empty_string",
        "no_member_page_info",
        "duplicate_team",
        "nested_null_has_next_page",
        "missing_cursor",
        "repeated_cursor",
        "no_has_next_page",
        "no_organization",
        "no_teams",
    ],
)
def test_an_incomplete_walk_is_none(config, script):
    client, _ = client_for(config, *script)

    assert all_direct_members(client, organization_login=LOGIN) is None


# ---------------------------------------------------------------------------
# totalCount: a list that disagrees with its own count is unknown
# ---------------------------------------------------------------------------


def _without_total(page: dict) -> dict:
    return {**page, "members": {k: v for k, v in page["members"].items() if k != "totalCount"}}


def _bad_counts(team_id):
    page = members_page(1, team_id=team_id)
    return [_without_total(page), *(_with(page, totalCount=value) for value in (None, "1", True, 1.0, 0, 2))]


@pytest.mark.parametrize("page", _bad_counts(7))
def test_a_count_that_disagrees_is_unknown(config, page):
    client, _ = client_for(config, team_answer(page))

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None


@pytest.mark.parametrize(
    "pages",
    [
        (members_page(1, more=True, cursor="c1", total=3), members_page(2, total=2)),
        (members_page(1, more=True, cursor="c1", total=2), members_page(1, total=2)),
        (members_page(1, more=True, cursor="c1", total=3), members_page(2, total=3)),
    ],
    ids=["count_changes", "member_repeated", "member_missing"],
)
def test_a_paged_walk_must_match_one_count(config, pages):
    client, _ = client_for(config, *(team_answer(page) for page in pages))

    assert direct_member_ids(client, organization_login=LOGIN, team=TEAM) is None


@pytest.mark.parametrize("page", _bad_counts(11))
def test_in_the_full_walk_a_bad_count_hides_only_that_team(config, page):
    client, opener = client_for(config, teams_answer(_GOOD, page))

    assert all_direct_members(client, organization_login=LOGIN) == {10: frozenset({"1"}), 11: None}
    assert "totalCount" in json.loads(opener.only_request.data)["query"]


# ---------------------------------------------------------------------------
# is_direct_member: the only answer that may prove absence
# ---------------------------------------------------------------------------


def ask(client, user_id="1"):
    return is_direct_member(
        client, organization_id=ORG, organization_login=LOGIN, team=TEAM, user_id=user_id, username="octocat"
    )


def only_reads(opener) -> None:
    for request in opener.requests:
        if request.get_method() != "GET":
            assert (request.get_method(), request.full_url) == ("POST", GITHUB_GRAPHQL_URL)
            assert json.loads(request.data)["query"].lstrip().startswith("query(")


def methods(opener) -> list[str]:
    return [request.get_method() for request in opener.requests]


_HIDDEN_OR_EMPTY = team_answer(members_page(everyone=0))


def test_a_listed_user_is_a_member(config):
    client, opener = client_for(config, team_answer(members_page(1, 2)))

    assert ask(client) is True
    query = json.loads(opener.only_request.data)["query"]
    assert "everyone: members(first: 1, membership: ALL) { totalCount }" in query


def test_a_listed_user_is_found_on_a_later_page(config):
    client, _ = client_for(
        config,
        team_answer(members_page(2, more=True, cursor="c1", total=2)),
        team_answer(members_page(1, total=2)),
    )

    assert ask(client) is True


@pytest.mark.parametrize(
    "page", [members_page(2), members_page(everyone=3)], ids=["other_members", "only_nested_members_visible"]
)
def test_absence_is_proven_by_a_list_that_shows_members(config, page):
    client, opener = client_for(config, team_answer(page))

    assert ask(client) is False
    assert methods(opener) == ["POST"]


def test_an_empty_team_needs_a_404_and_a_readable_team(config):
    client, opener = client_for(config, _HIDDEN_OR_EMPTY, http_error(404), json_response(200, row(7)))

    assert ask(client) is False
    assert [(r.get_method(), r.full_url) for r in opener.requests[1:]] == [
        ("GET", f"{GITHUB_REST_BASE}/organizations/{ORG}/team/7/memberships/octocat"),
        ("GET", f"{GITHUB_REST_BASE}/organizations/{ORG}/team/7"),
    ]
    only_reads(opener)


@pytest.mark.parametrize(
    "team_read",
    [http_error(404), http_error(403), json_response(200, row(8)), json_response(200, {"id": 7})],
    ids=["gone", "forbidden", "another_id", "unparsable"],
)
def test_a_404_while_the_team_is_unreadable_proves_nothing(config, team_read):
    client, opener = client_for(config, _HIDDEN_OR_EMPTY, http_error(404), team_read)

    assert ask(client) is None
    only_reads(opener)


@pytest.mark.parametrize(
    ("membership", "attempts"),
    [
        (json_response(200, {"state": "active"}), 1),
        (json_response(200, {"state": "pending"}), 1),
        (http_error(403), 1),
        (http_error(502), MAX_GET_ATTEMPTS),
        (TimeoutError(), MAX_GET_ATTEMPTS),
    ],
    ids=["active", "pending", "forbidden", "server_error", "timeout"],
)
def test_an_empty_team_without_a_404_is_unknown(config, membership, attempts):
    # A readable team comes next: only the membership answer may decide.
    script = [membership] * attempts + [json_response(200, row(7))]
    client, opener = client_for(config, _HIDDEN_OR_EMPTY, *script)

    assert ask(client) is None
    assert set(methods(opener)[1:]) == {"GET"}
    assert all(r.full_url.endswith("/memberships/octocat") for r in opener.requests[1:])
    only_reads(opener)


@pytest.mark.parametrize(
    "page",
    [
        {**members_page(1), "everyone": None},
        {k: v for k, v in members_page(1).items() if k != "everyone"},
        members_page(1, everyone="1"),
        members_page(1, everyone=True),
        members_page(1, everyone=0),
        members_page(2, 3, everyone=1),
        members_page(1, total=2),
    ],
    ids=["null", "missing", "string", "bool", "below_listed_user", "below_other_members", "walk_unknown"],
)
def test_counts_that_cannot_be_trusted_are_unknown(config, page):
    client, opener = client_for(config, team_answer(page), http_error(404), json_response(200, row(7)))

    assert ask(client) is None
    assert methods(opener) == ["POST"]


@pytest.mark.parametrize("user_id", [1, None, "", "x", "1\n", " 1", "01", "0", "\uff11"])
def test_a_user_id_that_is_not_plain_digits_is_unknown(config, user_id):
    client, opener = client_for(config, team_answer(members_page(2)))

    assert ask(client, user_id) is None
    assert opener.requests == []
