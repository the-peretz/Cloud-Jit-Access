"""What GitHub says about teams and their members.

Read helpers over ``client.py``. Removal and approval decisions are made on
these answers, so anything incomplete, unexpected or mistyped is unknown
(``None``), never "absent" and never "success".
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from src.github_jit.client import (
    ApiResult,
    CallOutcome,
    GitHubApiClient,
    GraphQLPage,
    _is_path_name,
    _numeric_id,
    _segment,
)
from src.github_jit.team_policy import TeamFacts

_MAX_PARENTS = 20

# IMMEDIATE leaves out members who belong only through a child team. ``everyone``
# includes them: a count there shows that GitHub lets us see the team's members.
_TEAM_MEMBERS_QUERY = """
query($login: String!, $slug: String!, $after: String) {
  organization(login: $login) {
    team(slug: $slug) {
      databaseId
      everyone: members(first: 1, membership: ALL) { totalCount }
      members(first: 100, after: $after, membership: IMMEDIATE) {
        totalCount
        nodes { databaseId }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""

_ALL_MEMBERS_QUERY = """
query($login: String!, $after: String) {
  organization(login: $login) {
    teams(first: 50, after: $after) {
      nodes {
        databaseId
        members(first: 100, membership: IMMEDIATE) {
          totalCount
          nodes { databaseId }
          pageInfo { hasNextPage }
        }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


def membership_state(result: ApiResult) -> str:
    """``active``, ``pending`` or ``unknown``, for a membership read or add."""
    if result.outcome is CallOutcome.SUCCESS and isinstance(result.data, dict):
        state = result.data.get("state")
        if state == "active" or state == "pending":
            return state
    return "unknown"


def _is_id(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_team(row: Any) -> TeamFacts | None:
    """One REST team row, or ``None`` when a fact is missing or mistyped."""
    if not isinstance(row, dict) or not _is_id(row.get("id")) or "parent" not in row:
        return None
    texts = tuple(row.get(field) for field in ("name", "slug", "privacy", "type"))
    if not all(isinstance(text, str) and text for text in texts):
        return None
    parent = row["parent"]
    if parent is not None and not (isinstance(parent, dict) and _is_id(parent.get("id"))):
        return None
    return TeamFacts(row["id"], *texts, None if parent is None else parent["id"])


def list_teams(client: GitHubApiClient, *, organization_login: str) -> dict[int, TeamFacts] | None:
    """Every team of the organization by id, or ``None`` unless the whole list,
    with every parent in it, was read."""
    if not _is_path_name(organization_login):
        return None
    walk = client.list_paginated(path=f"/orgs/{_segment(organization_login)}/teams")
    # No team at all is a list GitHub did not show us, not an empty organization.
    if walk.outcome is not CallOutcome.SUCCESS or not walk.complete or not walk.items:
        return None
    teams: dict[int, TeamFacts] = {}
    for row in walk.items:
        team = parse_team(row)
        if team is None or teams.setdefault(team.team_id, team) != team:
            return None
    if any(team.parent_id is not None and team.parent_id not in teams for team in teams.values()):
        return None
    return teams


def _read_team(client: GitHubApiClient, organization_id: str, team_id: int) -> TeamFacts | None:
    result = client.get_team(organization_id=organization_id, team_id=team_id)
    if result.outcome is not CallOutcome.SUCCESS:
        return None
    team = parse_team(result.data)
    return team if team is not None and team.team_id == team_id else None


def team_with_ancestors(client: GitHubApiClient, *, organization_id: str, team_id: int) -> dict[int, TeamFacts] | None:
    """The team and its parents by id, or ``None`` when one cannot be read or
    there are too many. A parent loop ends the walk; ``block_reason`` then
    answers ``ancestors_unresolved``."""
    teams: dict[int, TeamFacts] = {}
    wanted: int | None = team_id
    while wanted is not None and wanted not in teams:
        if len(teams) > _MAX_PARENTS:
            return None
        team = _read_team(client, organization_id, wanted)
        if team is None:
            return None
        teams[wanted] = team
        wanted = team.parent_id
    return teams


def _member_ids(nodes: list) -> frozenset[str]:
    # An empty dict or string would iterate as "no members".
    if not isinstance(nodes, list):
        raise ValueError("member nodes are not a list")
    ids = [node["databaseId"] for node in nodes]
    if not all(_is_id(value) for value in ids):
        raise ValueError("malformed member node")
    return frozenset(str(value) for value in ids)


def _walk(
    client: GitHubApiClient, query: str, variables: dict, read_page: Callable[[dict], tuple[list, dict]]
) -> tuple[Any, ...] | None:
    """Every item of a cursor connection, or ``None``. ``read_page`` returns one
    page's items and ``pageInfo``; anything it raises ends the walk as unknown.

    ``paginate_graphql`` would take a missing ``hasNextPage`` for the last page
    and follow a repeated cursor up to its page cap, so both are refused here.
    """
    cursors: set[str] = set()

    def extract(data: dict) -> GraphQLPage:
        items, page_info = read_page(data)
        more = page_info["hasNextPage"]
        if not isinstance(more, bool):
            raise ValueError("malformed pageInfo")
        cursor = page_info.get("endCursor")
        if more:
            if not isinstance(cursor, str) or not cursor or cursor in cursors:
                raise ValueError("cursor missing or repeated")
            cursors.add(cursor)
        return GraphQLPage(items, more, cursor)

    walk = client.paginate_graphql(query=query, variables=variables, extract=extract)
    if walk.outcome is not CallOutcome.SUCCESS or not walk.complete:
        return None
    return walk.items


def _team_members(
    client: GitHubApiClient, organization_login: str, team: TeamFacts
) -> tuple[frozenset[str], list] | None:
    """The team's direct member ids and each page's count of all its members
    (unchecked), or ``None``."""
    totals: list = []
    everyone: list = []

    def read_page(data: dict) -> tuple[list, dict]:
        found = data["organization"]["team"]
        if not _is_id(found["databaseId"]) or found["databaseId"] != team.team_id:
            raise ValueError("the slug names another team")
        members = found["members"]
        totals.append(members.get("totalCount"))
        everyone.append((found.get("everyone") or {}).get("totalCount"))
        return list(_member_ids(members["nodes"])), members["pageInfo"]

    items = _walk(client, _TEAM_MEMBERS_QUERY, {"login": organization_login, "slug": team.slug}, read_page)
    if items is None:
        return None
    ids = frozenset(items)
    # Every page must give the number of members we ended up with.
    if not all(_is_id(total) and total == len(ids) for total in totals):
        return None
    return ids, everyone


def direct_member_ids(client: GitHubApiClient, *, organization_login: str, team: TeamFacts) -> frozenset[str] | None:
    """The ids of the team's direct members, or ``None`` when the walk is
    incomplete, the team is absent or its slug now names another team.

    An id missing from the result is not proof of absence: GitHub can answer
    with an empty list. Ask ``is_direct_member``.
    """
    found = _team_members(client, organization_login, team)
    return None if found is None else found[0]


def is_direct_member(
    client: GitHubApiClient,
    *,
    organization_id: str,
    organization_login: str,
    team: TeamFacts,
    user_id: str,
    username: str,
) -> bool | None:
    """Whether the user is a direct member of the team, ``None`` when unknown.
    The only answer that may prove absence. Someone with an open invitation
    reads ``False``.

    ``username`` must be the login of ``user_id`` as it is now: for a team that
    shows no member at all, the absence rests on a lookup by login.
    """
    if not isinstance(user_id, str) or _numeric_id(user_id) is None:
        return None
    found = _team_members(client, organization_login, team)
    if found is None:
        return None
    ids, everyone = found
    if not all(_is_id(count) and count >= len(ids) for count in everyone):
        return None
    if user_id in ids:
        return True
    if ids or min(everyone) > 0:
        return False
    # No member visible anywhere: an empty team, or a list kept from us.
    membership = client.get_team_membership(organization_id=organization_id, team_id=team.team_id, username=username)
    if membership.status != 404:
        return None
    # A team we cannot see answers 404 as well.
    return False if _read_team(client, organization_id, team.team_id) is not None else None


def is_id_missing_from_team(
    client: GitHubApiClient, *, organization_login: str, team: TeamFacts, user_id: str
) -> bool:
    """For an account that no longer exists, so there is no login to look up:
    True only when a complete member list that shows someone lacks the id."""
    if _numeric_id(user_id) is None:
        return False
    found = _team_members(client, organization_login, team)
    if found is None:
        return False
    ids, everyone = found
    if not all(_is_id(count) and count >= len(ids) for count in everyone):
        return False
    return user_id not in ids and bool(ids or min(everyone) > 0)


def all_direct_members(client: GitHubApiClient, *, organization_login: str) -> dict[int, frozenset[str] | None] | None:
    """Direct members of every team GitHub returns, in one walk, or ``None``
    unless it is whole. A team with more than one page of members, or whose list
    disagrees with its count, maps to ``None``. GitHub may leave a team out; it
    is then not in the result."""
    seen: set[int] = set()

    def read_page(data: dict) -> tuple[list, dict]:
        connection = data["organization"]["teams"]
        if not isinstance(connection["nodes"], list):
            raise ValueError("team nodes are not a list")
        rows = []
        for node in connection["nodes"]:
            team_id, members = node["databaseId"], node["members"]
            if not _is_id(team_id) or team_id in seen:
                raise ValueError("malformed or repeated team")
            seen.add(team_id)
            ids = _member_ids(members["nodes"])
            more = members["pageInfo"]["hasNextPage"]
            if not isinstance(more, bool):
                raise ValueError("malformed pageInfo")
            total = members.get("totalCount")
            whole = not more and _is_id(total) and total == len(ids)
            rows.append((team_id, ids if whole else None))
        return rows, connection["pageInfo"]

    rows = _walk(client, _ALL_MEMBERS_QUERY, {"login": organization_login}, read_page)
    return None if rows is None else dict(rows)
