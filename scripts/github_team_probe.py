"""Read-only probe: can the GitHub App see the facts team requests depend on?

Run it with an installation token of the App (docs/github-jit-operations.md,
"Team probe"). It reuses the read-only transport of ``github_jit_probe``: GET
requests and GraphQL queries only.

Each answer is a number, a boolean, a list of team ids, or null for "could not
tell": a read that was refused, failed, came back incomplete or cannot be
trusted. The output never holds a login, a token or a member list. The person
used for the membership checks is picked from the direct-member query and stays
inside this process.

Which teams are requestable comes from the team policy variables
(GITHUB_TEAM_ORGANIZATION_ID, GITHUB_BLOCKED_TEAM_IDS and
GITHUB_BLOCKED_TEAM_NAME_RULES). Set them to the deployed values; without them
that answer and the ones that depend on it are null.

A transport error message can quote a URL, and membership URLs contain a login,
so no exception text is ever printed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
from dataclasses import dataclass

# Same bootstrap as github_jit_probe.py: a direct `python scripts/...` run has
# `scripts/`, not the repo root, on sys.path.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts import github_jit_probe as base  # noqa: E402  # must follow the sys.path bootstrap
from src.github_jit.team_policy import (  # noqa: E402
    PINNED_TEAM_IDS,
    TeamFacts,
    block_reason,
    team_policy_configured,
)

PAGE_SIZE = 100
MAX_PAGES = 50  # a list still going after this many pages counts as unreadable

# totalCount is the connection's full size, so a team with more members than the
# page holds is still counted exactly and no per-team paging is needed.
DIRECT_MEMBERS_QUERY = """
query($login: String!, $after: String) {
  rateLimit { cost }
  organization(login: $login) {
    teams(first: 100, after: $after) {
      nodes {
        databaseId
        members(first: 100, membership: IMMEDIATE) {
          totalCount
          pageInfo { hasNextPage }
          nodes { login }
        }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


@dataclass(frozen=True)
class _DirectMembers:
    total: int
    logins: tuple[str, ...]  # the first page only
    complete: bool


def _read(url: str, *, token: str) -> tuple[object, int | None]:
    """``(body, status)``. The body is None when the read failed; the status is
    then GitHub's HTTP status, or None when no HTTP answer arrived."""
    try:
        return base._get_json(url, token=token), 200
    except base.IdResolutionError as error:
        cause = error.__cause__
        return None, cause.code if isinstance(cause, urllib.error.HTTPError) else None


def _is_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _list_teams(*, token: str, organization_login: str) -> dict[int, dict] | None:
    """Every team row by id, or None unless the whole list was read."""
    teams: dict[int, dict] = {}
    org = urllib.parse.quote(organization_login, safe="")
    for page in range(1, MAX_PAGES + 1):
        rows, _ = _read(f"{base.GITHUB_API_BASE}/orgs/{org}/teams?per_page={PAGE_SIZE}&page={page}", token=token)
        if not isinstance(rows, list):
            return None
        if not rows:
            return teams
        for row in rows:
            if not (
                isinstance(row, dict)
                and _is_id(row.get("id"))
                and isinstance(row.get("name"), str)
                and isinstance(row.get("slug"), str)
            ):
                return None
            teams[row["id"]] = row
    return None


def _team_facts(rows: dict[int, dict]) -> dict[int, TeamFacts] | None:
    """None when any row lacks a fact the block policy reads: ``block_reason``
    would otherwise report the gap as a blocked team."""
    teams = {}
    for team_id, row in rows.items():
        privacy, team_type, parent = row.get("privacy"), row.get("type"), row.get("parent", False)
        if not isinstance(privacy, str) or not isinstance(team_type, str):
            return None
        if parent is not None and not (isinstance(parent, dict) and _is_id(parent.get("id"))):
            return None
        parent_id = None if parent is None else parent["id"]
        teams[team_id] = TeamFacts(team_id, row["name"], row["slug"], privacy, team_type, parent_id)
    return teams


def _count_field(rows: dict[int, dict], field: str, matches) -> int | None:
    values = [row.get(field) for row in rows.values()]
    if not all(isinstance(value, str) for value in values):
        return None
    return sum(1 for value in values if matches(value))


def _is_provably_partial(rows: dict[int, dict], members: dict[int, _DirectMembers]) -> bool:
    """A team named as a parent, or returned by the query, that the list lacks."""
    parents = (row.get("parent") for row in rows.values())
    parent_ids = {parent["id"] for parent in parents if isinstance(parent, dict) and _is_id(parent.get("id"))}
    return bool((parent_ids | set(members)) - set(rows))


def _parse_team_node(node: dict) -> tuple[int, _DirectMembers]:
    members = node["members"]
    total, more = members["totalCount"], members["pageInfo"]["hasNextPage"]
    logins = tuple(member["login"] for member in members["nodes"])
    if not (_is_id(node["databaseId"]) and _is_id(total) and isinstance(more, bool)):
        raise ValueError("malformed team node")
    if not all(isinstance(login, str) and login for login in logins):
        raise ValueError("malformed member node")
    # A count that disagrees with its own page is not a count.
    if (more and total <= len(logins)) or (not more and total != len(logins)):
        raise ValueError("member count disagrees with the member page")
    return node["databaseId"], _DirectMembers(total, logins, complete=not more)


def _query_direct_members(
    *, token: str, organization_login: str
) -> tuple[dict[int, _DirectMembers], int | None] | None:
    """Direct members of every team and the cost of one page, or None unless
    every page was answered in full."""
    teams: dict[int, _DirectMembers] = {}
    cost = None
    after = None
    for page in range(MAX_PAGES):
        try:
            body = base.execute_graphql(
                token=token, query=DIRECT_MEMBERS_QUERY, variables={"login": organization_login, "after": after}
            )
            if body.get("errors"):
                return None
            data = body["data"]
            connection = data["organization"]["teams"]
            teams.update(_parse_team_node(node) for node in connection["nodes"])
            if page == 0:
                reported = (data.get("rateLimit") or {}).get("cost")
                cost = reported if _is_id(reported) else None
            more, after = connection["pageInfo"]["hasNextPage"], connection["pageInfo"].get("endCursor")
        except base.MutationRefused:
            raise
        except Exception:  # noqa: BLE001 -- any failure is "could not tell"; its text is never shown
            return None
        if more is False:
            return teams, cost
        if more is not True or not isinstance(after, str) or not after:
            return None
    return None


def _choose_person(
    facts: dict[int, TeamFacts], members: dict[int, _DirectMembers]
) -> tuple[int | None, str | None, int | None]:
    """``(team, login, other_team)``: a direct member of a requestable team, and
    a requestable team they are not in. A parent team is never the other one,
    because GitHub reports a child team's member as a member of it."""
    requestable = sorted(team_id for team_id in facts if block_reason(team_id, facts) is None)
    parents = {team.parent_id for team in facts.values()}
    first = (None, None, None)
    for team_id in requestable:
        for login in members[team_id].logins if team_id in members else ():
            for other in requestable:
                if (
                    other != team_id
                    and other not in parents
                    and other in members
                    and members[other].complete
                    and login not in members[other].logins
                ):
                    return team_id, login, other
            if first[1] is None:
                first = (team_id, login, None)
    return first


def _team_url(organization_id: str, team_id: int) -> str:
    return f"{base.GITHUB_API_BASE}/organizations/{urllib.parse.quote(organization_id, safe='')}/team/{team_id}"


def _team_by_id_ok(*, token: str, organization_id: str, team_id: int) -> bool | None:
    body, _ = _read(_team_url(organization_id, team_id), token=token)
    if body is None:
        return None
    return isinstance(body, dict) and body.get("id") == team_id


def _has_state(url: str, *, token: str) -> bool | None:
    body, _ = _read(url, token=token)
    if body is None:
        return None
    return isinstance(body, dict) and isinstance(body.get("state"), str)


def run_probe(*, token: str, organization_id: str, organization_login: str) -> dict:
    """Every answer, each None when it could not be established."""
    result: dict = dict.fromkeys(
        (
            "teams_listed",
            "secret_teams_listed",
            "enterprise_teams_listed",
            "requestable_teams",
            "pinned_ids_missing",
            "pinned_ids_renamed",
            "direct_members_query_ok",
            "max_direct_members",
            "graphql_cost",
            "team_by_id_ok",
            "membership_by_id_ok",
            "non_member_status",
            "org_membership_ok",
        )
    )

    rows = _list_teams(token=token, organization_login=organization_login)
    queried = _query_direct_members(token=token, organization_login=organization_login)
    members: dict[int, _DirectMembers] = {}
    if queried is not None:
        members, result["graphql_cost"] = queried

    facts = requestable = None
    if rows is not None:
        facts = _team_facts(rows)
        partial = _is_provably_partial(rows, members)
        if facts is not None and not partial and team_policy_configured():
            requestable = {team_id for team_id in facts if block_reason(team_id, facts) is None}
            result["requestable_teams"] = len(requestable)
        result["teams_listed"] = len(rows)
        result["secret_teams_listed"] = _count_field(rows, "privacy", lambda value: value == "secret")
        result["enterprise_teams_listed"] = _count_field(rows, "type", lambda value: value != "organization")
        if not partial:
            result["pinned_ids_missing"] = sorted(set(PINNED_TEAM_IDS) - set(rows))
        result["pinned_ids_renamed"] = sorted(
            team_id
            for team_id, name in PINNED_TEAM_IDS.items()
            if name and team_id in rows and rows[team_id]["name"] != name
        )

    # GitHub can answer with empty member lists instead of refusing, so a query
    # that showed no member, or left out a requestable team, proves nothing.
    if requestable is not None and requestable <= set(members) and any(team.total for team in members.values()):
        result["direct_members_query_ok"] = True
        # A listed team the query left out could be the largest one.
        if set(rows) <= set(members):
            result["max_direct_members"] = max(team.total for team in members.values())

    member_team, login, other_team = _choose_person(facts, members) if facts is not None else (None, None, None)
    id_team = member_team
    if id_team is None and rows:
        id_team = min(rows)
    if id_team is not None:
        result["team_by_id_ok"] = _team_by_id_ok(token=token, organization_id=organization_id, team_id=id_team)

    if login is None:
        return result
    user = urllib.parse.quote(login, safe="")
    result["membership_by_id_ok"] = _has_state(
        f"{_team_url(organization_id, member_team)}/memberships/{user}", token=token
    )
    # GitHub also answers 404 for a route or a team it will not show, so the 404
    # means "not a member" only once both are known to work.
    if (
        other_team is not None
        and result["membership_by_id_ok"] is True
        and _team_by_id_ok(token=token, organization_id=organization_id, team_id=other_team) is True
    ):
        _, status = _read(f"{_team_url(organization_id, other_team)}/memberships/{user}", token=token)
        result["non_member_status"] = status if status in (200, 404) else None
    org = urllib.parse.quote(organization_login, safe="")
    result["org_membership_ok"] = _has_state(f"{base.GITHUB_API_BASE}/orgs/{org}/memberships/{user}", token=token)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only probe of the team facts GitHub shows the App. The token comes from "
            "GITHUB_JIT_PROBE_TOKEN or SSM_GITHUB_JIT_PROBE_TOKEN, never from an argument."
        )
    )
    parser.add_argument("--organization-id", required=True, help="GitHub organization numeric ID")
    parser.add_argument("--organization-login", required=True, help="The same organization's login")
    args = parser.parse_args(argv)

    try:
        token = base._get_credential(args.organization_id)
        if not token:
            print("github_team_probe: no credential; set GITHUB_JIT_PROBE_TOKEN", file=sys.stderr)
            return 2
        if not team_policy_configured():
            print(
                "github_team_probe: requestable teams cannot be worked out, because the team policy is unset "
                "or unreadable. Set GITHUB_TEAM_ORGANIZATION_ID, GITHUB_BLOCKED_TEAM_IDS and "
                "GITHUB_BLOCKED_TEAM_NAME_RULES ({} for no name rules) to the deployed values.",
                file=sys.stderr,
            )
        result = run_probe(
            token=token, organization_id=args.organization_id, organization_login=args.organization_login
        )
    except base.MutationRefused:
        raise
    except Exception as error:  # noqa: BLE001 -- the text could hold a URL with a login; name the class only
        print(f"github_team_probe: failed (exception_class={type(error).__name__})", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if all(value is not None for value in result.values()) else 2


if __name__ == "__main__":
    sys.exit(main())
