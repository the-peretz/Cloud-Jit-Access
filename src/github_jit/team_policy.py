"""Which GitHub teams can never be requested through the bot.

One pure answer to "blocked, and why", shared by every check point so they cannot
disagree. Stdlib only. The operator supplies a list of numeric team IDs.
Removal from a team is never subject to this policy.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class TeamFacts:
    """One team as GitHub's REST API reports it."""

    team_id: int
    name: str
    slug: str
    privacy: str
    team_type: str
    parent_id: int | None


def _positive_id(value: str) -> bool:
    return re.fullmatch(r"[1-9][0-9]{0,18}", value) is not None


def _blocked_teams(raw: str, names: str) -> Mapping[int, str]:
    ids = [item.strip() for item in raw.split(",")]
    if not all(map(_positive_id, ids)):
        return MappingProxyType({})
    try:
        labels = json.loads(names)
    except (ValueError, RecursionError):
        labels = {}
    if not isinstance(labels, dict):
        labels = {}
    return MappingProxyType({int(i): labels[i] if isinstance(labels.get(i), str) else "" for i in ids})


# Keep the target independent of the block list so removals still work
# if a bad list disables all new grants.
_org = os.getenv("GITHUB_TEAM_ORGANIZATION_ID", "").strip()
TEAM_ORGANIZATION_ID = _org if _positive_id(_org) else ""
PINNED_TEAM_IDS = _blocked_teams(os.getenv("GITHUB_BLOCKED_TEAM_IDS", ""), os.getenv("GITHUB_BLOCKED_TEAM_NAMES", "{}"))


def team_policy_configured() -> bool:
    return bool(TEAM_ORGANIZATION_ID and PINNED_TEAM_IDS)


_PINNED_NAMES = frozenset({"gh-admins", "managed teams"})
_PINNED_SLUGS = frozenset({"gh-admins", "managed-teams"})
_BLOCKED_PREFIX = "team-"


def is_visible(team: TeamFacts) -> bool:
    """Whether the whole organization can see the team. Allow-list: anything GitHub adds later is hidden."""
    return team.privacy == "closed"


def _own_reason(team: TeamFacts) -> str | None:
    name = team.name.strip().casefold()
    slug = team.slug.strip().casefold()
    if team.team_id in PINNED_TEAM_IDS or name in _PINNED_NAMES or slug in _PINNED_SLUGS:
        return "pinned_team"
    if name.startswith(_BLOCKED_PREFIX) or slug.startswith(_BLOCKED_PREFIX):
        return "name_prefix"
    # Allow-list both values: anything GitHub adds later stays blocked.
    if not is_visible(team):
        return "secret"
    if team.team_type != "organization":
        return "enterprise_managed"
    return None


def block_reason(team_id: int, teams: Mapping[int, TeamFacts]) -> str | None:
    """Why ``team_id`` cannot be requested, or ``None`` when it can.

    ``teams`` must hold every team of the organization, blocked ones included, so
    that parent chains resolve.
    """
    if not team_policy_configured():
        return "unconfigured"
    team = teams.get(team_id)
    if team is None:
        return "unknown_team"
    reason = _own_reason(team)
    if reason is not None:
        return reason

    visited = {team_id}
    parent_id = team.parent_id
    while parent_id is not None:
        parent = teams.get(parent_id)
        if parent is None or parent_id in visited:
            return "ancestors_unresolved"
        if _own_reason(parent) is not None:
            return "ancestor_blocked"
        visited.add(parent_id)
        parent_id = parent.parent_id
    return None
