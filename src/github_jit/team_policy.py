"""Which GitHub teams can never be requested through the bot.

One pure answer to "blocked, and why", shared by every check point so they cannot
disagree. Stdlib only. The operator supplies a list of numeric team IDs and,
optionally, team names, slugs and name prefixes to block; none are built in.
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


@dataclass(frozen=True)
class NameRules:
    """The operator's name rules, casefolded. All empty blocks nothing by name."""

    names: frozenset[str] = frozenset()
    slugs: frozenset[str] = frozenset()
    prefixes: tuple[str, ...] = ()


def _name_rules(raw: str) -> NameRules | None:
    """``None`` for a setting that is unset or cannot be read, which blocks every
    grant. ``{}`` is the way to say there are no name rules."""
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or not set(document) <= {"names", "slugs", "prefixes"}:
        return None
    rules = {}
    for key, values in document.items():
        if not isinstance(values, list) or not all(isinstance(value, str) and value.strip() for value in values):
            return None
        rules[key] = [value.strip().casefold() for value in values]
    return NameRules(
        names=frozenset(rules.get("names", ())),
        slugs=frozenset(rules.get("slugs", ())),
        prefixes=tuple(rules.get("prefixes", ())),
    )


# Keep the target independent of the block list so removals still work
# if a bad list disables all new grants.
_org = os.getenv("GITHUB_TEAM_ORGANIZATION_ID", "").strip()
TEAM_ORGANIZATION_ID = _org if _positive_id(_org) else ""
PINNED_TEAM_IDS = _blocked_teams(os.getenv("GITHUB_BLOCKED_TEAM_IDS", ""), os.getenv("GITHUB_BLOCKED_TEAM_NAMES", "{}"))
NAME_RULES = _name_rules(os.getenv("GITHUB_BLOCKED_TEAM_NAME_RULES", ""))


def team_policy_configured() -> bool:
    return bool(TEAM_ORGANIZATION_ID and PINNED_TEAM_IDS and NAME_RULES is not None)


def is_visible(team: TeamFacts) -> bool:
    """Whether the whole organization can see the team. Allow-list: anything GitHub adds later is hidden."""
    return team.privacy == "closed"


def _own_reason(team: TeamFacts) -> str | None:
    name = team.name.strip().casefold()
    slug = team.slug.strip().casefold()
    if team.team_id in PINNED_TEAM_IDS or name in NAME_RULES.names or slug in NAME_RULES.slugs:
        return "pinned_team"
    if name.startswith(NAME_RULES.prefixes) or slug.startswith(NAME_RULES.prefixes):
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
