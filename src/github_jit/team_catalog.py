"""The published list of teams: their direct members and whether each may be requested.

The sync writes it and the request surfaces read it. It uses the catalog
table's two-phase publication under its own pointer (``TEAMS#<org>``) and row
prefix (``TEAM``), so it shares nothing with the repository snapshot but the
store. Anything incomplete publishes nothing and the previous list stays.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal
from types import MappingProxyType

from src.github_jit.catalog import (
    CatalogStore,
    CatalogSyncOutcome,
    SnapshotIncomplete,
    SnapshotLayout,
    SnapshotNotPublished,
    SnapshotOrganizationMismatch,
    SyncResult,
    prune_generations,
    read_current_pointer,
    split_retained_generations,
)
from src.github_jit.client import GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.team_client import all_direct_members, list_teams
from src.github_jit.team_policy import (
    PINNED_TEAM_IDS,
    TEAM_ORGANIZATION_ID,
    TeamFacts,
    block_reason,
    is_visible,
)

logger = logging.getLogger(__name__)

TEAMS_POINTER_SK = "TEAMS"
# Both row kinds of a generation start with this, and no other snapshot's rows do.
_ROW_PREFIX = "TEAM"
_TEAM_SK_PREFIX = "TEAM#"
_META_SK = "TEAMMETA"


@dataclasses.dataclass(frozen=True)
class CatalogTeam:
    facts: TeamFacts
    block_reason: str | None
    #: Direct members, or ``None`` when they are not fully known.
    member_ids: frozenset[str] | None


class TeamListUnavailable(Exception):
    """There is no published team list that can answer. ``cause`` is for the log."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


def list_failure_cause(error: LookupError) -> str:
    """Why the list could not be read. ``read_team_snapshot`` turns its own
    ``KeyError`` into ``SnapshotIncomplete``, so one that arrives here is a
    missing environment variable.
    """
    if isinstance(error, KeyError):
        return "configuration"
    if isinstance(error, SnapshotNotPublished):
        return "not_published"
    if isinstance(error, SnapshotIncomplete | SnapshotOrganizationMismatch):
        return "damaged"
    return "unreadable"


@dataclasses.dataclass(frozen=True)
class TeamSnapshot:
    """One published list. PICKER DATA: a write checks GitHub again."""

    teams: Mapping[int, CatalogTeam]
    members_write: bool
    published_at: datetime

    def unusable_cause(self, *, now: datetime, config: GitHubJitConfig) -> str | None:
        """Why this list cannot answer at all, or ``None``: it must be fresh
        enough, and published while the app could change memberships.
        """
        if not self.members_write:
            return "members_write_missing"
        if (now - self.published_at).total_seconds() > config.picker_cache_max_age_seconds:
            return "stale"
        return None

    def usable(self, *, now: datetime, config: GitHubJitConfig) -> bool:
        return self.unusable_cause(now=now, config=config) is None

    def visible(self) -> TeamSnapshot:
        """The same list without its secret teams, so that naming one answers like
        naming no team. A child of a secret parent stays blocked: its parent no
        longer resolves.
        """
        teams = {team_id: team for team_id, team in self.teams.items() if is_visible(team.facts)}
        return dataclasses.replace(self, teams=MappingProxyType(teams))

    def refusal(
        self, team_id: int, *, github_user_id: str | None, now: datetime, config: GitHubJitConfig
    ) -> str | None:
        """Why this person cannot request this team, or ``None``."""
        team = self.teams.get(team_id)
        if not self.usable(now=now, config=config) or team is None:
            return "team_unavailable"
        # Recomputed here too: the answer never rests on a reason someone stored.
        if block_reason(team_id, {key: entry.facts for key, entry in self.teams.items()}) is not None:
            return "team_blocked"
        # Unknown members (more than one page, or left out of GitHub's answer)
        # do not hide the team: the broker reads membership live before an add.
        if team.member_ids is not None and github_user_id in team.member_ids:
            return "already_member"
        return None


def _changed_pinned_ids(teams: Mapping[int, TeamFacts]) -> list[int]:
    """Pinned teams that are gone or carry another name."""
    return [
        team_id
        for team_id, name in PINNED_TEAM_IDS.items()
        if team_id not in teams or (name and teams[team_id].name != name)
    ]


def sync_teams(
    *,
    client: GitHubApiClient,
    store: CatalogStore,
    organization_login: str,
    config: GitHubJitConfig,
    now: datetime,
    members_write: bool,
) -> SyncResult:
    """One publication of the team list. A result other than ``PUBLISHED``
    carries a fixed reason code, already recorded in the TEAMS status row; the
    caller logs it."""
    layout = SnapshotLayout(TEAM_ORGANIZATION_ID)

    def failed(outcome: CatalogSyncOutcome, reason: str) -> SyncResult:
        store.record_status(
            layout=layout, kind=TEAMS_POINTER_SK, now=now, success_generation=None, failure_reason=reason
        )
        return SyncResult(outcome, reason=reason)

    teams = list_teams(client, organization_login=organization_login)
    if teams is None:  # an empty list is one of these
        return failed(CatalogSyncOutcome.FAILED_INCOMPLETE, "incomplete_team_list")
    for team_id in _changed_pinned_ids(teams):
        logger.error("github_jit.sync.pinned_team_changed team_id=%s", team_id)
    members = all_direct_members(client, organization_login=organization_login)
    if members is None:
        return failed(CatalogSyncOutcome.FAILED_INCOMPLETE, "incomplete_member_walk")
    # Not one visible member means the lists are kept from us, not that every team is empty.
    if not any(members.get(team_id) for team_id in teams):
        return failed(CatalogSyncOutcome.FAILED_INCOMPLETE, "no_members")

    generation = store.next_generation(now=now)
    pk = layout.snapshot_pk(generation)
    items: list[dict] = [{"pk": pk, "sk": _META_SK, "members_write": members_write}]
    for team_id, team in teams.items():
        blocked = block_reason(team_id, teams)
        if blocked is not None:
            logger.info("github_jit.sync.team_blocked team_id=%s block_reason=%s", team_id, blocked)
        item = {
            "pk": pk,
            "sk": f"{_TEAM_SK_PREFIX}{team_id}",
            "block_reason": blocked,
            **dataclasses.asdict(team),
        }
        # At most one GraphQL page (100 ids), far below the item size limit.
        member_ids = members.get(team_id)
        if member_ids is not None:
            item["member_ids"] = sorted(member_ids)
        else:
            logger.info("github_jit.sync.team_members_unlisted team_id=%s", team_id)
        items.append(item)

    old_pointer = store.read_pointer(TEAMS_POINTER_SK, layout=layout)
    if not store.stage_items(items=items):
        return failed(CatalogSyncOutcome.FAILED_PUBLICATION, "staging_incomplete")
    keep, prune = split_retained_generations(old_pointer, retained=config.catalog_retained_generations)
    if not store.publish_pointer(
        layout=layout,
        kind=TEAMS_POINTER_SK,
        generation=generation,
        item_count=len(items),
        published_at=now,
        previous_generations=keep,
    ):
        return failed(CatalogSyncOutcome.FAILED_PUBLICATION, "pointer_not_advanced")
    store.record_status(
        layout=layout,
        kind=TEAMS_POINTER_SK,
        now=now,
        success_generation=generation,
        failure_reason=None,
        item_count=len(items),
    )
    prune_generations(store, prune, layout=layout, sk_prefix=_ROW_PREFIX, kind="teams")
    return SyncResult(CatalogSyncOutcome.PUBLISHED, generation=generation, item_count=len(items))


# Strict on purpose: a defaulted or coerced fact could open a blocked team.
def _number(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int | Decimal) or value != int(value):
        raise ValueError("not a whole number")
    return int(value)


def _text(value) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("not a non-empty string")
    return value


def _facts(item: dict) -> TeamFacts:
    team_id = _number(item["team_id"])
    if item["sk"] != f"{_TEAM_SK_PREFIX}{team_id}":
        raise ValueError("the row names another team")
    parent_id = item["parent_id"]
    return TeamFacts(
        team_id,
        _text(item["name"]),
        _text(item["slug"]),
        _text(item["privacy"]),
        _text(item["team_type"]),
        None if parent_id is None else _number(parent_id),
    )


def _members(item: dict) -> frozenset[str] | None:
    if "member_ids" not in item:
        return None
    if not isinstance(item["member_ids"], list):
        raise ValueError("member_ids is not a list")
    return frozenset(_text(value) for value in item["member_ids"])


def read_team_snapshot(store: CatalogStore) -> TeamSnapshot:
    """The current team list, or ``LookupError``. One damaged row fails the
    whole list: a team is blocked partly by its parents."""
    pointer, layout = read_current_pointer(store, TEAMS_POINTER_SK, organization_id=TEAM_ORGANIZATION_ID)
    try:
        generation = _number(pointer["generation"])
        published_at = datetime.fromisoformat(_text(pointer["published_at"]))
        if published_at.utcoffset() is None:
            raise ValueError("published_at has no timezone")
        items = store.query_generation(layout=layout, generation=generation, sk_prefix=_ROW_PREFIX)
        if len(items) != _number(pointer["item_count"]):
            raise ValueError("row count does not match the pointer")
        rows = {item["sk"]: item for item in items}
        members_write = rows.pop(_META_SK)["members_write"]
        if not isinstance(members_write, bool):
            raise ValueError("members_write is not a boolean")
        facts = {team.team_id: team for team in map(_facts, rows.values())}
        teams = {
            team_id: CatalogTeam(team, block_reason(team_id, facts), _members(rows[f"{_TEAM_SK_PREFIX}{team_id}"]))
            for team_id, team in facts.items()
        }
    except (KeyError, TypeError, ValueError) as error:
        raise SnapshotIncomplete(f"the team list is damaged ({type(error).__name__})") from None
    return TeamSnapshot(MappingProxyType(teams), members_write, published_at)
