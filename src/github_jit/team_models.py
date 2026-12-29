"""A request to join one GitHub team, temporarily or permanently.

It sits beside ``GrantIntent`` and deliberately carries no ``repository_id`` and
no ``role``, so nothing can read a team id or a team request as a repository one.
"""

from __future__ import annotations

import dataclasses
import re
from datetime import UTC, datetime

from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.target_kinds import REPOSITORY, TEAM
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

TEMPORARY = "temporary"
PERMANENT = "permanent"

#: Said to a requester and to an approver when the published list cannot be used.
TEAM_LIST_UNAVAILABLE = "The team list can't be checked right now. Please try again in a few minutes."
#: Said to an approver when a usable list no longer holds the team.
TEAM_GONE = "This team is no longer available, so the request can't be approved."

# ASCII digits without a leading zero: one team must have exactly one key.
_TEAM_ID = re.compile(r"[1-9][0-9]*")


def is_team_id(value) -> bool:
    return isinstance(value, str) and _TEAM_ID.fullmatch(value) is not None


@dataclasses.dataclass(frozen=True)
class TeamIntent:
    """The authenticated request to add one self-identity to one team. A
    permanent request has no duration at all, not a sentinel number.
    """

    intent_id: str
    identity: VerifiedGitHubIdentity
    actor_id: str
    organization_id: str
    team_id: str
    grant_mode: str
    requested_duration_hours: int | None
    justification: str
    requested_at: datetime

    def __post_init__(self) -> None:
        if not self.intent_id:
            raise ValueError("TeamIntent.intent_id must be non-empty")
        if self.organization_id != TEAM_ORGANIZATION_ID:
            raise ValueError("TeamIntent.organization_id is not the organization that allows team requests")
        if not is_team_id(self.team_id):
            raise ValueError("TeamIntent.team_id must be a positive number")
        hours = self.requested_duration_hours
        if self.grant_mode == PERMANENT:
            if hours is not None:
                raise ValueError("TeamIntent.requested_duration_hours must be None for a permanent request")
        elif self.grant_mode == TEMPORARY:
            if not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0:
                raise ValueError("TeamIntent.requested_duration_hours must be a positive int for a temporary request")
        else:
            raise ValueError("TeamIntent.grant_mode must be temporary or permanent")
        if not self.justification:
            raise ValueError("TeamIntent.justification must be non-empty")
        if self.requested_at.tzinfo is None or self.requested_at.utcoffset() is None:
            raise ValueError("TeamIntent.requested_at must be timezone-aware")
        if self.actor_id != self.identity.actor_id:
            raise ValueError("TeamIntent.actor_id does not match identity.actor_id -- self-only access only")

    def entitlement_key(self) -> str:
        return f"team/{self.organization_id}/{self.team_id}/{self.identity.github_user_id}"


def format_access_end(until: datetime) -> str:
    """How every user text writes the end of a team membership. With the day,
    since a membership can last a week.
    """
    until = until.astimezone(UTC)
    return f"{until.day} {until:%b %Y, %H:%M} UTC"


def kind_of_intent(intent: GrantIntent | TeamIntent) -> str:
    return TEAM if isinstance(intent, TeamIntent) else REPOSITORY


def team_grant_id(intent_id: str) -> str:
    return f"g-{intent_id}"
