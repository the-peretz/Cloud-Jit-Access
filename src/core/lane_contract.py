"""Versioned payload contract between a lane proxy and a lane Lambda (pure, no I/O).

Changes are additive only: removing an action or field is an expand/contract change.
Deadlines are absolute epoch milliseconds.
"""

from __future__ import annotations

from src.core.readiness import READINESS_ACTION

LANE_PAYLOAD_VERSION = 1

ACTION_LIST_ACCOUNTS = "list_accounts"
ACTION_LIST_USERS = "list_users"
ACTION_LIST_MEMBERS = "list_members"
ACTION_ADD_MEMBER = "add_member"
ACTION_REMOVE_MEMBER = "remove_member"
#: No cloud call, no credential read: waits until its deadline. The saturation drill's stand-in for a cloud that has
#: stopped answering. Not a write action.
ACTION_HOLD = "hold"

LANE_ACTIONS = frozenset(
    {
        ACTION_LIST_ACCOUNTS,
        ACTION_LIST_USERS,
        ACTION_LIST_MEMBERS,
        ACTION_ADD_MEMBER,
        ACTION_REMOVE_MEMBER,
        ACTION_HOLD,
    }
)
WRITE_ACTIONS = frozenset({ACTION_ADD_MEMBER, ACTION_REMOVE_MEMBER})

MEMBERSHIP_CAP_SECONDS = 8
LIST_CAP_SECONDS = 20
DEADLINE_MARGIN_SECONDS = 2

ERR_UNKNOWN_VERSION = "unknown_version"
ERR_UNKNOWN_ACTION = "unknown_action"
ERR_BAD_PAYLOAD = "bad_payload"
ERR_DEADLINE_PASSED = "deadline_passed"
ERR_GRANT_EXPIRED = "grant_expired"
ERR_PROVIDER_DISABLED = "provider_disabled"
ERR_CREDENTIALS_MISSING = "credentials_missing"
ERR_ORACLE_UNAVAILABLE = "oracle_unavailable"
ERR_ORACLE_REJECTED = "oracle_rejected"
ERR_CLOUD_UNAVAILABLE = "cloud_unavailable"
ERR_CLOUD_REJECTED = "cloud_rejected"

#: Codes a lane returns as ``{"added": False, "refused": <code>}`` when it DEFINITELY did not add the member. The
#: proxy turns one into a ``lane_<code>`` failure; any other ``refused`` value stays an unknown outcome (pending).
ADD_REFUSALS = frozenset(
    {
        "user_not_found",
        "member_refused",
        "role_refused",
        "expiry_refused",
        "binding_limit",
        "binding_edited",
        "baseline_too_large",
        "subscription_refused",
        "user_not_member",
        "user_disabled",
        "user_email_mismatch",
        "assignment_exists",
        "assignment_name_taken",
    }
)
LANE_DEFINITE_FAILURES = frozenset(f"lane_{code}" for code in ADD_REFUSALS)

__all__ = [name for name in dir() if name.isupper()] + ["cap_for", "lane_deadline_ms", "READINESS_ACTION"]


def cap_for(action: str) -> int:
    """Per-action wall-clock cap: ``list_members`` is a paged read used only by drift under its own 25 s run
    deadline, so it takes ``LIST_CAP_SECONDS`` (20 s) with the other reads; ``add_member`` and ``remove_member``
    take ``MEMBERSHIP_CAP_SECONDS`` (8 s), as does ``hold``."""
    if action in (ACTION_LIST_ACCOUNTS, ACTION_LIST_USERS, ACTION_LIST_MEMBERS):
        return LIST_CAP_SECONDS
    return MEMBERSHIP_CAP_SECONDS


def lane_deadline_ms(outer_deadline_ms: int | None, action: str, now_ms: int) -> int:
    """``min(now + cap, outer - 2 s)``; ``None`` outer means the cap only."""
    capped = now_ms + cap_for(action) * 1000
    if outer_deadline_ms is None:
        return capped
    return min(capped, outer_deadline_ms - DEADLINE_MARGIN_SECONDS * 1000)
