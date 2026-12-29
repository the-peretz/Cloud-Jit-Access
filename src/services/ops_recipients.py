"""Stale ops-alert destinations: which configured admins are deactivated, unknown or departed.

Fed by the 6-hourly Slack walk (``sync.sync_slack_users``). The result is recorded under
``ops_notify.ADMIN_HEALTH_KEY`` for ``ops_notify._deliver`` to read, and reported once per change to the admin DMs.
Alert-only: it never edits ``admin_users`` or ``admin_emails``.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from src.core import config, scim_store
from src.services.dynamo import get_config_value, set_config_value
from src.services.ops_notify import ADMIN_HEALTH_KEY, notify_operators

logger = logging.getLogger(__name__)

STALE_ADMINS_EVENT = "cloud_access.ops_admin_list.stale"
_GONE_STATES = ("deleted", "inactive")


@dataclass(frozen=True)
class AdminHealth:
    inactive_user_ids: tuple[str, ...]
    unknown_user_ids: tuple[str, ...]
    departed_emails: tuple[str, ...]

    @property
    def fingerprint(self) -> list[str]:
        return sorted(
            [f"id:{i}" for i in (*self.inactive_user_ids, *self.unknown_user_ids)]
            + [f"email:{e}" for e in self.departed_emails]
        )


def scim_state(email: str) -> str:
    """``deleted`` (tombstone), ``inactive`` (active is False), ``active`` or ``unknown`` (no row or any error)."""
    try:
        # Row first: a tombstone is never removed, so a re-provisioned user keeps one. It counts only with no row.
        record = scim_store.get_user_record_by_email(email)
        if record:
            return "inactive" if record.get("active") is False else "active"
        return "deleted" if scim_store.get_user_tombstone(email) else "unknown"
    except Exception:
        return "unknown"


def _member_email(member: dict) -> str:
    profile = member.get("profile")
    email = profile.get("email") if isinstance(profile, dict) else None
    return email.strip().lower() if isinstance(email, str) else ""


def assess_admins(
    members: list[dict],
    admin_user_ids: list[str],
    admin_emails: list[str],
    *,
    scim_state: Callable[[str], str],
) -> AdminHealth:
    by_id = {m["id"]: m for m in members if isinstance(m, dict) and isinstance(m.get("id"), str)}
    inactive: list[str] = []
    unknown: list[str] = []
    for user_id in admin_user_ids:
        member = by_id.get(user_id)
        if member is None:
            unknown.append(user_id)
            continue
        email = _member_email(member)
        if member.get("deleted") is True or (email and scim_state(email) in _GONE_STATES):
            inactive.append(user_id)
    departed = [email for email in admin_emails if scim_state(email) in _GONE_STATES]
    return AdminHealth(tuple(inactive), tuple(unknown), tuple(departed))


def _detail(health: AdminHealth) -> str:
    lines = ["Configured ops admins that need attention (edit admin_users / admin_emails in CloudAccess-Config):"]
    lines += [
        f"- admin_users {i}: deactivated in Slack or removed in the identity provider" for i in health.inactive_user_ids
    ]
    lines += [f"- admin_users {i}: not found in the Slack workspace" for i in health.unknown_user_ids]
    lines += [f"- admin_emails {e}: removed in the identity provider" for e in health.departed_emails]
    return "\n".join(lines)


def check_admin_destinations(members: list[dict], *, client, now: datetime) -> None:
    """Record admin health from a completed Slack walk and report a changed stale set once. Never raises."""
    try:
        if not any(isinstance(m, dict) and not m.get("deleted") and not m.get("is_bot") for m in members):
            return
        admin_user_ids = config.load_admin_user_ids()
        admin_emails = config.get_admin_emails()
        health = assess_admins(members, admin_user_ids, admin_emails, scim_state=scim_state)
        try:
            previous = get_config_value(ADMIN_HEALTH_KEY)
        except Exception:
            previous = None
        reported = previous.get("reported") if isinstance(previous, dict) else None
        reported = [r for r in reported if isinstance(r, str)] if isinstance(reported, list) else []

        def doc(marked: list[str]) -> dict:
            return {
                "inactive_user_ids": list(health.inactive_user_ids),
                "unknown_user_ids": list(health.unknown_user_ids),
                "departed_emails": list(health.departed_emails),
                "checked_at": now.isoformat(),
                "reported": marked,
            }

        fingerprint = health.fingerprint
        # A healthy run clears the marker so a later recurrence of the same stale set reports again.
        set_config_value(ADMIN_HEALTH_KEY, doc(reported if fingerprint else []))
        if not fingerprint:
            return
        logger.warning(
            "%s inactive=%d unknown=%d departed_emails=%d",
            STALE_ADMINS_EVENT,
            len(health.inactive_user_ids),
            len(health.unknown_user_ids),
            len(health.departed_emails),
        )
        if fingerprint != reported and notify_operators(client, reason="ops_admin_list_stale", detail=_detail(health)):
            set_config_value(ADMIN_HEALTH_KEY, doc(fingerprint))
    except Exception as error:
        logger.error("Admin destination check failed (exception_class=%s)", type(error).__name__)
