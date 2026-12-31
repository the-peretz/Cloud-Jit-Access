"""The words of a team request's Slack messages.

``slack_rendering`` owns the public renderers, the buttons and the quarantined
justification, and hands a team request here for the parts that differ. It
passes itself as ``base``: importing it here would close an import cycle.

A team's name comes from GitHub, so it is never shown unescaped.
"""

from __future__ import annotations

import logging
import unicodedata
from types import ModuleType
from typing import TYPE_CHECKING

from src.github_jit.policy_messages import KEEP_WORK_WARNING
from src.github_jit.team_models import PERMANENT, format_access_end

if TYPE_CHECKING:
    from datetime import datetime

    from src.github_jit.team_models import TeamIntent

logger = logging.getLogger(__name__)

APPROVAL_HEADER = "GitHub team membership request"
AUDIT_HEADER = "GitHub team membership auto-approved"

_TEMPORARY_NOTE = (
    "Membership ends automatically. Anyone who is added by hand while it is active is removed too. "
    f"{KEEP_WORK_WARNING}"
)
_PERMANENT_NOTE = "The bot never removes a permanent membership."
_UNCLEAR = "an operator has been alerted and will check it by hand"

_UNMATCHED = (
    "Your GitHub account could not be matched to your company login. "
    "Sign in to GitHub through the company single sign-on and ask again, or contact IT"
)
#: Texts for codes that repository requests share. In ``REASON_TEXT`` they would
#: change repository messages.
_TEAM_REASON_TEXT = {
    **dict.fromkeys(
        (
            "identity_not_linked",
            "identity_inactive",
            "identity_changed",
            "duplicate_name_id",
            "duplicate_user_identity",
        ),
        _UNMATCHED,
    ),
    "removed": "The change could not be confirmed, so it was undone. Please ask again",
    "grant_deadline_passed": "The approval was not applied in time, so nothing was changed. Please ask again",
    "intent_cancelled": "The request was cancelled, so nothing was changed",
}


def _name(base: ModuleType, team_name: str) -> str:
    """Inside a code span: no backtick may close it, no line break may forge a line."""
    plain = "".join(char for char in team_name if unicodedata.category(char) not in ("Cc", "Zl", "Zp"))
    return base.escape_mrkdwn(plain.replace("`", "'"))


def team_policy_hours(requested: int | None, evaluation: dict) -> int | None:
    """The "up to M h by policy" of a team message: the policy maximum, unless
    less than was asked for was approved, and then that. ``None`` when there is
    nothing to say.
    """
    if requested is None:
        return None
    approved, maximum = evaluation.get("approved_duration_hours"), evaluation.get("maximum_hours")
    if maximum is None or (approved is not None and int(approved) < requested):
        return None if approved is None else int(approved)
    return int(maximum)


def approval_text(base: ModuleType, context) -> str:
    return f"{APPROVAL_HEADER} for `{_name(base, context.team_name or 'unknown name')}`"


def audit_text(base: ModuleType, context) -> str:
    return f"{AUDIT_HEADER} for `{_name(base, context.team_name or 'unknown name')}`"


def bound_section(base: ModuleType, intent: TeamIntent, context) -> dict:
    """Every field the digest binds, each value escaped."""
    escape = base.escape_mrkdwn
    name = _name(base, context.team_name or "unknown name")
    organization = f"`{escape(intent.organization_id)}`"
    if context.organization_login:
        organization = f"`{escape(context.organization_login)}` (id `{escape(intent.organization_id)}`)"
    if intent.grant_mode == PERMANENT:
        length = "*Membership: Permanent*"
    else:
        length = f"*Duration:* {intent.requested_duration_hours} h requested"
        if context.approved_duration_hours is not None:
            length += f" · up to {int(context.approved_duration_hours)} h by policy"
    lines = [
        f"*Team:* `{name}` (id `{escape(intent.team_id)}`)",
        f"*Organization:* {organization}",
        length,
        f"*Subject:* `{escape(intent.identity.github_login)}` (GitHub id `{escape(intent.identity.github_user_id)}`)",
        base._requested_by_line(intent.actor_id),
        f"*Requested at:* {escape(intent.requested_at.isoformat())}",
    ]
    return {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}}


def limits_note(intent: TeamIntent) -> dict:
    note = _PERMANENT_NOTE if intent.grant_mode == PERMANENT else _TEMPORARY_NOTE
    return {"type": "context", "elements": [{"type": "mrkdwn", "text": note}]}


def _reason_text(base: ModuleType, intent: TeamIntent, reason: str | None) -> str:
    """A reason without a text is logged and never shown."""
    text = _TEAM_REASON_TEXT.get(reason) or base.REASON_TEXT.get(reason)
    if text is None:
        logger.warning("github_jit.team_rendering.unknown_reason intent_id=%s reason=%r", intent.intent_id, reason)
        return "The request could not be completed"
    return text


def status_line(
    base: ModuleType, intent: TeamIntent, *, status: str, reason: str | None, until: datetime | None
) -> str:
    """The status line of a card, and the thread reply under an audit notice."""
    if status == "granted":
        if intent.grant_mode == PERMANENT:
            return "Granted: permanent membership"
        return base.STATUS_TEXT[status] if until is None else f"Granted until {format_access_end(until)}"
    if status == "access_ended" and reason == "superseded":
        return "Replaced by a permanent membership"
    if status == "unconfirmed" and reason == "unclear":
        return f"Could not be confirmed; {_UNCLEAR}"
    if status in ("not_granted", "expired"):
        return f"{base.STATUS_TEXT[status]} ({_reason_text(base, intent, reason)})"
    return base.STATUS_TEXT[status]


def dm_text(
    base: ModuleType,
    intent: TeamIntent,
    *,
    status: str,
    reason: str | None,
    team_name: str | None,
    expires_at: datetime | None,
) -> str:
    """The direct message to the requester."""
    team = f"`{_name(base, team_name or intent.team_id)}`"
    if status == "granted":
        if intent.grant_mode == PERMANENT:
            return f"You're now a permanent member of {team}."
        end = "" if expires_at is None else f" until {format_access_end(expires_at)}"
        return f"You're now a member of {team}{end}; removed automatically."
    if status == "approved_dispatching":
        return f"Your request to join {team} was approved. Applying it now."
    if status == "not_granted":
        return f"Your request to join {team} was not granted: {_reason_text(base, intent, reason)}."
    if status == "expired":
        return f"Your request to join {team} expired: {_reason_text(base, intent, reason)}."
    if status == "unconfirmed":
        if reason == "unclear":
            return f"Your request to join {team} could not be confirmed. {_UNCLEAR[0].upper()}{_UNCLEAR[1:]}."
        return f"Your request to join {team} could not be confirmed yet; it is being checked."
    if status == "denied":
        return f"Your request to join {team} was denied."
    if status == "access_ended":
        return f"Your membership in {team} has ended."
    raise ValueError(f"no direct message for status {status!r}")
