"""GitHub approval rendering, from immutable authority data only.

Design section 4 point 3: "Interactive approval tokens/buttons identify
authority-owned immutable snapshots." The brief adds that the gateway "owns
GitHub rendering from immutable authority data".

WHY RENDERING IS A SECURITY CONCERN AT ALL. What an approver reads is what
they believe they are approving. If any code could compose the approval
message, it could show "Read on repo-a" over a button bound to "Admin on
repo-b" -- the digest binding downstream would happily verify, because the
digest never had anything to do with the text. So the text and the button
are built together, here, from the same ``GrantIntent``, and nothing in this
module accepts caller-supplied display strings.

WHY SUBMIT IS NO LONGER A CONFIRM BUTTON (submit-on-create, spec section
10.1). The verifier accepts only ``block_actions`` because a modal submit
carries no authority-owned snapshot, so the snapshot must exist before any
digest-bound click. That argues for snapshot-before-binding, not for a second
requester act: the modal submit is itself the act that creates the snapshot
(HMAC-verified, actor from the signed body). What the click ALSO gave was
confirmation of content the boundary rendered from the stored snapshot; the
boundary-issued MAC on the details-modal metadata replaces that, because only
a boundary-rendered view can submit. The requester now sees a buttonless
receipt (``render_github_receipt``) after the commit. ``render_github_
confirmation`` and its Submit button survive one release for legacy
click-path intents and orphans, and are deleted in the contract release.

This module imports no Slack SDK, so ``src/api`` can import it (Task 5
contract pt9).

C1 -- WHY JUSTIFICATION IS QUARANTINED (2026-09-24, amended fix round 1).
``intent.justification`` is free text a requester typed. Everything else
this module renders -- repository, role, duration, subject, requester -- is
a BOUND field: it is what the intent digest signs, and it must be shown
exactly, escaped so Slack markup in it cannot be misread as structure. The
justification is neither: showing it verbatim in the same ``mrkdwn`` section
as the bound fields would let ``<!channel>``, a masked link, or a fake
``\\n*Role:* `admin`\\n*Repository:* `other``` line either ping a channel or
visually forge a second, different set of bound fields underneath the real
one. So the justification gets its own ``plain_text`` section -- a Slack
text object type that parses NO mrkdwn, no mentions, no links -- placed
after every bound field.
"""

from __future__ import annotations

import json
import sys
import unicodedata
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from src.github_jit.requester_ids import SURFACE_LABELS, email_of, surface_of
from src.security.evidence import intent_digest

if TYPE_CHECKING:
    from datetime import datetime

    from src.github_jit.models import GrantIntent

#: The action_id namespace the authority owns. Nothing outside the gateway
#: may emit a button in it -- see slack_gateway's impersonation rule.
ACTION_ID_PREFIX = "github_jit_"

APPROVE_ACTION_ID = f"{ACTION_ID_PREFIX}approve"
DENY_ACTION_ID = f"{ACTION_ID_PREFIX}deny"
SUBMIT_ACTION_ID = f"{ACTION_ID_PREFIX}submit"

#: The visible justification cap, in Unicode code points (Python ``len``).
#: Independent of Slack's own section limit: this bound exists so a wall of
#: text does not swamp the approval message, not to satisfy Slack's API.
#: Counted in raw characters -- the justification's ``plain_text`` block is
#: never escaped (Task 4 fix round 1; see ``_justification_section``), so
#: there is no escaping-driven growth to account for here any more.
JUSTIFICATION_LIMIT = 1500

SECTION_TEXT_LIMIT = 3000

#: Slack channel-mention markup, e.g. ``<#C0APPROVALS1>``. Used ONLY for a
#: channel id this process itself validated (``RenderContext.approval_channel``
#: comes from ``valid_approval_channel``, never from caller-supplied text), so
#: this is the one deliberate bracket this module ever emits.
_CHANNEL_MENTION = "<#{channel}>"


def escape_mrkdwn(value: object) -> str:
    """Slack's three control characters. ORDER MATTERS: & first, or the
    entities produced for < and > would be escaped a second time."""
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@dataclass(frozen=True)
class RenderContext:
    """Everything a renderer needs that is NOT carried on the intent itself.

    The intent is the immutable, digest-bound snapshot; these fields are
    read fresh at render time (the catalog display name, the current policy
    ceiling, the configured approval channel) and are display-only or
    used to select which fixed sentence to show -- never bound into the
    digest and never interpolated from caller-supplied text.
    """

    repository_name: str | None
    approved_duration_hours: int | None
    approval_channel: str | None = None
    requires_human: bool | None = None
    #: The organization's login, set only when more than one organization is
    #: configured; ``None`` renders the id-only line this module always rendered.
    organization_login: str | None = None
    #: A team request's display name, from GitHub. Unused for a repository.
    team_name: str | None = None


#: Status vocabulary (PF10). Pinned by test; a change here is a deliberate
#: copy change tracked across every later task that imports this dict.
STATUS_TEXT = {
    "awaiting_submit": "Waiting for you to submit",
    "awaiting_approval": "Waiting for approval",
    "approved_dispatching": "Approved: applying on GitHub…",
    "granted": "Granted",  # rendered as "Granted until <HH:MM UTC>" when `until` is known
    "no_change": "No change needed",
    "not_granted": "Not granted",
    "unconfirmed": "Applying: confirmation delayed",
    "denied": "Denied",
    "expired": "Expired",
    "access_ended": "Access ended",
}

#: Reason vocabulary (PF10). ``render_github_status`` looks a reason up here
#: with ``.get`` and falls back to the bare status text for an unknown one --
#: it never interpolates the caller-supplied ``reason`` string itself.
REASON_TEXT = {
    "confirmation_expired": "not submitted within 24 hours",
    "approval_expired": "not approved within 48 hours",
    "dispatch_expired": "not applied within 24 hours of approval",
    "dispatch_exhausted": "could not be applied; operators alerted",
    "granting_paused": "granting paused",
    "cleanup_behind": "new grants are paused while earlier access is still being removed; please try again later",
    "routing_tightened": "now needs approval; please request again",
    "reevaluation_denied": "no longer eligible",
    "grant_failed": "GitHub did not grant it",
    "ineligible_request": "not eligible under the access rules",
    "requester_inactive": "directory account inactive",
    "duration_invalid": "duration not allowed",
    "withdrawn": "withdrawn",
    "manual_revoke": "revoked by an administrator",
    "baseline_unresolved": "current access could not be determined",
    "entitlement_frozen": "access changes are frozen for this repository",
    # Team requests.
    "temporary_active": "You already had temporary access to this team when this request was approved",
    "team_blocked": "This team can't be requested through the bot",
    "already_direct_member": "You're already in this team",
    "not_org_member": "You need to be a member of the GitHub organization first",
    "invitation_pending": "GitHub offered an organization invitation instead of adding you",
    "worker_lost": "The bot stopped before anything was changed. Please ask again",
    "rejected_by_github": "GitHub refused the change. The team may be managed by the company directory",
    "approval_shortened": (
        "The approved time was shorter than the prepared access, so nothing was changed. Please ask again"
    ),
    **dict.fromkeys(
        (
            "github_unavailable",
            "internal_error",
            "broker_unreachable",
            "broker_invoke_refused",
            "broker_no_answer",
        ),
        "GitHub could not be checked, so nothing was changed. Please ask again",
    ),
    "schedule_failed": "Nothing was changed. Please ask again",
}

#: The clicked-message re-render vocabulary in the ack path (Task 18a).
ACK_TEXT = {
    "submitted_approval": "Submitted: notifying reviewers…",
    "submitted_auto": "Submitted: approved automatically; applying…",
    "approved_by": "Approved by <@{actor}>: applying on GitHub…",
    "denied_by": "Denied by <@{actor}>",
    "waiting_in_channel": "Waiting for approval in <#{channel}>",
}

#: Requester DM vocabulary (Task 15). Every placeholder value is escaped
#: before formatting.
DM_TEXT = {
    "approved_dispatching": "Your GitHub access request was approved. Applying it now.",
    "granted": "Access granted: `{role}` on `{repo}` until {until}; removed automatically.",
    "no_change": "You already have at least `{role}`; nothing changed.",
    "not_granted": "Not granted: {reason}. Request again once it is resolved.",
    "unconfirmed": "Could not be confirmed yet; operators alerted.",
    "denied": "Your GitHub access request was denied.",
    "expired": "Your GitHub access request expired: {reason}.",
    "access_ended": "Your access to `{repo}` has ended.",
}


def action_value(action: str, intent: GrantIntent) -> str:
    """The canonical JSON a button carries (Task 5 contract pt7).

    Canonical (sorted keys, no whitespace) because the verifier re-reads it
    as a signed statement; a differently-spelled equivalent would be a second
    representation of the same fact, and two spellings are how a mismatch
    hides. The digest is recomputed from the snapshot here rather than passed
    in, so a caller cannot bind a button to a digest of something else.
    """
    return json.dumps(
        {"action": action, "intent_id": intent.intent_id, "intent_digest": intent_digest(intent)},
        sort_keys=True,
        separators=(",", ":"),
    )


def _button(text: str, action: str, intent: GrantIntent, style: str | None = None) -> dict:
    button = {
        "type": "button",
        "text": {"type": "plain_text", "text": text},
        # The inner action MUST agree with the action_id: they are two
        # statements of the same fact, and the verifier rejects them when
        # they disagree, because a disagreement means one is being used to
        # mislead a reader of the other.
        "action_id": f"{ACTION_ID_PREFIX}{action}",
        "value": action_value(action, intent),
    }
    if style:
        button["style"] = style
    return button


def _requested_by_line(actor_id: str) -> str:
    """A Slack requester is a mention; a web/MCP requester has no Slack id, so
    ``<@web:...>`` would be a broken mention: show the escaped email and the
    surface that proved it instead."""
    # Defence in depth: the constructors already refuse control characters; a forged stored id still
    # cannot start a new visual line.
    email = email_of("".join(char for char in actor_id if unicodedata.category(char) != "Cc"))
    if email is None:
        return f"*Requested by:* <@{escape_mrkdwn(actor_id)}>"
    return f"*Requested by:* {escape_mrkdwn(email)} ({SURFACE_LABELS[surface_of(actor_id)]})"


def _team_rendering(intent: object):
    """``team_rendering`` for a team request, else ``None``. Imported here so
    that a repository request never loads it.

    The renderers pass this module to it, which keeps the import one way.
    """
    from src.github_jit.team_models import TeamIntent

    if not isinstance(intent, TeamIntent):
        return None
    from src.security import team_rendering

    return team_rendering


def _bound_section(intent: GrantIntent, context: RenderContext) -> dict:
    """Every field the digest binds, each value escaped. The catalog NAME is
    display-only; the numeric id beside it is what the digest binds."""
    team = _team_rendering(intent)
    if team is not None:
        return team.bound_section(sys.modules[__name__], intent, context)
    name = escape_mrkdwn(context.repository_name) if context.repository_name else "unknown name"
    approved = context.approved_duration_hours
    duration = f"{intent.requested_duration_hours} h requested"
    if approved is not None:
        duration += f" · up to {int(approved)} h by policy"
    organization = f"`{escape_mrkdwn(intent.organization_id)}`"
    if context.organization_login:
        organization = f"`{escape_mrkdwn(context.organization_login)}` (id `{escape_mrkdwn(intent.organization_id)}`)"
    lines = [
        f"*Repository:* `{name}` (id `{escape_mrkdwn(intent.repository_id)}`)",
        f"*Organization:* {organization}",
        f"*Role:* `{escape_mrkdwn(intent.role)}`",
        f"*Duration:* {duration}",
        f"*Subject:* `{escape_mrkdwn(intent.identity.github_login)}` (GitHub id `{escape_mrkdwn(intent.identity.github_user_id)}`)",
        _requested_by_line(intent.actor_id),
        f"*Requested at:* {escape_mrkdwn(intent.requested_at.isoformat())}",
    ]
    return {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}}


def _utf16_length(value: str) -> int:
    """The length Slack counts a string as: UTF-16 code units, not Python
    ``len`` (Unicode code points). An astral character -- most emoji -- is
    ONE Python character but TWO UTF-16 code units (a surrogate pair), so a
    2,000-character wall of emoji is 4,000 units to Slack: over
    ``SECTION_TEXT_LIMIT`` while looking well under it to ``len()``."""
    return len(value.encode("utf-16-le")) // 2


def _truncate_to_utf16_length(value: str, limit: int) -> str:
    """Cut ``value`` to at most ``limit`` UTF-16 code units, never splitting a
    surrogate pair (which would corrupt the trailing character rather than
    just drop it)."""
    if _utf16_length(value) <= limit:
        return value
    encoded = value.encode("utf-16-le")
    cut = encoded[: limit * 2]
    # A surrogate pair is 4 bytes; slicing at an odd multiple of 2 bytes can
    # land inside one. Back off one unit (2 bytes) until the tail decodes.
    while cut:
        try:
            return cut.decode("utf-16-le")
        except UnicodeDecodeError:
            cut = cut[:-2]
    return ""


def _justification_section(intent: GrantIntent) -> list[dict]:
    """QUARANTINED free text: plain_text parses no mention, link or bold, and
    its own block means a newline cannot forge a line in the bound section.

    Two independent caps, in order: ``JUSTIFICATION_LIMIT`` visible
    characters (Python ``len``, i.e. Unicode code points -- unaffected by
    escaping now that there is none), then Slack's own
    ``SECTION_TEXT_LIMIT``, counted in UTF-16 code units the way Slack itself
    counts a string's length, so a wall of emoji cannot exceed it while
    reading short.
    """
    raw = str(intent.justification)
    truncated = len(raw) > JUSTIFICATION_LIMIT
    text = raw[:JUSTIFICATION_LIMIT]
    if _utf16_length(text) > SECTION_TEXT_LIMIT - 1:
        text = _truncate_to_utf16_length(text, SECTION_TEXT_LIMIT - 1)
        truncated = True
    if truncated:
        text += "…"
    return [
        {"type": "context", "elements": [{"type": "plain_text", "text": "Justification (requester's words)"}]},
        {"type": "section", "text": {"type": "plain_text", "text": text, "emoji": False}},
    ]


def _limits_note(intent: GrantIntent | None = None) -> dict:
    """Design section 7 requires these limits be explained "in operator
    documentation and the Admin request/approval details, without
    representing role expiry as a full rollback"."""
    team = _team_rendering(intent)
    if team is not None:
        return team.limits_note(intent)
    return {
        "type": "context",
        "elements": [
            {
                "type": "mrkdwn",
                "text": (
                    "Expiry removes the managed role assignment, not every possible source of effective "
                    "access. Admin access may create persistent changes or alternate access paths that "
                    "revoking the role does not undo."
                ),
            }
        ],
    }


def _approval_line(context: RenderContext) -> dict | None:
    """ "Approval: required (a reviewer in <#channel>)" or "Approval: automatic
    under policy" (spec §3.1/§3.2). ``None`` when the caller has not resolved
    ``requires_human`` -- a bundle that has not filled the context out yet
    must not render a guess.
    """
    if context.requires_human is True:
        channel = context.approval_channel
        if channel:
            mention = _CHANNEL_MENTION.format(channel=channel)
            text = f"*Approval:* required (a reviewer in {mention})"
        else:
            text = "*Approval:* required"
        return {"type": "section", "text": {"type": "mrkdwn", "text": text}}
    if context.requires_human is False:
        return {"type": "section", "text": {"type": "mrkdwn", "text": "*Approval:* automatic under policy"}}
    return None


def render_github_approval(intent: GrantIntent, context: RenderContext) -> tuple[str, list]:
    """The approval prompt: what is being asked, and the two decisions."""
    team = _team_rendering(intent)
    if team is not None:
        header = team.APPROVAL_HEADER
        text = team.approval_text(sys.modules[__name__], context)
    else:
        header = "GitHub repository access request"
        text = f"GitHub access request for `{escape_mrkdwn(intent.repository_id)}` ({escape_mrkdwn(intent.role)})"
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        _bound_section(intent, context),
        *_justification_section(intent),
        _limits_note(intent),
        {
            "type": "actions",
            "elements": [
                _button("Approve", "approve", intent, style="primary"),
                _button("Deny", "deny", intent, style="danger"),
            ],
        },
    ]
    return text, blocks


def render_github_confirmation(intent: GrantIntent, context: RenderContext) -> tuple[str, list]:
    """LEGACY: reachable only for click-path intents and orphans created before
    submit-on-create; new requests get ``render_github_receipt``. Deleted in
    the contract release.

    The requester's confirm step -- the SUBMIT that the verifier accepts.

    See the module docstring: submit cannot be the modal submission itself,
    because a ``view_submission`` payload names no authority-owned snapshot.
    The snapshot is created first and confirmed here.
    """
    if _team_rendering(intent) is not None:
        raise ValueError("a team request has no confirm step")
    repository_id = escape_mrkdwn(intent.repository_id)
    text = f"Confirm your GitHub access request for `{repository_id}`"
    blocks = [
        {"type": "section", "text": {"type": "mrkdwn", "text": "*Confirm this request*"}},
        _bound_section(intent, context),
        *_justification_section(intent),
    ]
    approval_line = _approval_line(context)
    if approval_line is not None:
        blocks.append(approval_line)
    blocks.append(_limits_note(intent))
    blocks.append(
        {
            "type": "actions",
            "elements": [_button("Submit request", "submit", intent, style="primary")],
        }
    )
    return text, blocks


#: What ``neutralise_receipt`` rewrites a receipt to when its request is
#: orphaned: no bound field survives, so a stale receipt cannot be read as
#: describing a live request.
GITHUB_RECEIPT_NEUTRALISED_TEXT = "Submitted. Status updates will arrive as separate messages."

_RECEIPT_STATUSES = ("submitted_auto", "submitted_approval")


def render_github_receipt(
    intent: GrantIntent, context: RenderContext, *, status: Literal["submitted_auto", "submitted_approval"]
) -> tuple[str, list]:
    """The requester's buttonless receipt, posted after the submission commits.

    NO ``actions`` block: nothing here can be clicked, so the message needs no
    click verification and no ``github_jit_*`` action id.
    """
    if status not in _RECEIPT_STATUSES:
        raise ValueError(f"unsupported receipt status: {status!r}")
    line = ACK_TEXT[status]
    blocks = [
        {"type": "section", "text": {"type": "mrkdwn", "text": line}},
        _bound_section(intent, context),
        *_justification_section(intent),
    ]
    approval_line = _approval_line(context)
    if approval_line is not None:
        blocks.append(approval_line)
    blocks.append(_limits_note(intent))
    return line, blocks


def render_github_decision(
    intent: GrantIntent, context: RenderContext, *, decision: str, actor_id: str
) -> tuple[str, list]:
    """The terminal rendering. NO BUTTONS: a decided request must not offer a
    second decision, and leaving them would let a stale message be clicked
    again after the fact."""
    escaped_decision = escape_mrkdwn(decision)
    team = _team_rendering(intent)
    text = f"{team.APPROVAL_HEADER if team else 'GitHub access request'} {escaped_decision}"
    blocks = [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Request {escaped_decision}* by <@{escape_mrkdwn(actor_id)}>"},
        },
        _bound_section(intent, context),
        *_justification_section(intent),
    ]
    return text, blocks


def _status_line_text(*, status: str, reason: str | None, until: datetime | None) -> str:
    """A status with a known reason renders as ``"{STATUS_TEXT[name]}
    ({REASON_TEXT[reason]})"``; an unknown reason renders the generic status
    text alone. ``reason`` is looked up in ``REASON_TEXT`` and never
    interpolated -- a caller-supplied string with Slack markup in it (e.g.
    ``"<!here> injected"``) simply fails the lookup and is dropped.

    ``status`` also accepts an ``ACK_TEXT`` key (Task 18a): the boundary's
    immediate clicked-message re-render uses a DIFFERENT vocabulary from F's
    derived-status re-render (e.g. ``"submitted_approval"`` rather than
    ``"awaiting_approval"``), and both go through ``render_github_status`` so
    the coordinate check is never duplicated. ``ACK_TEXT`` entries never
    carry a reason suffix -- they are already a complete sentence, formatted
    (never interpolated) with ``actor_id``/``channel`` via ``format_ack_text``
    below -- ``render_github_status`` calls that instead of this function's
    own trailing ``(<@actor>)`` append, so an ack status is never given a
    second, duplicate mention.
    """
    if status in ACK_TEXT:
        raise AssertionError("ack statuses are rendered by format_ack_text, not _status_line_text")
    base = STATUS_TEXT[status]
    if status == "granted" and until is not None:
        from datetime import UTC as _UTC

        base = f"Granted until {until.astimezone(_UTC).strftime('%H:%M')} UTC"
    known_reason = REASON_TEXT.get(reason) if reason is not None else None
    if known_reason is not None:
        return f"{base} ({known_reason})"
    return base


def format_ack_text(status: str, *, actor_id: str | None = None, channel: str | None = None) -> str:
    """The Task 18a ack-vocabulary sentence for ``status``, a fixed
    ``ACK_TEXT`` template FORMATTED (never interpolated) with ``actor_id``/
    ``channel``. Both are code-controlled (a Slack user/channel id the
    evidence or the stored intent named, never caller-supplied free text), so
    substituting them into the fixed sentence is not the injection hazard
    ``_justification_section``/``REASON_TEXT`` guard against -- there is
    nothing here for an attacker to inject: the template itself is one of the
    five fixed strings above, chosen by the caller from a closed set, never
    from caller input.
    """
    return ACK_TEXT[status].format(actor=escape_mrkdwn(actor_id) if actor_id else "", channel=channel or "")


def render_github_status(
    intent: GrantIntent,
    context: RenderContext,
    *,
    status: str,
    reason: str | None,
    actor_id: str | None,
    until: datetime | None,
) -> tuple[str, list]:
    """A status re-render. NO BUTTONS -- see ``render_github_decision``."""
    if status in ACK_TEXT:
        # Task 18a: the boundary's OWN ack-vocabulary re-render. actor_id is
        # already embedded in the fixed sentence via format_ack_text -- it
        # must not ALSO be appended as a trailing "(<@actor>)", which is what
        # every OTHER status below does.
        line = format_ack_text(status, actor_id=actor_id)
    else:
        team = _team_rendering(intent)
        if team is not None:
            line = team.status_line(sys.modules[__name__], intent, status=status, reason=reason, until=until)
        else:
            line = _status_line_text(status=status, reason=reason, until=until)
        if actor_id:
            line = f"{line} (<@{escape_mrkdwn(actor_id)}>)"
    text = line
    blocks = [
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*{line}*"}},
        _bound_section(intent, context),
        *_justification_section(intent),
    ]
    return text, blocks


def render_github_audit_notice(intent: GrantIntent, context: RenderContext) -> tuple[str, list]:
    """Q6: the buttonless audit notice posted to the approval channel when a
    request auto-approves. Not protected (no decision can ever be clicked
    from it), but still built from the same immutable snapshot and still
    quarantines the justification the same way every other renderer does.
    """
    team = _team_rendering(intent)
    if team is not None:
        header = team.AUDIT_HEADER
        text = team.audit_text(sys.modules[__name__], context)
    else:
        header = "GitHub access auto-approved"
        repository_id = escape_mrkdwn(intent.repository_id)
        text = f"GitHub access auto-approved for `{repository_id}` ({escape_mrkdwn(intent.role)})"
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        _bound_section(intent, context),
        *_justification_section(intent),
        _limits_note(intent),
    ]
    return text, blocks


def render_github_outcome_reply(status: str, reason: str | None) -> str:
    """The plain-text outcome posted as a thread reply under an audit notice
    (spec 3.2 step 3: "an ordinary post, not an edit"). Code-authored only --
    no intent, no caller text -- so there is nothing here to quarantine.

    ``status`` is looked up with ``[...]``, not ``.get(status, status)``: an
    unknown status is a caller bug, and this module never falls back to
    interpolating the caller's own string (the same rule
    ``render_github_status`` follows for ``reason``).
    """
    known_reason = REASON_TEXT.get(reason) if reason is not None else None
    base = STATUS_TEXT[status]
    if known_reason is not None:
        return f"{base} ({known_reason})"
    return base
