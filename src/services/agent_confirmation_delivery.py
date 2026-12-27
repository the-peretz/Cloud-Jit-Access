"""Slack DELIVERY for the agent-session owner-confirmation flow (spec v7
Phase 1 Task 7, relocated here in Task 11).

This module owns rendering + sending the owner-confirmation DM and the admin
approval message, from ``request.request_facts_json`` -- the frozen,
hash-bound facts Task 2/6 build at create time -- never from live tool
inputs or from mutable row fields like ``account_id``/``cloud_provider``.
The only row fields read here are ``justification`` (the agent's untrusted
stated reason, rendered as inert text), ``slack_user_id`` (the DM target),
and the owner-confirmation audit fields on the admin message.

No state transition happens here: every decision is delegated to
``src.core.agent_grants``. Callers (Task 7's Slack handler, Task 11's MCP
tool) own routing; this module only renders and sends.

**Consent, not just breadth-when-selected.** A scope's rendered line must be
honest about what it grants even when the agent supplied NO resource
selector -- an absent selector for a selector-capable scope is not "nothing
to show", it is "applies to every resource of that kind in the account",
and the owner must see that in the same breath as the scope description,
not discover it later. Any facts blob this module cannot render honestly
(missing summary fields, an empty/mismatched scope list, unparseable JSON)
degrades to a loud, buttonless message rather than ever rendering live
Approve/Deny controls over data it cannot vouch for.
"""

import json
import logging

from src.core.agent_scope_catalog import SCOPES
from src.core.config import get_approval_channel
from src.models.request import AccessRequest
from src.services import dynamo as dynamo_service
from src.services.notifications import SLACK_USER_ID_PATTERN, escape_mrkdwn_text
from src.services.slack_client import get_slack_client

logger = logging.getLogger(__name__)

_REASON_TEXT_BUDGET = 700

_DESTRUCTIVE_CALLOUT = "⚠️ This access can modify/delete/overwrite data."

#: Human noun for the "NO resource narrowing" breadth callout, keyed by the
#: catalog's ``selector_kind``. ``"none"`` scopes are never selector-capable
#: to begin with and never reach this map.
_SELECTOR_KIND_NOUNS = {
    "s3": "buckets",
    "dynamodb_table": "tables",
    "log_group": "log groups",
}

#: Catalog caps this module's selector-listing budget is derived from (see
#: _summary_text_and_budget_check below for the arithmetic).
_MAX_SCOPES_PER_REQUEST = 5
_MAX_SELECTOR_ENTRIES_SHOWN = 2
_SELECTOR_ENTRY_DISPLAY_BUDGET = 60

#: Slack's own section text.text limit (services/notifications.py's
#: SLACK_SECTION_TEXT_LIMIT), minus headroom for the fixed labels/newlines
#: around the summary section so the assembled text never exceeds it even
#: at the catalog's legal maximums.
_SUMMARY_SECTION_BUDGET = 2900


def _load_facts(request: AccessRequest) -> dict | None:
    """Parsed facts, or ``None`` on anything that isn't valid JSON.

    Returning ``None`` rather than raising keeps the caller's fail-closed
    check uniform with every other "cannot render honestly" case -- a
    corrupted/truncated facts blob must degrade to the loud no-buttons
    message, not raise past the point where a DM slot has already been
    claimed (create_agent_request has no rollback for a failure this late).
    """
    try:
        facts = json.loads(request.request_facts_json)
    except (TypeError, ValueError):
        logger.error(
            "agent confirmation facts failed to parse as JSON (request_id=%s)",
            request.request_id,
        )
        return None
    if not isinstance(facts, dict):
        logger.error(
            "agent confirmation facts JSON is not an object (request_id=%s)",
            request.request_id,
        )
        return None
    return facts


def _destructive(scope_id: str) -> bool:
    definition = SCOPES.get(scope_id)
    return bool(definition and definition.destructive)


def _selector_kind(scope_id: str) -> str | None:
    """The catalog's ``selector_kind`` for a scope, or ``None`` when the
    scope is missing from the live catalog (retired since the facts were
    frozen) -- breadth is then UNKNOWN, not narrowed, and must still warn."""
    definition = SCOPES.get(scope_id)
    return definition.selector_kind if definition else None


def _facts_renderable(facts: dict | None, request_id: str) -> bool:
    """Whether ``facts`` can be rendered as a truthful, live-button DM.

    Fails closed on: unparseable JSON (``facts`` is ``None``), any of the
    four summary fields missing/blank, an empty scope list, or a
    scopes/shown_descriptions length mismatch -- the last one because a
    misaligned pairing means at least one scope's description (what the
    owner is actually consenting to) cannot be shown correctly, which is
    the same consent failure as an outright missing field, not a cosmetic
    one worth silently degrading to scope-ids-only.
    """
    if facts is None:
        return False
    for key in ("account_id", "provider", "grant_expiry", "credential_ttl_class"):
        value = facts.get(key)
        if not isinstance(value, str) or not value.strip():
            logger.error(
                "agent confirmation facts missing required field %r (request_id=%s)",
                key,
                request_id,
            )
            return False
    scopes = facts.get("scopes")
    if not isinstance(scopes, list) or not scopes:
        logger.error(
            "agent confirmation facts have no scopes (request_id=%s)",
            request_id,
        )
        return False
    shown_descriptions = facts.get("shown_descriptions")
    if not isinstance(shown_descriptions, list) or len(shown_descriptions) != len(scopes):
        logger.error(
            "agent confirmation facts scopes/shown_descriptions length mismatch (request_id=%s)",
            request_id,
        )
        return False
    return True


def _degraded_blocks(request_id: str) -> list:
    """The loud, buttonless message rendered when facts cannot be honestly
    shown -- never live Approve/Deny controls over unverifiable data."""
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    "⚠️ *This agent access request cannot be safely displayed* -- its "
                    "recorded details are incomplete or malformed. No action can be "
                    "taken here; please contact an administrator."
                ),
                "verbatim": True,
            },
        },
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": f"Request `{escape_mrkdwn_text(request_id)}`"}],
        },
    ]


def _selector_list_text(scope_id: str, selector_values: list) -> str:
    """Budgeted, escaped rendering of a scope's selector entries.

    Each entry is truncated independently via ``escape_mrkdwn_text``'s own
    token-by-token budget (never a raw slice of the assembled string, which
    would risk splitting an escaped entity like ``&amp;`` in half), and only
    the first ``_MAX_SELECTOR_ENTRIES_SHOWN`` entries are listed -- the
    catalog allows up to ``MAX_SELECTOR_ENTRIES_PER_SCOPE`` (5) entries of up
    to ``MAX_SELECTOR_ENTRY_LENGTH`` (300) chars each per scope, and showing
    all of them on every one of up to ``MAX_SCOPES_PER_REQUEST`` (5) scopes
    is what blows the summary section past Slack's 3,000-char limit.
    """
    shown = selector_values[:_MAX_SELECTOR_ENTRIES_SHOWN]
    rendered = ", ".join(escape_mrkdwn_text(str(v), _SELECTOR_ENTRY_DISPLAY_BUDGET) for v in shown)
    remaining = len(selector_values) - len(shown)
    if remaining > 0:
        rendered += f", …and {remaining} more"
    return rendered


def _scope_line(scope_id: str, description: str | None, selectors: dict) -> str:
    line = f"• *{escape_mrkdwn_text(scope_id)}*"
    if description:
        line += f" — {escape_mrkdwn_text(description)}"

    selector_values = selectors.get(scope_id)
    kind = _selector_kind(scope_id)
    if selector_values:
        # Truthy check, deliberately: an EMPTY list ({"scope": []}) compiles
        # to Resource: "*" in compile_session_policy's own s3/dynamodb
        # builders, i.e. unnarrowed -- `scope_id in selectors` would treat
        # that as "narrowed" and reintroduce the exact consent inversion
        # this function exists to close.
        rendered = _selector_list_text(scope_id, selector_values)
        line += f" (`{rendered}`)"
    elif kind is None:
        line += " — ⚠️ resource scope UNKNOWN (scope retired from the catalog since this request was made)"
    elif kind != "none":
        noun = _SELECTOR_KIND_NOUNS.get(kind, "resources")
        line += f" — ⚠️ NO resource narrowing: applies to ALL {noun} in the account"
    return line


def _confirmation_blocks(request: AccessRequest, facts: dict, *, action_ids: tuple[str, str]) -> list:
    """Blocks shared by the owner DM and the admin message, from facts only.

    Caller must have already confirmed ``_facts_renderable(facts, ...)``.
    ``action_ids`` is ``(approve_action_id, deny_action_id)`` -- the two
    surfaces use different action_ids on identical wording.
    """
    account_id = facts.get("account_id", "")
    provider = facts.get("provider", "")
    scopes = facts.get("scopes") or []
    shown_descriptions = facts.get("shown_descriptions") or []
    selectors = facts.get("selectors") or {}
    grant_expiry = facts.get("grant_expiry", "")
    ttl_class = facts.get("credential_ttl_class", "")
    request_id = facts.get("request_id", request.request_id)

    scope_lines = [
        _scope_line(scope_id, description, selectors) for scope_id, description in zip(scopes, shown_descriptions)
    ]

    summary_text = (
        f"*Provider:* {escape_mrkdwn_text(provider)}\n"
        f"*Account:* {escape_mrkdwn_text(account_id)}\n"
        f"*Scopes:*\n" + "\n".join(scope_lines) + "\n"
        f"*Grant expiry:* {escape_mrkdwn_text(grant_expiry)}\n"
        f"*Credential type:* {escape_mrkdwn_text(ttl_class)}\n"
        f"*Request ID:* `{escape_mrkdwn_text(request_id)}`"
    )
    if len(summary_text) > _SUMMARY_SECTION_BUDGET:
        # Should be unreachable given the per-entry/per-scope budgets above
        # (5 scopes x ~(scope_id + description + 2 selector entries) stays
        # well under Slack's 3,000-char section limit) -- but a summary this
        # module cannot fit is exactly the class of thing that must degrade
        # rather than ship an invalid_blocks call that wedges the DM slot.
        logger.error(
            "agent confirmation summary exceeds its section budget even after truncation (request_id=%s, length=%d)",
            request.request_id,
            len(summary_text),
        )
        return _degraded_blocks(request.request_id)

    blocks = [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": summary_text, "verbatim": True},
        },
    ]

    if any(_destructive(scope_id) for scope_id in scopes):
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": _DESTRUCTIVE_CALLOUT, "verbatim": True},
            }
        )

    reason = request.justification or ""
    reason_text = "Agent's stated reason (unverified):\n" + escape_mrkdwn_text(reason, _REASON_TEXT_BUDGET)
    blocks.append(
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": reason_text, "verbatim": True},
        }
    )

    approve_id, deny_id = action_ids
    blocks.append(
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve"},
                    "style": "primary",
                    "action_id": approve_id,
                    "value": request_id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "style": "danger",
                    "action_id": deny_id,
                    "value": request_id,
                },
            ],
        }
    )
    return blocks


def _render_confirmation_blocks(request: AccessRequest, *, action_ids: tuple[str, str]) -> list:
    facts = _load_facts(request)
    if not _facts_renderable(facts, request.request_id):
        return _degraded_blocks(request.request_id)
    return _confirmation_blocks(request, facts, action_ids=action_ids)


def send_owner_confirmation_dm(request: AccessRequest) -> None:
    """DM the requester (``request.slack_user_id``) the owner-confirmation
    message: facts-derived summary + Approve/Deny buttons.

    Degrades to a loud, buttonless message (never raises) when the facts
    cannot be honestly rendered -- see module docstring.

    Persists the sent message's RESOLVED channel/ts onto the row (mirroring
    ``approval_message_channel``/``_ts`` on the admin approval flow) so
    Task 8's headless, scheduler-driven timeout path -- which has no live
    Slack ``body`` to read coordinates from -- can later ``chat_update`` this
    exact message via ``src.handlers.agent_confirmation.
    render_owner_confirmation_timeout``. The posted channel comes from the
    SEND RESPONSE, not from ``request.slack_user_id``: Slack resolves a DM
    send to its own ``D...`` IM channel id, which is what a later
    ``chat_update`` against the same message actually needs.
    """
    client = get_slack_client()
    blocks = _render_confirmation_blocks(request, action_ids=("agent_owner_approve", "agent_owner_deny"))
    response = client.chat_postMessage(
        channel=request.slack_user_id,
        text="An agent is requesting cloud access on your behalf. Please confirm.",
        blocks=blocks,
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )
    try:
        channel_id = response.get("channel") if isinstance(response, dict) else None
        message_ts = response.get("ts") if isinstance(response, dict) else None
        if isinstance(channel_id, str) and channel_id and isinstance(message_ts, str) and message_ts:
            dynamo_service.update_approval_message_coordinates(
                request.request_id,
                channel_id=channel_id,
                message_ts=message_ts,
            )
    except Exception:
        # Display metadata, same rationale as update_approval_message_coordinates'
        # own docstring: nothing about the lifecycle depends on this write, and a
        # failure to record it must never fail a DM that has already been sent.
        logger.warning(
            "Failed to persist owner-confirmation DM coordinates (request_id=%s)",
            request.request_id,
            exc_info=True,
        )


def _mention_or_escaped(slack_user_id: str) -> str:
    """``<@U...>`` for a real Slack user id, else the escaped raw text.

    Mirrors ``src.services.notifications._format_slack_user_reference``: a
    mention token must NOT be escaped (escaping its angle brackets breaks
    Slack's expansion of it), but arbitrary text standing in for one must be.
    """
    if isinstance(slack_user_id, str) and SLACK_USER_ID_PATTERN.fullmatch(slack_user_id):
        return f"<@{slack_user_id}>"
    return escape_mrkdwn_text(slack_user_id or "")


def send_agent_admin_message(request: AccessRequest) -> bool:
    """Post the admin approval message to the approval channel.

    Returns ``True`` when posted, ``False`` when skipped or the send itself
    failed -- never raises. This is deliberately non-raising (rather than
    letting a Slack API error propagate) because Task 11's MCP tool calls
    this directly with no other guard around a missing/misbehaving channel,
    and ``src.handlers.agent_confirmation.handle_agent_owner_action`` depends
    on the boolean to decide whether it can honestly tell the owner "awaiting
    administrator approval" or must instead surface a failed-notification
    state.
    """
    channel = get_approval_channel()
    if not isinstance(channel, str) or not channel.strip():
        logger.error(
            "No approval channel configured; cannot send agent admin message (request_id=%s)",
            request.request_id,
        )
        return False

    blocks = _render_confirmation_blocks(request, action_ids=("agent_admin_approve", "agent_admin_deny"))
    owner_ref = _mention_or_escaped(request.owner_confirmed_by or request.slack_user_id)
    owner_confirmed_at = request.owner_confirmed_at or ""
    # NOT verbatim: the mention above must be left for Slack to resolve, and
    # this block carries no untrusted agent-controlled text (unlike the
    # reason section, which stays verbatim). Mirrors
    # slack_presenter.status_blocks, which renders <@...> mentions the same
    # non-verbatim way.
    context_text = f"*Agent-initiated request* — confirmed by {owner_ref}"
    if owner_confirmed_at:
        context_text += f" at {escape_mrkdwn_text(owner_confirmed_at)}"
    blocks = [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": context_text},
        }
    ] + blocks

    client = get_slack_client()
    try:
        client.chat_postMessage(
            channel=channel,
            text="An agent-initiated access request needs administrator approval.",
            blocks=blocks,
            mrkdwn=False,
            unfurl_links=False,
            unfurl_media=False,
        )
    except Exception:
        logger.exception(
            "Failed to send agent admin message (request_id=%s)",
            request.request_id,
        )
        return False
    return True
