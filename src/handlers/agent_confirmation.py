"""Slack adapter for the agent-session owner-confirmation flow (spec v7
Phase 1, Task 7).

Handles the four button clicks that drive the owner-confirmation DM and the
admin approval message. No state transition happens here: every decision is
delegated to ``src.core.agent_grants``, imported as a module (not via
``from ... import``) so tests can patch the whole surface and assert which
of its functions was or was not called -- routing is strictly by action_id,
never derived from the row's current status.
"""

import logging

from src.core import agent_grants
from src.core.errors import InvalidState, NotAuthorized, NotFound, PolicyViolation, ProviderDisabled, Transient
from src.handlers.slack_presenter import SlackMessagePresenter
from src.models.request import AccessRequest
from src.services.agent_confirmation_delivery import (  # noqa: F401 -- re-exported for existing callers/tests
    send_agent_admin_message,
    send_owner_confirmation_dm,
)
from src.services.notifications import escape_mrkdwn_text
from src.services.slack_client import get_slack_client

logger = logging.getLogger(__name__)

_DENIAL_REASON_TEXT_BUDGET = 300


def _terminal_blocks(status: str | None, request_id: str, *, denial_reason: str | None = None) -> list:
    """A rendered-out, non-actionable terminal state keyed on a status string.

    Used for the confirmed outcome a core call returns (``approved`` /
    ``denied`` / ``pending_admin_approval``), for ``InvalidState.current_status``,
    for a synthetic ``"admin_notification_failed"`` status when the admin
    message could not be delivered, and as the generic fallback (``status``
    ``None``) for an escaping ``PolicyViolation``/``NotFound`` that claims no
    verified outcome (see module docstring on why that branch must never say
    "denied").
    """
    copy = {
        "approved": "*This agent access request has been approved.*",
        "denied": "*This agent access request has been denied.*",
        "pending_admin_approval": "*Confirmed. Awaiting administrator approval.*",
        "owner_confirmation_timeout": "*This confirmation window has expired.* No action was taken.",
        "admin_notification_failed": (
            "*Confirmed — but the administrator notification FAILED to send.* "
            "Please contact an administrator directly so this request can still be reviewed."
        ),
    }.get(status)
    if copy is None:
        copy = f"*This request can no longer be acted on here* (status: `{escape_mrkdwn_text(status or 'unknown')}`)."
    if status == "denied" and denial_reason:
        copy += f"\n*Reason:* {escape_mrkdwn_text(denial_reason, _DENIAL_REASON_TEXT_BUDGET)}"
    return [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": copy, "verbatim": True},
        },
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": f"Request `{escape_mrkdwn_text(request_id)}`"}],
        },
    ]


def render_owner_confirmation_timeout(request: AccessRequest) -> None:
    """Re-render the owner-confirmation DM to its terminal, buttonless
    ``owner_confirmation_timeout`` state.

    The headless counterpart to ``_rerender_terminal``: that helper reads its
    message coordinates from a live Slack ``body`` (a click just happened),
    but this path is driven by ``src.app_revoke``'s scheduler-event handler,
    which has no click and no body -- only the row itself. Reads the
    coordinates ``send_owner_confirmation_dm`` persisted onto the row and
    tolerates their absence (logs and skips) rather than raising, exactly
    like every other rendering step in this module: a re-render is a
    courtesy on top of an already-committed transition, never something that
    can fail the caller.
    """
    channel_id = request.approval_message_channel
    message_ts = request.approval_message_ts
    if not (isinstance(channel_id, str) and channel_id and isinstance(message_ts, str) and message_ts):
        logger.warning(
            "No stored DM coordinates to re-render for owner-confirmation timeout (request_id=%s)",
            request.request_id,
        )
        return
    client = get_slack_client()
    try:
        client.chat_update(
            channel=channel_id,
            ts=message_ts,
            text="This confirmation window has expired.",
            blocks=_terminal_blocks("owner_confirmation_timeout", request.request_id),
        )
    except Exception:
        logger.warning(
            "Failed to re-render owner-confirmation timeout message (request_id=%s)",
            request.request_id,
            exc_info=True,
        )


def _dm_requester_outcome(client, request: AccessRequest, status: str) -> None:
    copy = {
        "approved": "Your agent access request has been *approved*.",
        "denied": "Your agent access request has been *denied*.",
        "pending_admin_approval": "You confirmed the agent access request. It now awaits administrator approval.",
    }.get(status)
    if copy is None:
        return
    try:
        client.chat_postMessage(
            channel=request.slack_user_id,
            text=copy,
            blocks=[{"type": "section", "text": {"type": "mrkdwn", "text": copy, "verbatim": True}}],
            mrkdwn=False,
            unfurl_links=False,
            unfurl_media=False,
        )
    except Exception:
        logger.warning("Failed to DM agent request outcome to requester", exc_info=True)


def _extract(body: dict) -> tuple[str, str]:
    request_id = body["actions"][0]["value"]
    actor_id = body["user"]["id"]
    return request_id, actor_id


def ack_agent_action(ack):
    """Immediate ACK for agent confirmation action handlers (lazy listeners)."""
    ack()


def _rerender_terminal(
    client, body: dict, status: str | None, request_id: str, *, denial_reason: str | None = None
) -> None:
    channel = body.get("channel") if isinstance(body, dict) else None
    message = body.get("message") if isinstance(body, dict) else None
    channel_id = channel.get("id") if isinstance(channel, dict) else None
    message_ts = message.get("ts") if isinstance(message, dict) else None
    if not channel_id or not message_ts:
        logger.warning("Cannot re-render agent confirmation message without source metadata")
        return
    try:
        client.chat_update(
            channel=channel_id,
            ts=message_ts,
            text="This request can no longer be acted on here.",
            blocks=_terminal_blocks(status, request_id, denial_reason=denial_reason),
        )
    except Exception:
        logger.warning("Failed to re-render agent confirmation message", exc_info=True)


def handle_agent_owner_action(body, client, respond=None) -> None:
    """Bolt lazy listener for ``agent_owner_approve`` / ``agent_owner_deny``.

    Routes to ``agent_grants.owner_decision`` ONLY -- never
    ``admin_decision`` -- regardless of the row's current status, so an
    owner-surfaced button can never reach the admin transition.

    Only named ``CoreError`` subclasses are caught here (``NotAuthorized``,
    ``InvalidState``, ``PolicyViolation``, ``NotFound``); anything else
    propagates. This repo's lazy-listener contract deliberately lets an
    uncaught exception fail the Lambda invocation so AWS redrives it (see
    ``tests/test_app.py::test_real_bolt_lazy_listener_exception_fails_async_lambda_for_aws_redrive``)
    -- a blanket ``except Exception`` here would silently defeat that.

    The owner is always the requester on this path (``owner_decision``
    itself enforces ``actor_slack_id == request.slack_user_id``), so the
    terminal re-render of their own clicked message IS their outcome
    notification; no separate DM is sent here. If the re-render's
    ``chat_update`` itself fails, that failure is logged (see
    ``_rerender_terminal``) and the owner is left with a stale message --
    an accepted gap, not one this module papers over with a second,
    independent send path.
    """
    request_id, actor_id = _extract(body)
    approve = body["actions"][0]["action_id"] == "agent_owner_approve"
    presenter = SlackMessagePresenter(client, body, respond)

    try:
        request = agent_grants.owner_decision(request_id, actor_id, approve)
    except ProviderDisabled as exc:
        presenter.notify_actor(actor_id, str(exc))
        return
    except NotAuthorized:
        presenter.notify_actor(actor_id, "Only the requester can respond to this confirmation.")
        return
    except NotFound:
        _rerender_terminal(client, body, None, request_id)
        return
    except InvalidState as exc:
        _rerender_terminal(client, body, exc.current_status, request_id)
        return
    except PolicyViolation:
        # This is NOT a click-time rule deny -- owner_decision already
        # catches that internally and returns a `denied` row (see module
        # docstring). What escapes here is a digest mismatch or an
        # opposite-outcome conflict; no verified outcome exists to report.
        _rerender_terminal(client, body, None, request_id)
        return

    if request.status == "pending_admin_approval":
        # Send the admin message BEFORE promising "awaiting administrator
        # approval" -- the render must reflect what actually happened, not
        # what was merely attempted. A failed/skipped send renders a
        # distinct, honest terminal state instead of the default copy.
        posted = False
        try:
            posted = send_agent_admin_message(request)
        except Exception:
            logger.exception(
                "Unexpected error sending agent admin message (request_id=%s)",
                request_id,
            )
        rendered_status = "pending_admin_approval" if posted else "admin_notification_failed"
        _rerender_terminal(client, body, rendered_status, request_id)
        return

    _rerender_terminal(client, body, request.status, request_id, denial_reason=request.denial_reason)


def handle_agent_admin_action(body, client, respond=None) -> None:
    """Bolt lazy listener for ``agent_admin_approve`` / ``agent_admin_deny``.

    Routes to ``agent_grants.admin_decision`` ONLY. See
    ``handle_agent_owner_action`` for why only named ``CoreError`` subclasses
    are caught here.

    Unlike the owner path, the clicking admin is NOT the requester, so the
    requester still needs an explicit outcome DM here -- the terminal
    re-render only informs the admin who clicked.
    """
    request_id, actor_id = _extract(body)
    approve = body["actions"][0]["action_id"] == "agent_admin_approve"
    presenter = SlackMessagePresenter(client, body, respond)

    try:
        request = agent_grants.admin_decision(request_id, actor_id, approve)
    except ProviderDisabled as exc:
        presenter.notify_actor(actor_id, str(exc))
        return
    except NotAuthorized:
        presenter.notify_actor(actor_id, "Only an administrator can respond to this request.")
        return
    except NotFound:
        _rerender_terminal(client, body, None, request_id)
        return
    except InvalidState as exc:
        _rerender_terminal(client, body, exc.current_status, request_id)
        return
    except PolicyViolation:
        _rerender_terminal(client, body, None, request_id)
        return
    except Transient as exc:
        # Nothing was decided: the message keeps its buttons.
        presenter.notify_actor(actor_id, str(exc))
        return

    _rerender_terminal(client, body, request.status, request_id, denial_reason=request.denial_reason)
    _dm_requester_outcome(client, request, request.status)
