"""Slack adapters for the access-request approval engine.

Everything here parses a Slack payload, authorizes the actor, and hands off to
``src.core.approvals``, which owns the lifecycle. No state transition, DynamoDB
write, or provider call happens in this module -- when you are looking for that
logic, it is in core.

The engine names are re-exported below so that existing importers (and the
Slack listener registrations in ``src.app``) keep working unchanged.
"""

import json
import logging

from src.core import config as core_config
from src.core.approvals import (
    DENIAL_REASON_MAX_LENGTH,
    SYSTEM_APPROVER_ID,  # noqa: F401  # re-exported: tests/test_actions.py imports it from here, not from src.core.approvals
    approve as _process_approve,
    auto_approve,
    deny as _process_deny_submission,
    record_approval_message_coordinates,
)
from src.core.identity import is_admin, is_system_actor
from src.handlers.slack_presenter import (
    SlackMessagePresenter,
    denial_source_body as _denial_source_body,
)
from src.security.deadline import Deadline, deadline_from_context
from src.services.dynamo import get_interaction_dynamodb

logger = logging.getLogger(__name__)

DENY_RETRY_TEXT = "Couldn't verify your permissions right now. Please try again in a moment."


def _dispatch_approve(body, client, respond=None) -> None:
    """Slack adapter for the approve engine: extract identity, authorize, dispatch.

    Authorization lives here rather than in the engine because it is a property
    of the Slack actor, not of the lifecycle transition. Headless callers
    (auto-approve, reconciliation) carry the system actor identity instead.
    """
    approver_id = body["user"]["id"]
    request_id = body["actions"][0]["value"]
    presenter = SlackMessagePresenter(client, body, respond)

    if not (is_system_actor(approver_id) or is_admin(approver_id)):
        presenter.notify_actor(
            approver_id,
            "Not authorized to approve access requests.",
        )
        return

    # Backfill the message coordinates so a LATER headless reconciliation can
    # re-render this same message to its terminal state. Parsing lives here (a
    # Slack payload shape); the write itself belongs to the engine. Best-effort
    # by construction -- record_... swallows everything -- and this guard covers
    # the bodies that carry no message at all (e.g. a view_submission).
    channel = body.get("channel") if isinstance(body, dict) else None
    message = body.get("message") if isinstance(body, dict) else None
    channel_id = channel.get("id") if isinstance(channel, dict) else None
    message_ts = message.get("ts") if isinstance(message, dict) else None
    if isinstance(channel_id, str) and channel_id and isinstance(message_ts, str) and message_ts:
        try:
            record_approval_message_coordinates(
                request_id,
                channel_id=channel_id,
                message_ts=message_ts,
            )
        except Exception:
            logger.warning("Failed to record approval message coordinates", exc_info=True)

    _process_approve(
        request_id=request_id,
        approver_id=approver_id,
        client=client,
        presenter=presenter,
    )


def handle_approve(ack, body, client):
    ack()
    _dispatch_approve(body, client, respond=None)


def ack_approve_request(ack):
    """Immediate ACK for Slack action handlers (used by lazy listeners)."""
    ack()


def handle_approve_lazy(body, client, respond):
    """Long-running approve flow for Lambda lazy listener execution."""
    _dispatch_approve(body, client, respond=respond)


def _auto_approve_enabled() -> bool:
    """Return True only when the global auto-approve toggle is explicitly enabled."""
    return core_config.auto_approve_enabled()


def maybe_auto_approve(client, request_id: str) -> bool:
    """Back-compat alias for :func:`src.core.approvals.auto_approve`."""
    return auto_approve(client, request_id)


def _live_admin_ids(deadline) -> list[str] | None:
    """The administrators read now, or None when the check could not be made.

    None is not "no admins": the caller must not authorize on it. Never cached.
    """
    # Required: the live admin check runs while any budget remains (the bounded client caps it).
    if not deadline.has_time_left():
        logger.warning("Denial admin check skipped: request budget exhausted")
        return None
    try:
        return core_config.load_admin_user_ids(dynamodb_resource=get_interaction_dynamodb())
    except Exception as error:
        logger.warning("Denial admin check failed (exception_class=%s)", type(error).__name__)
        return None


def handle_deny_modal_open(ack, body, client, context=None):
    ack()
    if not isinstance(body, dict):
        logger.warning("Denial modal action has an invalid body")
        return
    user = body.get("user")
    actor_id = user.get("id") if isinstance(user, dict) else None
    if not isinstance(actor_id, str) or not actor_id:
        logger.warning("Denial modal action is missing an actor identifier")
        return

    presenter = SlackMessagePresenter(client, body)
    admins = _live_admin_ids(deadline_from_context(context) or Deadline.start())
    if admins is None:
        presenter.notify_actor(actor_id, DENY_RETRY_TEXT)
        return
    if actor_id not in admins:
        presenter.notify_actor(
            actor_id,
            "Not authorized to deny access requests.",
        )
        return

    actions = body.get("actions")
    request_id = (
        actions[0].get("value") if isinstance(actions, list) and actions and isinstance(actions[0], dict) else None
    )
    trigger_id = body.get("trigger_id")
    channel = body.get("channel")
    message = body.get("message")
    channel_id = channel.get("id") if isinstance(channel, dict) else None
    message_ts = message.get("ts") if isinstance(message, dict) else None
    metadata = {
        "request_id": request_id,
        "channel_id": channel_id,
        "message_ts": message_ts,
    }
    if (
        not all(isinstance(value, str) and value and value == value.strip() for value in metadata.values())
        or not isinstance(trigger_id, str)
        or not trigger_id
        or trigger_id != trigger_id.strip()
    ):
        logger.warning("Denial modal action has invalid source metadata")
        presenter.notify_actor(
            actor_id,
            "Unable to open the denial form. Please try again.",
        )
        return

    try:
        client.views_open(
            trigger_id=trigger_id,
            view={
                "type": "modal",
                "callback_id": "deny_reason_modal",
                "title": {"type": "plain_text", "text": "Deny Request"},
                "submit": {"type": "plain_text", "text": "Deny"},
                "close": {"type": "plain_text", "text": "Cancel"},
                "private_metadata": json.dumps(metadata),
                "blocks": [
                    {
                        "type": "input",
                        "block_id": "reason_block",
                        "label": {"type": "plain_text", "text": "Reason for denial"},
                        "element": {
                            "type": "plain_text_input",
                            "action_id": "reason_input",
                            "multiline": True,
                            "max_length": DENIAL_REASON_MAX_LENGTH,
                            "placeholder": {
                                "type": "plain_text",
                                "text": "Why is this request being denied?",
                            },
                        },
                    }
                ],
            },
        )
    except Exception as error:
        logger.error(
            "Failed to open denial modal (exception_class=%s)",
            type(error).__name__,
        )
        presenter.notify_actor(
            actor_id,
            "Unable to open the denial form. Please try again.",
        )


def _parse_denial_submission(body) -> tuple[dict[str, str], str]:
    if not isinstance(body, dict):
        raise ValueError("denial submission must be an object")
    view = body.get("view")
    if not isinstance(view, dict):
        raise ValueError("denial view is missing")

    raw_metadata = view.get("private_metadata")
    if not isinstance(raw_metadata, str):
        raise ValueError("denial metadata is missing")
    try:
        metadata = json.loads(raw_metadata)
    except (TypeError, ValueError) as error:
        raise ValueError("denial metadata is invalid") from error
    if not isinstance(metadata, dict):
        raise ValueError("denial metadata must be an object")

    required_keys = ("request_id", "channel_id", "message_ts")
    if not all(
        isinstance(metadata.get(key), str) and metadata[key] and metadata[key] == metadata[key].strip()
        for key in required_keys
    ):
        raise ValueError("denial metadata is incomplete")

    state = view.get("state")
    if not isinstance(state, dict):
        raise ValueError("denial view state is missing")
    values = state.get("values")
    if not isinstance(values, dict):
        raise ValueError("denial view values are missing")
    reason_block = values.get("reason_block")
    if not isinstance(reason_block, dict):
        raise ValueError("denial reason block is missing")
    reason_input = reason_block.get("reason_input")
    if not isinstance(reason_input, dict):
        raise ValueError("denial reason input is missing")
    reason = reason_input.get("value")
    if not isinstance(reason, str):
        raise ValueError("denial reason is missing")
    reason = reason.strip()
    if not reason or len(reason) > DENIAL_REASON_MAX_LENGTH:
        raise ValueError("denial reason length is invalid")

    return {key: metadata[key] for key in required_keys}, reason


def ack_deny_submission(ack):
    """Acknowledge denial modal submissions before durable processing."""
    ack()


def handle_deny_submission_lazy(body, client):
    """Process a denial submission in a Slack Bolt lazy listener."""
    _dispatch_deny_submission(body, client)


def handle_deny_submission(ack, body, client):
    """Synchronous compatibility wrapper for direct/internal callers."""
    ack()
    _dispatch_deny_submission(body, client)


def _dispatch_deny_submission(body, client) -> None:
    """Slack adapter for the deny engine: parse, authorize, dispatch.

    Deny authorizes on ``is_admin`` ALONE. Unlike approve, it has no
    ``is_system_actor`` bypass: nothing in the product denies requests on the
    system actor's behalf, so granting the sentinel that power would be a
    privilege escalation. The asymmetry with ``_dispatch_approve`` is deliberate.
    """
    if not isinstance(body, dict):
        logger.warning("Denial submission has an invalid body")
        return
    user = body.get("user")
    approver_id = user.get("id") if isinstance(user, dict) else None
    if not isinstance(approver_id, str) or not approver_id:
        logger.warning("Denial submission is missing an actor identifier")
        return

    # The view_submission payload carries no channel/message, so these messages
    # reach the actor as a DM. Authorization precedes parsing, as it must.
    body_presenter = SlackMessagePresenter(client, body)
    if not is_admin(approver_id):
        body_presenter.notify_actor(
            approver_id,
            "Not authorized to deny access requests.",
        )
        return

    try:
        metadata, reason = _parse_denial_submission(body)
    except ValueError:
        logger.warning("Denial submission has invalid input")
        body_presenter.notify_actor(
            approver_id,
            "Unable to process this denial request. Please reopen it and try again.",
        )
        return

    _process_deny_submission(
        request_id=metadata["request_id"],
        approver_id=approver_id,
        reason=reason,
        client=client,
        presenter=SlackMessagePresenter(client, _denial_source_body(metadata)),
    )
