"""Slack implementation of the lifecycle ``Presenter`` seam.

Every Slack call emitted here is a verbatim relocation of the helper bodies that
previously lived in ``src/handlers/actions.py`` (``_notify_actor``,
``_replace_source_message`` and the block selection of ``_render_request_state``).
The precedence chains and the swallow-and-fall-through error handling are
load-bearing: they are what the approval flow's Slack behavior is made of.
"""

import logging

from src.services.notifications import escape_mrkdwn_text

logger = logging.getLogger(__name__)


def github_status_blocks(projection) -> list:
    """The status render for ONE GitHub entitlement projection.

    A SEPARATE function from ``status_blocks``, not a branch inside it, and the
    separation is the point. ``status_blocks`` takes a bare status STRING and
    falls through to a generic ``f"*Request status: {status}*"`` for anything it
    does not recognise -- which is exactly the wrong behaviour for the two
    statuses this feature adds. ``grant_pending`` and ``revoking`` mean "the
    provider call is or was in flight and we do not yet know the outcome", and
    rendering either through a generic fall-through would present an unresolved
    mutation in the same voice as a settled one.

    Taking the PROJECTION rather than its status string is what makes that
    impossible to get wrong here: ``verified`` is the security-bearing field and
    it travels with the status, so this function can state live access only when
    the authority confirmed it. A caller holding only a status string cannot
    build a projection (``projection_from_operation`` requires authority enums),
    so it cannot reach this render with a laundered public value.
    """
    from src.handlers.github_jit import status_text

    lines = [f"*Status:* {status_text(projection)}", f"*Repository:* `{projection.repository_id}`"]
    lines.append(f"*Role:* `{projection.role}`")
    if projection.expires_at is not None:
        lines.append(f"*Expires:* {projection.expires_at.isoformat()}")
    # Stated only when the authority CONFIRMED the mutation. "Not yet confirmed"
    # is the honest rendering of every other combination, and it is what the
    # status line above already says.
    lines.append(
        "*Access is live and confirmed.*"
        if projection.verified
        else "_Access is not confirmed live. The status above is the authority's current view._"
    )
    return [{"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}}]


def status_blocks(status: str, approver_id: str | None = None) -> list:
    if status == "processing":
        text = "*Approval in progress* (`processing`)"
        if approver_id:
            text += f" by <@{approver_id}>"
    elif status == "finalizing":
        text = "*Finalizing approved access* (`finalizing`)"
        if approver_id:
            text += f" by <@{approver_id}>"
    elif status == "approved":
        text = "*Approved*"
        if approver_id:
            text += f" by <@{approver_id}>"
    elif status == "denied":
        text = "*Denied*"
        if approver_id:
            text += f" by <@{approver_id}>"
    else:
        text = f"*Request status: {status}*"
    return [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]


def replaced_blocks(replaced_by_request_id: str) -> list:
    """A pending request its own requester replaced by asking again. No buttons:
    the row is denied, and approve's claim refuses it anyway."""
    text = (
        "*Replaced by the requester* -- they asked again in request "
        f"`{escape_mrkdwn_text(replaced_by_request_id)}`. Nothing was granted by this one."
    )
    return [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]


def processing_blocks(request_id: str, approver_id: str | None = None) -> list:
    return status_blocks("processing", approver_id) + [
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Check / retry grant"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": request_id,
                }
            ],
        }
    ]


def grant_pending_blocks(request_id: str) -> list:
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*Cloud grant is still pending.* Check the existing operation.",
            },
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Check grant status"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": request_id,
                }
            ],
        },
    ]


def provider_failure_blocks(request_id: str) -> list:
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*Access grant failed.* Retry approval or deny the request.",
            },
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Retry approval"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": request_id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "style": "danger",
                    "action_id": "deny_request",
                    "value": request_id,
                },
            ],
        },
    ]


def failed_keeps_schedule_blocks(request_id: str) -> list:
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*Access grant failed.* This request cannot be retried; deny it and ask the requester to submit a new one.",
            },
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "style": "danger",
                    "action_id": "deny_request",
                    "value": request_id,
                }
            ],
        },
    ]


def granted_blocks(request_id: str) -> list:
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*Access granted.* Request finalization is pending.",
            },
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Retry finalization"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": request_id,
                }
            ],
        },
    ]


def finalizing_blocks(request_id: str, approver_id: str | None = None) -> list:
    return status_blocks("finalizing", approver_id) + [
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Retry finalization"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": request_id,
                }
            ],
        }
    ]


def request_state_view(request) -> tuple[str, list]:
    """Map a request's status onto the (text, blocks) pair Slack should show."""
    status = request.status
    if status == "failed":
        from src.services.grant_reconciliation import failure_keeps_schedule

        if failure_keeps_schedule(request):
            return "Access grant failed", failed_keeps_schedule_blocks(request.request_id)
        return "Access grant failed", provider_failure_blocks(request.request_id)
    if status == "granted":
        return (
            "Access granted; finalization pending",
            granted_blocks(request.request_id),
        )
    if status == "finalizing":
        return (
            "Finalizing approved access",
            finalizing_blocks(request.request_id, request.approver_id),
        )
    if status == "processing":
        return (
            "Approval in progress",
            processing_blocks(request.request_id, request.approver_id),
        )
    if status == "grant_pending":
        return "Cloud grant pending", grant_pending_blocks(request.request_id)
    replaced_by = getattr(request, "replaced_by_request_id", None)
    if status == "denied" and isinstance(replaced_by, str) and replaced_by:
        return "Replaced by a newer request", replaced_blocks(replaced_by)
    return f"Request status: {status}", status_blocks(status, request.approver_id)


def _approval_copies(request) -> list[tuple[str, str]]:
    """Every distinct (channel, ts) holding the Approve/Deny message.

    Only ``approval`` refs plus the legacy coordinate pair: an unconverted
    Auto-Approved notice is a different message and is never re-rendered here.
    """
    copies = []
    refs = getattr(request, "approval_message_refs", None)
    for ref in refs if isinstance(refs, list) else []:
        if isinstance(ref, dict) and ref.get("kind") == "approval":
            pair = (ref.get("channel"), ref.get("ts"))
            if all(isinstance(v, str) and v for v in pair) and pair not in copies:
                copies.append(pair)
    legacy = (getattr(request, "approval_message_channel", None), getattr(request, "approval_message_ts", None))
    if all(isinstance(v, str) and v for v in legacy) and legacy not in copies:
        copies.append(legacy)
    return copies


def _update_copies(client, request, text: str, blocks: list, *, skip=None) -> None:
    """One chat.update per stored approval copy, tried once; each failure is
    logged with the request id and exception class only (never Slack's text)."""
    for channel_id, message_ts in _approval_copies(request):
        if (channel_id, message_ts) == skip:
            continue
        try:
            client.chat_update(channel=channel_id, ts=message_ts, text=text, blocks=blocks)
        except Exception as error:
            logger.warning(
                "Failed to update a stored approval message copy (request_id=%s, exception_class=%s)",
                request.request_id,
                type(error).__name__,
            )


def denial_source_body(metadata: dict[str, str]) -> dict:
    """Build the source-message body a denial modal submission refers back to."""
    return {
        "channel": {"id": metadata["channel_id"]},
        "message": {"ts": metadata["message_ts"]},
    }


class SlackMessagePresenter:
    """Presenter backed by a Slack action body and, optionally, ``respond``."""

    def __init__(self, client, body, respond=None):
        self._client = client
        self._body = body
        self._respond = respond

    def notify_actor(self, actor_id: str, text: str) -> None:
        if self._respond is not None:
            try:
                self._respond(
                    text=text,
                    response_type="ephemeral",
                    replace_original=False,
                )
                return
            except Exception:
                logger.warning("Failed to send ephemeral action response", exc_info=True)

        body = self._body
        channel = body.get("channel") if isinstance(body, dict) else None
        channel_id = channel.get("id") if isinstance(channel, dict) else None
        if channel_id:
            try:
                self._client.chat_postEphemeral(channel=channel_id, user=actor_id, text=text)
                return
            except Exception:
                logger.warning("Failed to send ephemeral channel message", exc_info=True)

        try:
            self._client.chat_postMessage(channel=actor_id, text=text)
        except Exception:
            logger.warning("Failed to send direct actor message", exc_info=True)

    def replace_source(self, text: str, blocks: list) -> None:
        if self._respond is not None:
            try:
                self._respond(text=text, blocks=blocks, replace_original=True)
                return
            except Exception:
                logger.warning("Failed to replace source action response", exc_info=True)

        channel_id = self._body.get("channel", {}).get("id")
        message_ts = self._body.get("message", {}).get("ts")
        if not channel_id or not message_ts:
            logger.warning("Cannot update approval message without source metadata")
            return
        try:
            self._client.chat_update(
                channel=channel_id,
                ts=message_ts,
                text=text,
                blocks=blocks,
            )
        except Exception:
            logger.warning("Failed to update approval message", exc_info=True)

    def render_status(self, request) -> None:
        text, blocks = request_state_view(request)
        self.replace_source(text, blocks)

    # Lifecycle events. Each is the verbatim (text, blocks) pair the engine used
    # to assemble inline before the block builders became handler-private.

    def show_processing(self, request_id: str, approver_id: str) -> None:
        self.replace_source(
            "Approval in progress",
            processing_blocks(request_id, approver_id),
        )

    def show_finalizing(self, request_id: str, approver_id: str) -> None:
        self.replace_source(
            "Finalizing approved access",
            finalizing_blocks(request_id, approver_id),
        )

    def show_provider_failure(self, request_id: str) -> None:
        self.replace_source(
            "Access grant failed",
            provider_failure_blocks(request_id),
        )

    def show_granted_pending_finalization(self, request_id: str) -> None:
        self.replace_source(
            "Access granted; finalization pending",
            granted_blocks(request_id),
        )

    def show_resolved(self, status: str, approver_id: str) -> None:
        self.replace_source(
            "Request approved" if status == "approved" else "Request denied",
            status_blocks(status, approver_id),
        )

    def sync_copies(self, request) -> None:
        """Re-render ``request`` onto every OTHER stored approval copy: one
        chat.update each, no retry, each failure logged."""
        source = (self._body.get("channel", {}).get("id"), self._body.get("message", {}).get("ts"))
        text, blocks = request_state_view(request)
        _update_copies(self._client, request, text, blocks, skip=source)


class StoredCopiesPresenter:
    """Presenter for a decision made OFF Slack (web console, MCP). Issue #44.

    There is no clicked message, so there is no source to replace and no
    source to skip: ``sync_copies`` and ``render_status`` both redraw EVERY
    stored approval copy. Nobody is messaged -- the approver is an email, not
    a Slack user, and the HTTP/MCP caller already gets the outcome in its
    response.

    Only a settled or handed-off state is redrawn (``_REDRAWN_STATUSES``).
    ``pending`` is not: the original Approve/Deny message IS its correct view.
    ``processing``/``finalizing``/``granted`` are not: core hands them to
    ``render_status`` on a lost race (``refresh_and_render``, the
    denial-state report, i.e. another actor's lease) and also on a self-owned
    stall (claim reload, safety-persist failure, provider disabled). Either
    way the request is not settled: the buttons stay, a click re-renders, and
    a redraw would spend N calls and could overwrite another actor's own
    "Approved".
    """

    _REDRAWN_STATUSES = frozenset({"approved", "denied", "failed", "grant_pending"})

    def __init__(self, client):
        self._client = client

    def _redraw(self, request) -> None:
        if getattr(request, "status", None) not in self._REDRAWN_STATUSES:
            return
        text, blocks = request_state_view(request)
        _update_copies(self._client, request, text, blocks)

    def notify_actor(self, actor_id: str, text: str) -> None:
        return None

    def replace_source(self, text: str, blocks: list) -> None:
        return None

    def render_status(self, request) -> None:
        self._redraw(request)

    def show_processing(self, request_id: str, approver_id: str) -> None:
        return None

    def show_finalizing(self, request_id: str, approver_id: str) -> None:
        return None

    def show_provider_failure(self, request_id: str) -> None:
        return None

    def show_granted_pending_finalization(self, request_id: str) -> None:
        return None

    def show_resolved(self, status: str, approver_id: str) -> None:
        return None

    def sync_copies(self, request) -> None:
        self._redraw(request)


def approval_message_presenter(client, channel_id: str, message_ts: str) -> SlackMessagePresenter:
    """A presenter that edits one already-posted message, with no action body.

    Built for the headless grant-reconciliation worker: it holds stored
    coordinates rather than a Slack payload, so it needs a presenter driven by
    ``(channel, ts)`` alone. ``respond=None`` selects the ``chat_update`` path,
    and the body shape is the one ``denial_source_body`` already establishes for
    exactly this purpose.

    ``src.services`` must not import ``src.handlers``, so this is never called
    from the service: ``src.app`` wraps it into the ``presenter_factory`` it
    injects into ``handle_grant_reconciliation_event``.
    """
    return SlackMessagePresenter(
        client,
        denial_source_body({"channel_id": channel_id, "message_ts": message_ts}),
    )
