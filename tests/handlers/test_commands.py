from unittest.mock import MagicMock, patch

import pytest
from slack_sdk.errors import SlackApiError

from src.handlers.commands import (
    ProviderVocabularyUnavailable,
    handle_cloudaccess_command,
)


# --- /cloudaccess: the trigger_id race fix ---------------------------------
#
# The same fix as App Home's "Request access" button (src/handlers/home.py):
# `build_request_access_modal` can take up to 4 sequential config reads
# (see its docstring) against a ~3 second `trigger_id` validity window
# (confirmed against docs.slack.dev/surfaces/modals.md), so on an on-demand
# instance the builder alone can outlast the trigger_id before `views_open`
# is ever called. The fix opens a placeholder modal FIRST, then swaps in the
# real view (or an error view) via `views.update`. The two "nothing to
# offer" branches below now update the already-open placeholder into an
# error modal instead of using `respond()`: the requester is looking at the
# modal, so a separate channel reply would double-notify for no benefit
# (and `test_cloudaccess_unknown_subcommand_uses_respond` below shows
# `respond()` is still the right tool for a path that never opens any
# modal at all).
def test_handle_cloudaccess_opens_placeholder_before_building_real_view():
    manager = MagicMock()
    client = manager.client
    respond = manager.respond
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }
    fake_view = {"type": "modal", "callback_id": "system_select_modal", "blocks": []}
    manager.build_request_access_modal.return_value = fake_view

    with patch("src.handlers.commands.build_request_access_modal", new=manager.build_request_access_modal):
        handle_cloudaccess_command(ack=manager.ack, body=body, client=client, respond=respond)

    names = [call[0] for call in manager.mock_calls]
    assert "client.views_open" in names
    assert "build_request_access_modal" in names
    assert names.index("client.views_open") < names.index("build_request_access_modal"), (
        f"views_open must be called BEFORE the slow builder to spend the trigger_id while fresh; got order {names}"
    )
    client.views_update.assert_called_once_with(view_id="V_PLACEHOLDER", view=fake_view)


def test_cloudaccess_provider_vocabulary_unavailable_updates_placeholder_with_error_modal():
    ack = MagicMock()
    client = MagicMock()
    respond = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }

    with patch(
        "src.handlers.commands.build_request_access_modal",
        side_effect=ProviderVocabularyUnavailable("boom"),
    ):
        handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

    ack.assert_called_once()
    client.views_update.assert_called_once()
    call_kwargs = client.views_update.call_args[1]
    assert call_kwargs["view_id"] == "V_PLACEHOLDER"
    blocks_text = " ".join(
        block["text"]["text"] for block in call_kwargs["view"]["blocks"] if block.get("type") == "section"
    )
    assert "try again" in blocks_text.lower()
    # No double-notification: the modal now carries the message.
    respond.assert_not_called()
    client.chat_postEphemeral.assert_not_called()


def test_cloudaccess_empty_vocabulary_updates_placeholder_with_error_modal():
    ack = MagicMock()
    client = MagicMock()
    respond = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }

    with patch("src.handlers.commands.build_request_access_modal", return_value=None):
        handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

    ack.assert_called_once()
    client.views_update.assert_called_once()
    call_kwargs = client.views_update.call_args[1]
    assert call_kwargs["view_id"] == "V_PLACEHOLDER"
    blocks_text = " ".join(
        block["text"]["text"] for block in call_kwargs["view"]["blocks"] if block.get("type") == "section"
    )
    assert "no cloud providers" in blocks_text.lower()
    assert "contact an admin" in blocks_text.lower()
    respond.assert_not_called()
    client.chat_postEphemeral.assert_not_called()


def test_cloudaccess_placeholder_open_failure_propagates_to_outer_caller():
    """Unlike App Home, `handle_cloudaccess_command` has no outer
    try/except of its own -- a `views_open` failure propagates out of the
    listener exactly as an unhandled `build_request_access_modal`/`views_open`
    failure already did before this fix (no regression in error surfacing)."""
    ack = MagicMock()
    client = MagicMock()
    respond = MagicMock()
    client.views_open.side_effect = RuntimeError("open failed")
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }

    with patch("src.handlers.commands.build_request_access_modal") as mock_build:
        with pytest.raises(RuntimeError, match="open failed"):
            handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

    ack.assert_called_once()
    mock_build.assert_not_called()


def test_cloudaccess_benign_views_update_failure_does_not_raise():
    """The user closing the placeholder before the real view is ready is
    expected/benign and must not surface as an unhandled error. Patches
    ``src.handlers.modals.logger`` (not ``src.handlers.commands.logger``,
    which can never see this branch): the benign handling lives in
    ``update_or_log_benign`` in modals.py, so asserting ``.warning`` was
    called there proves the benign path was actually TAKEN."""
    ack = MagicMock()
    client = MagicMock()
    respond = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    client.views_update.side_effect = SlackApiError("closed", response={"ok": False, "error": "not_found"})
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }
    fake_view = {"type": "modal", "callback_id": "system_select_modal", "blocks": []}

    with (
        patch("src.handlers.commands.build_request_access_modal", return_value=fake_view),
        patch("src.handlers.modals.logger") as modals_logger,
    ):
        handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

    ack.assert_called_once()
    client.views_update.assert_called_once()
    modals_logger.warning.assert_called_once()


def test_cloudaccess_unknown_subcommand_uses_respond():
    ack = MagicMock()
    client = MagicMock()
    respond = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "unknown",
        "user_id": "U12345",
        "channel_id": "C123",
    }

    handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

    ack.assert_called_once()
    client.views_open.assert_not_called()
    respond.assert_called_once()
    assert "unknown command" in respond.call_args[1]["text"].lower()
    client.chat_postEphemeral.assert_not_called()
