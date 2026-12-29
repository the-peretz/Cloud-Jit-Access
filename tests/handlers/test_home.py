from unittest.mock import MagicMock, patch

from slack_sdk.errors import SlackApiError

from src.handlers.home import (
    build_home_view,
    handle_app_home_opened,
    handle_home_request_access,
)


def test_build_home_view_contains_banner_led_roles_content():
    view = build_home_view()
    blocks = view["blocks"]
    top_banner = blocks[0]
    divider = blocks[1]
    section_texts = [block["text"]["text"] for block in blocks if block["type"] == "section" and "text" in block]
    request_access_button = next(
        block["accessory"] for block in blocks if block.get("accessory", {}).get("action_id") == "home_request_access"
    )

    assert view["type"] == "home"
    assert top_banner["type"] == "section"
    assert top_banner["text"]["text"].startswith("*Cloud Access*")
    assert top_banner["accessory"]["action_id"] == "home_request_access"
    assert request_access_button["text"]["text"] == "Request access"
    assert request_access_button["style"] == "primary"
    assert divider["type"] == "divider"
    assert blocks.index(divider) == 1
    assert any("Temporary cloud access, without leaving Slack" in text for text in section_texts)
    assert any("Tencent Cloud" in text and "Alicloud" in text for text in section_texts)
    assert any("Available Roles" in text and "depend on the selected account" in text for text in section_texts)
    assert not any("AdminAccess" in text or "BillingAccess" in text or "ReadAccess" in text for text in section_texts)
    assert any(
        "*How it works*" in text
        and "1. Request access" in text
        and "2. Wait for approval" in text
        and "3. Receive access details in Slack" in text
        for text in section_texts
    )


def test_handle_app_home_opened_publishes_home_tab():
    client = MagicMock()
    event = {"user": "U123", "tab": "home"}
    fake_view = {"type": "home", "blocks": []}

    with patch("src.handlers.home.build_home_view", return_value=fake_view) as mock_build:
        handle_app_home_opened(event, client)

    mock_build.assert_called_once_with()
    client.views_publish.assert_called_once_with(user_id="U123", view=fake_view)


def test_handle_app_home_opened_ignores_non_home_tabs():
    client = MagicMock()
    event = {"user": "U123", "tab": "messages"}

    with patch("src.handlers.home.build_home_view") as mock_build:
        handle_app_home_opened(event, client)

    mock_build.assert_not_called()
    client.views_publish.assert_not_called()


def test_handle_home_request_access_opens_shared_request_modal():
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {"trigger_id": "trigger-123"}
    fake_view = {"type": "modal", "callback_id": "system_select_modal", "blocks": []}

    with patch("src.handlers.home.build_request_access_modal", return_value=fake_view) as mock_build:
        handle_home_request_access(ack, body, client)

    ack.assert_called_once()
    mock_build.assert_called_once_with()
    # The placeholder is opened with the ORIGINAL trigger_id; the real view
    # then replaces it in place via views_update, never a second views_open.
    assert client.views_open.call_args[1]["trigger_id"] == "trigger-123"
    client.views_update.assert_called_once_with(view_id="V_PLACEHOLDER", view=fake_view)


# --- Trigger-id race fix -----------------------------------------------
#
# `trigger_id`s expire ~3 seconds after Slack sends them (confirmed against
# docs.slack.dev/surfaces/modals.md and the views.open error table's
# `expired_trigger_id`). `build_request_access_modal` can take up to 4
# sequential config reads (see its docstring), so on an on-demand
# (non-warm) instance the combined handler duration can exceed that window
# before `views_open` is ever called, and Slack rejects the stale
# `trigger_id` outright. The fix: open a lightweight placeholder modal
# FIRST (spending the trigger_id while it's fresh), THEN build the real
# view and swap it in with `views.update` (view_id has no expiry).
def test_handle_home_request_access_opens_placeholder_before_building_real_view():
    manager = MagicMock()
    client = manager.client
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {"trigger_id": "trigger-123"}
    fake_view = {"type": "modal", "callback_id": "system_select_modal", "blocks": []}

    manager.build_request_access_modal.return_value = fake_view
    with patch("src.handlers.home.build_request_access_modal", new=manager.build_request_access_modal):
        handle_home_request_access(manager.ack, body, client)

    names = [call[0] for call in manager.mock_calls]
    assert "client.views_open" in names
    assert "build_request_access_modal" in names
    assert names.index("client.views_open") < names.index("build_request_access_modal"), (
        f"views_open must be called BEFORE the slow builder to spend the trigger_id while fresh; got order {names}"
    )


def test_handle_home_request_access_updates_placeholder_with_error_modal_when_vocabulary_unreadable():
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {"trigger_id": "trigger-123", "user": {"id": "U12345"}, "channel": {"id": "C123"}}

    with patch("src.core.config.get_config_value", side_effect=RuntimeError("dynamo down")):
        handle_home_request_access(ack, body, client)

    ack.assert_called_once()
    client.views_update.assert_called_once()
    call_kwargs = client.views_update.call_args[1]
    assert call_kwargs["view_id"] == "V_PLACEHOLDER"
    updated_view = call_kwargs["view"]
    assert updated_view["type"] == "modal"
    blocks_text = " ".join(block["text"]["text"] for block in updated_view["blocks"] if block.get("type") == "section")
    assert "try again" in blocks_text.lower()
    # No double-notification: the modal itself now carries the message, so
    # the App Home path must not ALSO post a separate ephemeral DM.
    client.chat_postEphemeral.assert_not_called()


def test_handle_home_request_access_updates_placeholder_with_error_modal_when_all_providers_empty():
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {"trigger_id": "trigger-123", "user": {"id": "U12345"}, "channel": {"id": "C123"}}

    with patch("src.handlers.home.build_request_access_modal", return_value=None):
        handle_home_request_access(ack, body, client)

    ack.assert_called_once()
    client.views_update.assert_called_once()
    call_kwargs = client.views_update.call_args[1]
    assert call_kwargs["view_id"] == "V_PLACEHOLDER"
    updated_view = call_kwargs["view"]
    blocks_text = " ".join(block["text"]["text"] for block in updated_view["blocks"] if block.get("type") == "section")
    assert "no cloud providers" in blocks_text.lower()
    assert "contact an admin" in blocks_text.lower()
    client.chat_postEphemeral.assert_not_called()


def test_handle_home_request_access_placeholder_open_failure_still_hits_outer_except():
    ack = MagicMock()
    client = MagicMock()
    client.views_open.side_effect = RuntimeError("open failed")
    body = {"trigger_id": "trigger-123"}

    with (
        patch("src.handlers.home.build_request_access_modal") as mock_build,
        patch("src.handlers.home.logger") as mock_logger,
    ):
        handle_home_request_access(ack, body, client)

    ack.assert_called_once()
    mock_build.assert_not_called()
    client.views_update.assert_not_called()
    mock_logger.exception.assert_called_once()


def test_handle_home_request_access_benign_views_update_failure_does_not_log_error():
    """The user closing the placeholder before the real view is ready is
    expected/benign -- it must log at INFO/WARNING, never ERROR. Patches
    ``src.handlers.modals.logger`` (not ``src.handlers.home.logger``): the
    benign branch is handled inside ``update_or_log_benign`` in modals.py,
    so asserting ``.warning`` was called there proves the benign path was
    actually TAKEN, not merely that nothing raised."""
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    client.views_update.side_effect = SlackApiError("closed", response={"ok": False, "error": "not_found"})
    body = {"trigger_id": "trigger-123"}
    fake_view = {"type": "modal", "callback_id": "system_select_modal", "blocks": []}

    with (
        patch("src.handlers.home.build_request_access_modal", return_value=fake_view),
        patch("src.handlers.home.logger") as mock_logger,
        patch("src.handlers.modals.logger") as modals_logger,
    ):
        handle_home_request_access(ack, body, client)

    ack.assert_called_once()
    client.views_update.assert_called_once()
    modals_logger.warning.assert_called_once()
    mock_logger.exception.assert_not_called()


def test_handle_app_home_opened_logs_publish_failures():
    client = MagicMock()
    client.views_publish.side_effect = RuntimeError("publish failed")
    event = {"user": "U123", "tab": "home"}

    with patch("src.handlers.home.logger") as mock_logger:
        handle_app_home_opened(event, client)

    mock_logger.exception.assert_called_once()


# --- Task 2: graceful degradation for providers with zero configured
# permissions -------------------------------------------------------------
#
# `build_request_access_modal` returns `None` when every provider's
# permission vocabulary is empty (see src/handlers/commands.py). The App
# Home "Request access" button is a SECOND caller of that builder --
# distinct from `/cloudaccess request` in src/handlers/commands.py -- and
# must not hand a `None` view to `views.update` on the already-open
# placeholder, which Slack rejects the same way it rejects an empty
# `static_select.options` array. Coverage for both the empty-vocabulary and
# unreadable-config branches (updating the placeholder into an error modal)
# lives above, alongside the ordering and benign-failure tests introduced by
# the trigger_id race fix.


def test_handle_home_request_access_logs_and_swallows_an_unexpected_builder_error():
    """The outer broad `except Exception` around the whole handler body must
    still catch anything OTHER than ProviderVocabularyUnavailable that the
    builder might raise -- restoring the try-coverage the builder call lost
    when it was briefly hoisted outside the try during this fix (code review
    finding)."""
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    body = {"trigger_id": "trigger-123", "user": {"id": "U12345"}, "channel": {"id": "C123"}}

    with (
        patch("src.handlers.home.build_request_access_modal", side_effect=RuntimeError("boom")),
        patch("src.handlers.home.logger") as mock_logger,
    ):
        handle_home_request_access(ack, body, client)

    ack.assert_called_once()
    # The placeholder DOES open (it's spent before the builder ever runs);
    # only the follow-up views_update never happens, since the builder
    # raised before producing a view to swap in.
    client.views_open.assert_called_once()
    client.views_update.assert_not_called()
    mock_logger.exception.assert_called_once()


TODAYS_GITHUB_LINE = "• GitHub (repository access, for your own verified GitHub identity)"
TEAMS_GITHUB_LINE = "• GitHub (repository access or team membership, for your own verified GitHub identity)"


def _systems_text(view):
    return view["blocks"][2]["text"]["text"]


def test_the_home_view_without_teams_is_unchanged():
    assert _systems_text(build_home_view()) == (
        f"*Supported systems*\n• Tencent Cloud\n• Alicloud\n• AWS\n{TODAYS_GITHUB_LINE}"
    )


def test_the_home_view_with_teams():
    view = build_home_view(teams=True)
    assert TEAMS_GITHUB_LINE in _systems_text(view)

    view["blocks"][2]["text"]["text"] = _systems_text(view).replace(TEAMS_GITHUB_LINE, TODAYS_GITHUB_LINE)

    assert view == build_home_view()
