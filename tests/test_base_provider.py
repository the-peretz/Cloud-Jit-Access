import pytest
from unittest.mock import patch, MagicMock

pytest.importorskip("slack_sdk")  # skip gracefully if slack_sdk not installed


def test_notify_user_not_found_sends_dm():
    """_notify_user_not_found DMs each configured admin Slack user."""
    mock_client = MagicMock()

    # Task 6: this path no longer constructs its own WebClient from
    # get_config()["SLACK_BOT_TOKEN"] -- the bot token left get_config()
    # entirely, and every Slack call goes through the trusted gateway. The
    # seam moved, so the patch moves with it.
    with (
        patch("src.services.slack_client.get_slack_client", return_value=mock_client) as mock_factory,
        patch("src.services.dynamo.get_config_value", return_value=["U_ADMIN1", "U_ADMIN2"]),
    ):
        from src.services.providers.base import _notify_user_not_found

        _notify_user_not_found("missing@company.com", "Tencent")

    mock_factory.assert_called_once_with()
    channels = [c[1]["channel"] for c in mock_client.chat_postMessage.call_args_list]
    assert channels == ["U_ADMIN1", "U_ADMIN2"]
    for call in mock_client.chat_postMessage.call_args_list:
        assert "missing@company.com" in call[1]["text"]
        assert "Tencent" in call[1]["text"]


def test_notify_user_not_found_skips_when_no_admins():
    """_notify_user_not_found sends nothing when admin_users is empty."""
    mock_client = MagicMock()

    with (
        patch("src.services.slack_client.get_slack_client", return_value=mock_client),
        patch("src.services.dynamo.get_config_value", return_value=[]),
    ):
        from src.services.providers.base import _notify_user_not_found

        _notify_user_not_found("missing@company.com", "Tencent")

    mock_client.chat_postMessage.assert_not_called()


def test_notify_user_not_found_swallows_slack_exception():
    """_notify_user_not_found does not raise if Slack call fails."""
    mock_client = MagicMock()
    mock_client.chat_postMessage.side_effect = Exception("Slack exploded")

    with (
        patch("src.services.slack_client.get_slack_client", return_value=mock_client),
        patch("src.services.dynamo.get_config_value", return_value=["U_ADMIN1"]),
    ):
        from src.services.providers.base import _notify_user_not_found

        # Must not raise
        _notify_user_not_found("missing@company.com", "Alicloud")
