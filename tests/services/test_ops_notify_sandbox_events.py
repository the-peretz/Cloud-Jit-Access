"""The ops alert reason the ISB event consumer registers (Plan 2 Task 6, rulings 15 and R5-11)."""

from unittest.mock import MagicMock, patch

from src.services import ops_notify

REASON = "sandbox_account_needs_admin"


def test_the_account_event_reason_is_registered_and_notifies():
    client = MagicMock()
    lookup = {"ops_channel": "C-OPS", "admin_users": ["U-ADMIN"]}
    with patch("src.services.ops_notify.get_config_value", side_effect=lambda key, *a, **k: lookup[key]):
        assert ops_notify.notify_operators(client, reason=REASON, detail="the detail") is True
    texts = {call.kwargs["channel"]: call.kwargs["text"] for call in client.chat_postMessage.call_args_list}
    assert texts["C-OPS"] == ops_notify.OPERATOR_MESSAGES[REASON]
    assert texts["U-ADMIN"] == "the detail"


def test_the_channel_text_names_no_account_and_no_person():
    """The ops channel may be shared: the account id and the event type go to the admin DM only."""
    message = ops_notify.OPERATOR_MESSAGES[REASON]
    assert "@" not in message
    assert not any(char.isdigit() for char in message)
    assert "admin" in message.lower()


def test_the_reason_is_one_of_the_documented_alerts():
    """The runbook's alert list must name every sandbox reason an operator can receive."""
    from pathlib import Path

    runbook = (Path(__file__).parents[2] / "docs" / "runbooks" / "aws-sandbox-isb.md").read_text()
    assert f"`{REASON}`" in runbook
