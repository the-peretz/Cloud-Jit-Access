"""The ops alert reasons the sandbox lease lifecycle registers (Plan 2 Task 5c, ruling 15)."""

from unittest.mock import MagicMock, patch

import pytest

from src.services import ops_notify

LEASE_REASONS = (
    "sandbox_lease_frozen",
    "sandbox_provisioning_failed",
    "sandbox_unknown_isb_status",
    "sandbox_lease_orphan",
    "sandbox_activation_refused",
    "sandbox_freeze_refused",
    "sandbox_isb_unconfigured",
    "sandbox_notice_undeliverable",
    "sandbox_isb_unauthorized",
)


@pytest.mark.parametrize("reason", LEASE_REASONS)
def test_every_lease_reason_is_registered_and_notifies(reason):
    client = MagicMock()
    lookup = {"ops_channel": "C-OPS", "admin_users": ["U-ADMIN"]}
    with patch("src.services.ops_notify.get_config_value", side_effect=lambda key, *a, **k: lookup[key]):
        assert ops_notify.notify_operators(client, reason=reason, detail="the detail") is True
    texts = {call.kwargs["channel"]: call.kwargs["text"] for call in client.chat_postMessage.call_args_list}
    assert texts["C-OPS"] == ops_notify.OPERATOR_MESSAGES[reason]
    assert texts["U-ADMIN"] == "the detail"


def test_the_channel_text_of_a_lease_alert_names_no_person():
    for reason in LEASE_REASONS:
        assert "@" not in ops_notify.OPERATOR_MESSAGES[reason]


def test_provisioning_failed_text_points_at_a_possible_orphan_lease():
    message = ops_notify.OPERATOR_MESSAGES["sandbox_provisioning_failed"]
    assert "possible orphan ISB lease; check ISB for" in message
