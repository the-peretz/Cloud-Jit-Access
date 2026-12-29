"""Delivered = at least one carrier (an admin DM, or the channel when it got the full text) received the message."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest

from src.services.ops_notify import notify_operators, notify_operators_delivery, post_ops_text

CONFIG = "src.services.ops_notify.get_config_value"


class _SlackError(Exception):
    def __init__(self, code):
        super().__init__("boom")
        self.response = {"error": code}


def _world(*, failing=(), admins=("U_BAD", "U_OK"), channel="C_OPS", exc=None):
    client = MagicMock()

    def post_message(*, channel, text):
        if channel in failing:
            raise (exc or RuntimeError("Slack unavailable"))

    client.chat_postMessage.side_effect = post_message
    cfg = patch(CONFIG, side_effect=lambda key: {"ops_channel": channel, "admin_users": list(admins)}[key])
    return client, cfg


@pytest.fixture(autouse=True)
def _log_level(caplog):
    caplog.set_level(logging.INFO, logger="src.services.ops_notify")


def test_one_failing_admin_with_detail_is_delivered_when_another_admin_got_it(caplog):
    client, cfg = _world(failing={"U_BAD"})
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is True
    assert "cloud_access.ops_alert.partial delivered=2 total=3" in caplog.text
    assert "cloud_access.ops_alert.undelivered" not in caplog.text


def test_channel_only_with_detail_is_not_delivered(caplog):
    client, cfg = _world(failing={"U_BAD", "U_OK"})
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is False
    assert "cloud_access.ops_alert.undelivered cause=detail_undelivered delivered=1 total=3" in caplog.text


def test_channel_only_without_detail_is_delivered():
    client, cfg = _world(failing={"U_BAD", "U_OK"})
    with cfg:
        assert notify_operators(client, reason="threshold") is True


def test_no_admin_configured_the_channel_carries_a_detail_alert():
    client, cfg = _world(admins=())
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is True


def test_every_destination_failing_logs_all_failed(caplog):
    client, cfg = _world(failing={"C_OPS", "U_BAD", "U_OK"})
    with cfg:
        assert notify_operators(client, reason="threshold") is False
    assert "cloud_access.ops_alert.undelivered cause=all_failed delivered=0 total=3" in caplog.text


def test_no_destination_and_unreadable_config_log_their_causes(caplog):
    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": None, "admin_users": []}[key]):
        assert notify_operators(client, reason="threshold") is False
    assert "cloud_access.ops_alert.undelivered cause=no_destination delivered=0 total=0" in caplog.text
    caplog.clear()
    with patch(CONFIG, side_effect=RuntimeError("down")):
        assert notify_operators(client, reason="threshold") is False
    assert "cloud_access.ops_alert.undelivered cause=config_unreadable delivered=0 total=0" in caplog.text


def test_the_failure_line_carries_the_slack_error_code_but_no_destination(caplog):
    client, cfg = _world(failing={"U_BAD"}, exc=_SlackError("user_not_found"))
    with cfg:
        notify_operators(client, reason="threshold")
    assert "error=user_not_found" in caplog.text
    assert "U_BAD" not in caplog.text


def test_the_failure_line_without_a_response_logs_error_none(caplog):
    client, cfg = _world(failing={"U_BAD"})
    with cfg:
        notify_operators(client, reason="threshold")
    assert "error=None" in caplog.text


def test_delivery_counts_are_unchanged():
    client, cfg = _world(failing={"U_BAD"})
    with cfg:
        assert notify_operators_delivery(client, reason="threshold") == (2, 3)


def test_post_ops_text_counts_the_channel_as_a_carrier():
    client, cfg = _world(failing={"U_BAD", "U_OK"})
    with cfg:
        assert post_ops_text(client, "plain") is True


# --- a detail alert with no reachable admin: delivered once, loudly -------------------------------------------

NO_ADMIN = "cloud_access.ops_alert.undelivered cause=detail_no_admin delivered=1 total=1"


def test_empty_admin_list_with_detail_is_delivered_with_one_no_admin_token(caplog):
    client, cfg = _world(admins=())
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is True
    assert caplog.text.count("cause=detail_no_admin") == 1
    assert NO_ADMIN in caplog.text
    assert [r.levelno for r in caplog.records if "detail_no_admin" in r.getMessage()] == [logging.WARNING]
    assert "request=r-1" not in caplog.text


def test_only_admin_equal_to_the_channel_with_detail_is_delivered_with_one_no_admin_token(caplog):
    client, cfg = _world(admins=("C_OPS",))
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is True
    assert caplog.text.count("cause=detail_no_admin") == 1


def test_no_admin_without_detail_logs_no_token(caplog):
    client, cfg = _world(admins=())
    with cfg:
        assert notify_operators(client, reason="threshold") is True
    assert "cloud_access.ops_alert" not in caplog.text


def test_no_admin_and_a_failing_channel_is_undelivered_without_the_no_admin_token(caplog):
    client, cfg = _world(admins=(), failing={"C_OPS"})
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is False
    assert "cause=all_failed" in caplog.text
    assert "detail_no_admin" not in caplog.text


def test_a_reachable_admin_whose_dm_fails_keeps_the_undelivered_semantics(caplog):
    client, cfg = _world(admins=("U_BAD",), failing={"U_BAD"})
    with cfg:
        assert notify_operators(client, reason="threshold", detail="request=r-1") is False
    assert caplog.text.count("cause=detail_undelivered") == 1
    assert "detail_no_admin" not in caplog.text


def test_admins_filtered_out_by_the_reachability_seam_count_as_no_admin(caplog):
    client, cfg = _world(admins=("U_OK",))
    with cfg, patch("src.services.ops_notify._admin_is_reachable", return_value=False):
        assert notify_operators(client, reason="threshold", detail="request=r-1") is True
    assert [c.kwargs["channel"] for c in client.chat_postMessage.call_args_list] == ["C_OPS"]
    assert caplog.text.count("cause=detail_no_admin") == 1


def test_one_failing_admin_logs_exactly_one_partial_token(caplog):
    client, cfg = _world(failing={"U_BAD"})
    with cfg:
        notify_operators(client, reason="threshold", detail="request=r-1")
    assert caplog.text.count("cloud_access.ops_alert.partial") == 1


def test_handle_alert_threshold_marks_alerted_once_and_does_not_hold_when_no_admin_exists():
    from src.services.grant_reconciliation import _handle_alert_threshold
    from tests.services.test_grant_alert_threshold import pending_request

    client, cfg = _world(admins=())
    with (
        cfg,
        patch("src.services.grant_reconciliation.mark_grant_reconciliation_alerted", return_value=True) as mark,
    ):
        result = _handle_alert_threshold(pending_request(), client)
    assert result == {"statusCode": 202, "result": "pending_alerted"}
    mark.assert_called_once()
    assert client.chat_postMessage.call_count == 1
