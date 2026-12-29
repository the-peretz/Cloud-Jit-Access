"""ops_notify skips admins the last Slack walk recorded as inactive, and fails open on anything unusual."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.services.ops_notify import ADMIN_HEALTH_KEY, notify_operators

CONFIG = "src.services.ops_notify.get_config_value"


def _fresh(**over):
    doc = {
        "inactive_user_ids": ["U_GONE"],
        "unknown_user_ids": [],
        "departed_emails": [],
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "reported": [],
    }
    doc.update(over)
    return doc


def _run(health, admins=("U_GONE", "U_OK"), caplog=None):
    client = MagicMock()

    def cfg(key):
        if key == ADMIN_HEALTH_KEY:
            if isinstance(health, Exception):
                raise health
            return health
        return {"ops_channel": "C_OPS", "admin_users": list(admins)}[key]

    with patch(CONFIG, side_effect=cfg):
        ok = notify_operators(client, reason="end_handler_failed", detail="detail")
    return ok, [c.kwargs["channel"] for c in client.chat_postMessage.call_args_list]


def test_a_deactivated_admin_is_not_messaged(caplog):
    caplog.set_level(logging.INFO, logger="src.services.ops_notify")
    ok, posted = _run(_fresh())
    assert ok and posted == ["C_OPS", "U_OK"]
    assert "ops_alert.skipped_inactive count=1" in caplog.text


_NAIVE = (datetime.now(timezone.utc)).replace(tzinfo=None).isoformat()
_OLD = (datetime.now(timezone.utc) - timedelta(days=4)).isoformat()


@pytest.mark.parametrize(
    "health",
    [KeyError("x"), None, "x", _fresh(checked_at=_OLD), _fresh(checked_at=_NAIVE), _fresh(inactive_user_ids="U_GONE")],
)
def test_unusable_health_doc_skips_nobody(health):
    _, posted = _run(health)
    assert posted == ["C_OPS", "U_GONE", "U_OK"]


def test_skip_never_removes_the_last_admin():
    _, posted = _run(_fresh(), admins=("U_GONE",))
    assert "U_GONE" in posted


def test_unknown_ids_are_still_messaged():
    _, posted = _run(_fresh(inactive_user_ids=[], unknown_user_ids=["U_OK"]), admins=("U_OK",))
    assert posted == ["C_OPS", "U_OK"]


def test_future_dated_health_doc_skips_nobody():
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    _, posted = _run(_fresh(checked_at=future))
    assert posted == ["C_OPS", "U_GONE", "U_OK"]


def _run_with_failing(health, admins, failing):
    client = MagicMock()

    def post(channel, text):
        if channel in failing:
            raise RuntimeError("im_not_open")

    client.chat_postMessage.side_effect = post

    def cfg(key):
        if key == ADMIN_HEALTH_KEY:
            return health
        return {"ops_channel": "C_OPS", "admin_users": list(admins)}[key]

    with patch(CONFIG, side_effect=cfg):
        ok = notify_operators(client, reason="end_handler_failed", detail="detail")
    return ok


def test_all_admins_inactive_and_every_guard_readded_dm_failing_is_no_admin_detail(caplog):
    ok = _run_with_failing(_fresh(inactive_user_ids=["U_A", "U_B"]), ("U_A", "U_B"), {"U_A", "U_B"})
    assert ok is True
    assert caplog.text.count("cause=detail_no_admin") == 1
    assert "detail_undelivered" not in caplog.text
    assert [r.levelno for r in caplog.records if "detail_no_admin" in r.getMessage()] == [logging.WARNING]


def test_all_admins_inactive_and_a_guard_readded_dm_succeeding_is_plain_delivery(caplog):
    ok = _run_with_failing(_fresh(inactive_user_ids=["U_A", "U_B"]), ("U_A", "U_B"), {"U_A"})
    assert ok is True
    assert "detail_no_admin" not in caplog.text
    assert "detail_undelivered" not in caplog.text


def test_a_reachable_admin_whose_dm_fails_is_still_detail_undelivered(caplog):
    ok = _run_with_failing(_fresh(inactive_user_ids=["U_GONE"]), ("U_GONE", "U_OK"), {"U_OK"})
    assert ok is False
    assert caplog.text.count("cause=detail_undelivered") == 1
    assert "detail_no_admin" not in caplog.text


def test_all_admins_inactive_and_channel_and_every_dm_failing_is_all_failed(caplog):
    ok = _run_with_failing(_fresh(inactive_user_ids=["U_A", "U_B"]), ("U_A", "U_B"), {"C_OPS", "U_A", "U_B"})
    assert ok is False
    assert "cause=all_failed" in caplog.text
    assert "detail_no_admin" not in caplog.text
