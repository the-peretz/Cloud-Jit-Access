"""Issue #46: a declined or raising scheduled-expiry delete must reach
operators exactly once, with no retry and no identifier in CloudWatch.

Only the provider, the row read, Slack and the config read are faked. The
coverage walk runs for real against tests/conftest.py's autouse empty-index
stub, so ``covering`` is None unless a test patches it.
"""

import logging
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest

import src.app_revoke as revoke_module
from src.core.provider_catalog import UnknownProvider
from src.services.ops_notify import OPERATOR_MESSAGES
from tests.core._scheduled_revoke_support import (
    ACCOUNT,
    EMAIL,
    FAILED,
    REASON,
    REQUEST_ID,
    ROLE,
    SLACK_FAILED,
    TOKEN,
    _assert_no_leak,
    _event,
    _fire,
    _provider,
    _row,
)


# --- both states: success and covered stay silent ---------------------------


def test_a_successful_expiry_delete_raises_no_alert(caplog):
    notify = MagicMock(return_value=True)
    provider = _provider({"success": True, "error": None})

    result, expire, _ = _fire(caplog, provider=provider, notify=notify)

    assert result == {"statusCode": 200, "body": "ok"}
    provider.revoke_role.assert_called_once()
    expire.assert_called_once()
    notify.assert_not_called()
    assert TOKEN not in caplog.text


def test_a_covered_expiry_raises_no_alert(caplog):
    notify = MagicMock(return_value=True)
    provider = _provider({"success": False})
    covering = MagicMock(request_id="req-later")

    with patch("src.app_revoke.find_covering_grant", return_value=covering):
        result, _, _ = _fire(caplog, provider=provider, notify=notify)

    assert result == {"statusCode": 200, "body": "covered"}
    provider.revoke_role.assert_not_called()
    notify.assert_not_called()
    assert TOKEN not in caplog.text


# --- failure: declined ------------------------------------------------------


@pytest.mark.parametrize(
    "declined",
    [
        {"success": False, "error": "SDK body secret-sdk-detail", "error_code": "ThrottlingException"},
        {"success": False, "error": "Provider configuration failed."},
        {"success": None},
        None,
        "not-a-dict",
    ],
    ids=["aws-client-error", "no-error-code", "success-not-true", "none", "non-dict"],
)
def test_a_declined_expiry_delete_alerts_exactly_once_and_is_not_retried(caplog, declined):
    notify = MagicMock(return_value=True)
    provider = _provider(declined)

    result, expire, _ = _fire(caplog, provider=provider, notify=notify)

    assert result == FAILED
    provider.revoke_role.assert_called_once()
    expire.assert_not_called()
    notify.assert_called_once()
    assert notify.call_args.kwargs["reason"] == REASON
    detail = notify.call_args.kwargs["detail"]
    assert f"request={REQUEST_ID}" in detail
    assert f"requester={EMAIL}" in detail
    assert f"account={ACCOUNT}" in detail
    assert f"permission={ROLE}" in detail
    assert "provider=aws" in detail
    assert caplog.text.count(TOKEN) == 1
    _assert_no_leak(caplog.text)
    assert "secret-sdk-detail" not in caplog.text
    assert "secret-sdk-detail" not in detail


def test_an_aws_error_code_is_named_in_the_log_line(caplog):
    provider = _provider({"success": False, "error": "x", "error_code": "AccessDeniedException"})

    _fire(caplog, provider=provider, notify=MagicMock(return_value=True))

    line = next((r.getMessage() for r in caplog.records if TOKEN in r.getMessage()), "")
    assert "provider=aws" in line
    assert f"account_id={ACCOUNT}" in line
    assert "error_code=AccessDeniedException" in line


def test_an_unsafe_error_code_is_not_logged(caplog):
    provider = _provider({"success": False, "error_code": "bad code\nwith newline secret-code"})

    _fire(caplog, provider=provider, notify=MagicMock(return_value=True))

    assert "secret-code" not in caplog.text
    assert "error_code=None" in caplog.text


# --- failure: raised --------------------------------------------------------


def test_a_raising_provider_delete_alerts_once_and_does_not_propagate(caplog):
    notify = MagicMock(return_value=True)
    provider = _provider(raises=RuntimeError("secret exception body"))

    result, expire, _ = _fire(caplog, provider=provider, notify=notify)

    assert result == FAILED
    provider.revoke_role.assert_called_once()
    expire.assert_not_called()
    notify.assert_called_once()
    assert caplog.text.count(TOKEN) == 1
    assert "exception_class=RuntimeError" in caplog.text
    assert "secret exception body" not in caplog.text
    _assert_no_leak(caplog.text)


def test_an_unresolvable_provider_alerts_once_and_does_not_propagate(caplog):
    notify = MagicMock(return_value=True)

    result, expire, _ = _fire(caplog, get_provider_raises=UnknownProvider("aws"), notify=notify)

    assert result == FAILED
    expire.assert_not_called()
    notify.assert_called_once()
    assert "exception_class=UnknownProvider" in caplog.text
    assert caplog.text.count(TOKEN) == 1


# --- the alert survives Slack, and never retries it -------------------------


@pytest.mark.parametrize(
    "notify,slack_raises",
    [
        (MagicMock(return_value=False), None),
        (MagicMock(side_effect=RuntimeError("slack down")), None),
        (MagicMock(side_effect=ValueError("unsupported reconciliation notification reason")), None),
        (MagicMock(return_value=True), RuntimeError("no gateway env")),
    ],
    ids=["notify-false", "notify-raises", "unknown-reason", "client-build-raises"],
)
def test_a_slack_failure_still_logs_the_token_and_returns_normally(caplog, notify, slack_raises):
    provider = _provider({"success": False})

    result, _, _ = _fire(caplog, provider=provider, notify=notify, slack_raises=slack_raises)

    assert result == FAILED
    assert caplog.text.count(TOKEN) == 1
    assert SLACK_FAILED in caplog.text
    assert notify.call_count <= 1
    _assert_no_leak(caplog.text)


def test_the_token_is_logged_before_slack_is_touched(caplog):
    order = []
    provider = _provider({"success": False})

    def build_client():
        order.append("slack" if TOKEN in caplog.text else "slack-before-token")
        return MagicMock()

    with patch("src.app_revoke._get_slack_client", side_effect=build_client):
        with caplog.at_level(logging.INFO), ExitStack() as stack:
            stack.enter_context(patch("src.app_revoke.get_access_request", return_value=_row()))
            stack.enter_context(patch("src.app_revoke.get_provider", return_value=provider))
            stack.enter_context(patch("src.app_revoke.notify_reconciliation_operators", MagicMock(return_value=True)))
            revoke_module.lambda_handler(_event(), {})

    assert order == ["slack"]


# --- the REAL notifier: the reason key exists and routes correctly ----------


def test_the_real_notifier_posts_a_generic_channel_line_and_an_identified_admin_dm(caplog):
    provider = _provider({"success": False})
    slack = MagicMock()

    result, _, _ = _fire(caplog, provider=provider, slack=slack)  # notify=None -> real notify_operators

    assert result == FAILED
    texts = {c.kwargs["channel"]: c.kwargs["text"] for c in slack.chat_postMessage.call_args_list}
    assert set(texts) == {"C_OPS", "U_ADMIN"}
    assert texts["C_OPS"] == OPERATOR_MESSAGES[REASON]
    assert REQUEST_ID not in texts["C_OPS"]
    assert EMAIL not in texts["C_OPS"]
    assert f"request={REQUEST_ID}" in texts["U_ADMIN"]
    assert f"requester={EMAIL}" in texts["U_ADMIN"]
    assert "Revoke" in texts["U_ADMIN"]
    assert SLACK_FAILED not in caplog.text
