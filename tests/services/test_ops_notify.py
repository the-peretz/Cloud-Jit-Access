"""The operator notifier, provider-free so the GitHub worker Lambdas can import it.

The four ``test_operator_notification_*`` cases moved here verbatim from
tests/test_grant_reconciliation_service.py; only the patch target changed,
because ``notify_operators`` resolves ``get_config_value`` in THIS module's
globals now.
"""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.services.ops_notify import OPERATOR_MESSAGES, notify_operators, notify_operators_delivery

CONFIG = "src.services.ops_notify.get_config_value"


def test_operator_notification_fails_closed_without_any_valid_destination():
    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": None, "admin_users": [None, ""]}[key]):
        notified = notify_operators(client, reason="threshold")
    assert notified is False
    client.chat_postMessage.assert_not_called()


def test_operator_notification_reports_config_read_failure_without_sensitive_values(caplog):
    client = MagicMock()
    with patch(CONFIG, side_effect=RuntimeError("secret-request-id secret-operation-id")):
        notified = notify_operators(client, reason="threshold")
    assert notified is False
    client.chat_postMessage.assert_not_called()
    assert "RuntimeError" in caplog.text
    assert "secret-request-id" not in caplog.text
    assert "secret-operation-id" not in caplog.text


def test_one_failing_admin_does_not_make_a_generic_alert_undelivered():
    client = MagicMock()

    def post_message(*, channel, text):
        if channel == "U_FIRST_ADMIN":
            raise RuntimeError("Slack unavailable")

    client.chat_postMessage.side_effect = post_message
    with patch(
        CONFIG,
        side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_FIRST_ADMIN", "C_OPS", "U_SECOND_ADMIN"]}[
            key
        ],
    ):
        notified = notify_operators(client, reason="threshold")
    assert notified is True
    assert [c.kwargs["channel"] for c in client.chat_postMessage.call_args_list] == [
        "C_OPS",
        "U_FIRST_ADMIN",
        "U_SECOND_ADMIN",
    ]


def test_operator_notification_confirms_all_unique_destinations():
    client = MagicMock()
    with patch(
        CONFIG, side_effect=lambda key: {"ops_channel": " C_OPS ", "admin_users": ["U_ADMIN", "C_OPS", "U_ADMIN"]}[key]
    ):
        notified = notify_operators(client, reason="threshold")
    assert notified is True
    assert [c.kwargs["channel"] for c in client.chat_postMessage.call_args_list] == ["C_OPS", "U_ADMIN"]


def test_channel_gets_generic_text_and_admins_get_stripped_detail():
    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key]):
        notify_operators(client, reason="github_revoke_gave_up", detail="  grant_id=g-1 reason=x  ")
    texts = {c.kwargs["channel"]: c.kwargs["text"] for c in client.chat_postMessage.call_args_list}
    assert texts["C_OPS"] == OPERATOR_MESSAGES["github_revoke_gave_up"]
    assert texts["U_ADMIN"] == "grant_id=g-1 reason=x"


@pytest.mark.parametrize("detail", [None, "", "   ", 42])
def test_absent_blank_or_non_string_detail_falls_back_to_the_generic_text(detail):
    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key]):
        notify_operators(client, reason="github_reconcile_sweep", detail=detail)
    texts = [c.kwargs["text"] for c in client.chat_postMessage.call_args_list]
    assert texts == [OPERATOR_MESSAGES["github_reconcile_sweep"]] * 2


def test_an_unknown_reason_raises_before_any_post():
    client = MagicMock()
    with pytest.raises(ValueError, match="unsupported reconciliation notification reason"):
        notify_operators(client, reason="nope")
    client.chat_postMessage.assert_not_called()


def test_the_two_github_reasons_carry_the_exact_operator_text():
    assert OPERATOR_MESSAGES["github_revoke_gave_up"] == (
        "A GitHub repository revocation could not complete and needs an operator. Managed access may still be live."
    )
    assert OPERATOR_MESSAGES["github_reconcile_sweep"] == (
        "The GitHub reconciliation sweep found an overdue or lost item. Operator review is required."
    )


@pytest.mark.parametrize(
    "reason",
    [
        "github_approval_post_failed",
        "github_config_blocked",
        "github_dispatch_failed",
        "github_grant_unresolved",
        "github_grant_refused",
    ],
)
def test_each_task_22a_reason_is_accepted_and_names_no_repository_or_user(reason):
    """Task 22a. Each of the five reasons must be a real ``OPERATOR_MESSAGES``
    key (``notify_operators`` raises ``ValueError`` for anything else) and the
    channel text must name no repository id or user id -- those belong only
    in the admin DM detail, never the shared channel line."""
    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": []}[key]):
        notified = notify_operators(client, reason=reason)
    assert notified is True
    text = client.chat_postMessage.call_args.kwargs["text"]
    assert text == OPERATOR_MESSAGES[reason]
    assert "repo" not in text.lower()
    assert "81000001" not in text
    assert "840000002" not in text


def test_the_notifier_imports_no_provider_scheduler_or_grant_execution_module():
    """The GitHub workers import this module; their Terraform env pins are
    derived from their import closure, so a provider import here would demand
    cloud credentials on a Lambda that must never hold them.

    Walks BOTH ``ast.Import`` and ``ast.ImportFrom`` (the same shape
    ``tests/services/test_slack_client.py``'s equivalent pin uses) -- an
    ``ImportFrom``-only walk lets a bare ``import src.foo`` slip through
    undetected, which is exactly the gap a 2026-09-22 review found here."""
    source = Path("src/services/ops_notify.py").read_text()
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    imported.add(alias.name)
    assert imported == {"src.services.dynamo"}, imported


def test_the_scheduled_expiry_revoke_failure_reason_has_a_generic_channel_message():
    """Issue #46. The scheduled-expiry path posts this reason; without the key,
    notify_operators raises ValueError and the alert is dead in production.
    The channel line names no request, user or account -- identifiers go only
    to admin DMs via ``detail``."""
    text = OPERATOR_MESSAGES["scheduled_expiry_revoke_failed"]
    assert text == (
        "A scheduled cloud access expiry could not remove the assignment at the provider. "
        "Access may still be live past its approved expiry. Operator action is required."
    )
    assert "@" not in text

    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key]):
        notified = notify_operators(client, reason="scheduled_expiry_revoke_failed", detail="request=req-1")
    assert notified is True
    texts = {c.kwargs["channel"]: c.kwargs["text"] for c in client.chat_postMessage.call_args_list}
    assert texts == {"C_OPS": text, "U_ADMIN": "request=req-1"}


def test_post_ops_text_sends_same_text_to_channel_and_admins():
    from src.services.ops_notify import post_ops_text

    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": "C1", "admin_users": ["U1"]}[key]):
        assert post_ops_text(client, "plain text") is True
    assert [(c.kwargs["channel"], c.kwargs["text"]) for c in client.chat_postMessage.call_args_list] == [
        ("C1", "plain text"),
        ("U1", "plain text"),
    ]


def test_post_ops_text_never_raises():
    from src.services.ops_notify import post_ops_text

    client = MagicMock()
    with patch("src.services.ops_notify._notify_ops", side_effect=RuntimeError("boom")):
        assert post_ops_text(client, "x") is False


# --- how many destinations a notification reached (gap review B I-1) -------------------------------------------


def _admins(client, *, failing=()):
    def post_message(*, channel, text):
        if channel in failing:
            raise RuntimeError("Slack unavailable")

    client.chat_postMessage.side_effect = post_message
    return patch(CONFIG, side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_BAD", "U_OK"]}[key])


def test_delivery_counts_the_destinations_that_received_the_message():
    client = MagicMock()
    with _admins(client, failing={"U_BAD"}):
        assert notify_operators_delivery(client, reason="threshold") == (2, 3)
    with _admins(client):
        assert notify_operators_delivery(client, reason="threshold") == (3, 3)


def test_delivery_is_zero_of_zero_without_a_destination_or_a_config_read():
    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": None, "admin_users": []}[key]):
        assert notify_operators_delivery(client, reason="threshold") == (0, 0)
    with patch(CONFIG, side_effect=RuntimeError("down")):
        assert notify_operators_delivery(client, reason="threshold") == (0, 0)


def test_a_partial_failure_with_a_carrier_reached_is_delivered():
    client = MagicMock()
    with _admins(client, failing={"U_BAD"}):
        assert notify_operators(client, reason="threshold") is True


def test_delivery_refuses_an_unregistered_reason_like_notify_operators():
    with pytest.raises(ValueError):
        notify_operators_delivery(MagicMock(), reason="not_registered")


def test_the_grant_invariant_reason_has_a_generic_channel_message():
    """Task 4. The sweep's alert posts this reason; without the key notify_operators
    raises ValueError. The channel line names no request, user or account."""
    text = OPERATOR_MESSAGES["grant_invariant_violation"]
    assert text == (
        "Automated checks found cloud access rows whose expiry state is inconsistent. Operator review is required."
    )
    assert "@" not in text

    client = MagicMock()
    with patch(CONFIG, side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key]):
        notified = notify_operators(client, reason="grant_invariant_violation", detail="request=req-1")
    assert notified is True
    texts = {c.kwargs["channel"]: c.kwargs["text"] for c in client.chat_postMessage.call_args_list}
    assert texts == {"C_OPS": text, "U_ADMIN": "request=req-1"}
