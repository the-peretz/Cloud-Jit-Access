from types import SimpleNamespace
from unittest.mock import Mock
from uuid import NAMESPACE_URL, uuid5

import pytest

from src.services import lane_notices, ops_notify
from src.services.lane_notices import notify_add_refusal
from src.services.providers import base


@pytest.fixture
def row():
    return SimpleNamespace(
        request_id="req-dev",
        user_email="alice@acme.example",
        slack_user_id="U123",
        account_id="sub-123",
        cloud_provider="azure-dev",
        permission="Reader",
    )


@pytest.fixture(autouse=True)
def admins(monkeypatch):
    spy = Mock()
    monkeypatch.setattr(base, "_notify_user_not_found", spy)
    return spy


@pytest.fixture(autouse=True)
def delivery(monkeypatch):
    spy = Mock(return_value=ops_notify._Delivery(1, 1, True, None))
    monkeypatch.setattr(ops_notify, "_deliver", spy)
    return spy


@pytest.mark.parametrize(
    "code, phrase",
    [
        ("lane_user_not_found", "no account"),
        ("lane_user_not_member", "not a member account"),
        ("lane_user_disabled", "disabled"),
        ("lane_assignment_exists", "existing role assignment"),
        ("lane_subscription_refused", "enabled subscription"),
        ("lane_assignment_name_taken", "earlier account"),
    ],
)
def test_requester_dm_names_tenant_and_reason(row, code, phrase, delivery):
    slack = Mock()
    notify_add_refusal(row, code, client=slack)
    text = lane_notices.requester_refusal_text(row, code)
    assert phrase in text and "Dev" in text and "policy" not in text.lower()
    assert row.account_id in text
    if code != "lane_subscription_refused":
        assert row.permission in text
    slack.chat_postMessage.assert_called_once_with(
        channel=row.slack_user_id,
        text=text,
        client_msg_id=str(uuid5(NAMESPACE_URL, f"cloud-access-lane-refusal:{row.request_id}:{code}")),
        mrkdwn=True,
        unfurl_links=False,
        unfurl_media=False,
    )
    if code != "lane_assignment_name_taken":
        delivery.assert_not_called()


def test_only_the_slack_text_is_escaped(row):
    row.permission = "<Reader&>"
    slack = Mock()
    notify_add_refusal(row, "lane_user_disabled", client=slack)
    assert row.permission in lane_notices.requester_refusal_text(row, "lane_user_disabled")
    assert "&lt;Reader&amp;&gt;" in slack.chat_postMessage.call_args.kwargs["text"]


@pytest.mark.parametrize("destination", ["U123", None])
def test_admins_still_hear_about_missing_user_even_if_dm_fails_or_is_skipped(row, admins, destination):
    row.slack_user_id = destination
    slack = Mock()
    slack.chat_postMessage.side_effect = RuntimeError()
    notify_add_refusal(row, "lane_user_not_found", client=slack)
    assert slack.chat_postMessage.call_count == int(bool(destination))
    admins.assert_called_once_with(row.user_email, "Azure · Dev")


def test_name_taken_alert_is_delivered(row, delivery):
    notify_add_refusal(row, "lane_assignment_name_taken", client=Mock())
    delivery.assert_called_once()
    assert "Azure · Dev" in delivery.call_args.args[1]
    assert row.request_id in delivery.call_args.kwargs["admin_text"]


def test_every_ops_reason_has_an_operator_message():
    assert set(lane_notices._OPS_REASONS.values()) <= set(ops_notify.OPERATOR_MESSAGES)


@pytest.mark.parametrize("provider, code", [("gcp", "lane_user_not_found"), ("azure-dev", "lane_role_refused")])
def test_no_requester_dm_for_other_lanes_or_unmapped_codes(row, provider, code):
    row.cloud_provider = provider
    slack = Mock()
    notify_add_refusal(row, code, client=slack)
    slack.chat_postMessage.assert_not_called()
    assert lane_notices.requester_refusal_text(row, code) is None
