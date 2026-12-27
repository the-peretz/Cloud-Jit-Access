"""The requester's first Slack message must be honest about the decision
already made.

An auto-approved requester used to get "Your access request has been
submitted for approval" -- a false statement, since
submission_delivery.py's _resolve_submission_snapshot resolves and durably
stores submission_message_kind ("auto_approved" vs "approval") BEFORE any
destination, including the requester's own confirmation, is ever sent.
"""

from unittest.mock import MagicMock, Mock

import boto3
import pytest
from moto import mock_aws

from src.models.request import AccessRequest


@pytest.fixture
def submission_table():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {
                    "AttributeName": "submission_delivery_status",
                    "AttributeType": "S",
                },
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "status-index",
                    "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "submission-delivery-status-index",
                    "KeySchema": [
                        {
                            "AttributeName": "submission_delivery_status",
                            "KeyType": "HASH",
                        }
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        import src.services.dynamo as dynamo_service

        dynamo_service.reset_dynamodb()
        yield
        dynamo_service.reset_dynamodb()


def _stored_submission(request_id="submission-request-1"):
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        request_id=request_id,
    )
    request.submission_identity = '["T123","","A123","U12345","V123"]'
    request.submission_account_name = "Production-Main"
    request.submission_approval_channel = "C12345678"
    request.submission_admin_user_ids = ["U87654321"]
    request.submission_delivery_status = "pending"
    request.submission_delivered_destinations = []
    return request


def _stored_auto_approved(request_id="submission-auto-1"):
    request = _stored_submission(request_id)
    request.submission_message_kind = "auto_approved"
    return request


#: The mandated exact copy (coordinator review, I2): hedged rather than an
#: unconditional "approved", because send_submission_confirmation fires
#: BEFORE core.approvals.auto_approve() actually runs the grant engine --
#: that gate can still decline (sync provider failure, the approve-time
#: eligibility recheck, an exception falling back to manual Approve/Deny) or
#: the grant can later fail during reconciliation, and neither path sends a
#: corrected requester DM today.
_AUTO_APPROVED_CONFIRMATION_TEXT = (
    "Your access request qualifies for automatic approval and is being "
    "provisioned now. You'll get another message here once access is ready; "
    "if it can't be completed automatically, an admin will follow up."
)


def test_send_submission_confirmation_auto_approved_tells_the_truth():
    """An auto-approved requester's FIRST message must not say "submitted for
    approval" when the decision is already known -- it should use the
    mandated hedged copy instead."""
    import src.services.notifications as notification_service

    client = Mock()

    notification_service.send_submission_confirmation(
        client,
        slack_user_id="U12345678",
        client_msg_id="00000000-0000-5000-8000-000000000003",
        auto_approved=True,
    )

    call = client.chat_postMessage.call_args
    assert call.kwargs["channel"] == "U12345678"
    assert call.kwargs["text"] == _AUTO_APPROVED_CONFIRMATION_TEXT
    assert "submitted for approval" not in call.kwargs["text"]
    assert call.kwargs["client_msg_id"] == "00000000-0000-5000-8000-000000000003"
    assert call.kwargs["mrkdwn"] is False
    assert call.kwargs["unfurl_links"] is False
    assert call.kwargs["unfurl_media"] is False


def test_send_submission_confirmation_default_is_unchanged():
    """Manual-approval requests (the default) keep today's exact copy."""
    import src.services.notifications as notification_service

    client = Mock()

    notification_service.send_submission_confirmation(
        client,
        slack_user_id="U12345678",
        client_msg_id="00000000-0000-5000-8000-000000000004",
    )

    assert client.chat_postMessage.call_args.kwargs["text"] == ("Your access request has been submitted for approval.")


def test_auto_approved_delivery_requester_message_is_honest(submission_table):
    """End-to-end through the real durable outbox: an auto-approved request's
    requester destination must carry the honest copy, not the generic one."""
    import src.services.dynamo as dynamo_service
    from src.services.submission_delivery import deliver_submission_notifications

    request = _stored_auto_approved()
    dynamo_service.save_access_request(request)
    client = MagicMock()

    deliver_submission_notifications(client, request, owner_id="owner-auto")

    channel_call, requester_call = client.chat_postMessage.call_args_list
    assert requester_call.kwargs["channel"] == "U12345"
    assert requester_call.kwargs["text"] == _AUTO_APPROVED_CONFIRMATION_TEXT
    assert "submitted for approval" not in requester_call.kwargs["text"]


def test_manual_approval_delivery_keeps_the_submitted_for_approval_copy(submission_table):
    """A manual-approval request's requester message stays exactly the
    historical copy -- only auto-approved requests get the new honest text."""
    import src.services.dynamo as dynamo_service
    from src.services.submission_delivery import deliver_submission_notifications

    request = _stored_submission("submission-manual-1")
    dynamo_service.save_access_request(request)
    client = MagicMock()

    deliver_submission_notifications(client, request, owner_id="owner-manual")

    requester_call = [call for call in client.chat_postMessage.call_args_list if call.kwargs["channel"] == "U12345"]
    assert len(requester_call) == 1
    assert requester_call[0].kwargs["text"] == "Your access request has been submitted for approval."
