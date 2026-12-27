"""Capturing the approval message's Slack coordinates at post time.

``send_approval_request_to_channel`` must surface the ``chat_postMessage``
response so the delivery seam can persist ``(channel, ts)`` on the request row.
Only the APPROVAL-CHANNEL post is recorded as the COORDINATES: the admin DM
fan-out posts the same buttons, and recording those would let the last DM
overwrite the channel's ts. (Every copy is also appended as a ref; that is
covered in test_approval_message_refs.py.)
"""

from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest


@pytest.fixture(autouse=True)
def append_refs():
    """Keep the ref append off boto3; these tests only pin the coordinates."""
    with patch("src.services.submission_delivery.append_approval_message_refs") as append:
        yield append


def _approval_request() -> AccessRequest:
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status="pending",
        created_at="2026-08-25T08:00:00+00:00",
    )
    request.submission_account_name = "prod-account"
    request.submission_approval_channel = "C_APPROVALS"
    request.submission_admin_user_ids = ["U_ADMIN1"]
    request.submission_message_kind = "approval"
    return request


class TestNotificationsReturnsThePostResponse:
    def test_send_approval_request_to_channel_returns_the_slack_response(self):
        from src.services import notifications

        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "1723456789.000100"}

        response = notifications.send_approval_request_to_channel(
            client,
            _approval_request(),
            account_name="prod-account",
            channel_id="C_APPROVALS",
            client_msg_id="msg-1",
        )

        assert response == {"ok": True, "ts": "1723456789.000100"}


class TestDeliveryCapturesCoordinates:
    def test_channel_post_persists_channel_and_ts(self):
        import src.services.submission_delivery as delivery_service

        request = _approval_request()
        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "1723456789.000100"}

        with patch.object(delivery_service, "update_approval_message_coordinates") as update:
            delivery_service._send_destination(
                client,
                request,
                destination_key="approval:C_APPROVALS",
                destination_kind="approval",
                channel="C_APPROVALS",
            )

        update.assert_called_once_with(
            "req-1",
            channel_id="C_APPROVALS",
            message_ts="1723456789.000100",
        )

    def test_admin_dm_post_does_not_overwrite_the_channel_coordinates(self):
        """The admin fan-out carries the same approve buttons but is NOT the
        message reconciliation re-renders. Recording it would let the last DM's
        ts win and point the presenter at a DM instead of the approval channel.
        """
        import src.services.submission_delivery as delivery_service

        request = _approval_request()
        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "9999999999.000200"}

        with patch.object(delivery_service, "update_approval_message_coordinates") as update:
            delivery_service._send_destination(
                client,
                request,
                destination_key="approval:U_ADMIN1",
                destination_kind="approval",
                channel="U_ADMIN1",
            )

        update.assert_not_called()

    def test_auto_approved_notice_never_becomes_the_coordinate(self, append_refs):
        """The notice is recorded as an ``auto_approved`` ref (see
        test_approval_message_refs.py) but never as approval_message_channel/ts:
        reconciliation would re-render that message as an approval."""
        import src.services.submission_delivery as delivery_service

        request = _approval_request()
        request.submission_message_kind = "auto_approved"
        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "1723456789.000300"}

        with (
            patch.object(delivery_service, "_deciding_workflow_name", return_value=None),
            patch.object(delivery_service, "update_approval_message_coordinates") as update,
        ):
            delivery_service._send_destination(
                client,
                request,
                destination_key="auto_approved:C_APPROVALS",
                destination_kind="auto_approved",
                channel="C_APPROVALS",
            )

        update.assert_not_called()
        append_refs.assert_called_once_with(
            "req-1",
            [{"channel": "C_APPROVALS", "ts": "1723456789.000300", "kind": "auto_approved"}],
        )

    def test_a_failed_coordinate_write_never_fails_the_delivery(self):
        """The Slack message is already posted at this point. Raising here
        aborts the destination before it is marked delivered, so the redrive
        would POST THE APPROVAL MESSAGE A SECOND TIME. Swallow and log.
        """
        import src.services.submission_delivery as delivery_service

        request = _approval_request()
        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "1723456789.000100"}

        with patch.object(
            delivery_service,
            "update_approval_message_coordinates",
            side_effect=RuntimeError("dynamo is unavailable"),
        ):
            delivery_service._send_destination(
                client,
                request,
                destination_key="approval:C_APPROVALS",
                destination_kind="approval",
                channel="C_APPROVALS",
            )

    def test_a_response_without_a_ts_records_nothing(self):
        import src.services.submission_delivery as delivery_service

        request = _approval_request()
        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True}

        with patch.object(delivery_service, "update_approval_message_coordinates") as update:
            delivery_service._send_destination(
                client,
                request,
                destination_key="approval:C_APPROVALS",
                destination_kind="approval",
                channel="C_APPROVALS",
            )

        update.assert_not_called()

    def test_a_slack_response_object_is_read_via_its_data_payload(self):
        """The real client returns a SlackResponse, not a dict -- the same
        normalization ``_resolve_requester_email`` needs for users_info."""
        import src.services.submission_delivery as delivery_service

        class FakeSlackResponse:
            def __init__(self):
                self.data = {"ok": True, "ts": "1723456789.000400"}

            def __getitem__(self, key):
                return self.data[key]

        request = _approval_request()
        client = MagicMock()
        client.chat_postMessage.return_value = FakeSlackResponse()

        with patch.object(delivery_service, "update_approval_message_coordinates") as update:
            delivery_service._send_destination(
                client,
                request,
                destination_key="approval:C_APPROVALS",
                destination_kind="approval",
                channel="C_APPROVALS",
            )

        update.assert_called_once_with(
            "req-1",
            channel_id="C_APPROVALS",
            message_ts="1723456789.000400",
        )
