"""Persistence of the approval message's Slack coordinates.

The reconciliation worker runs headless: without a stored (channel, ts) it has
no way to re-render the approval-channel message, so a request that resolves
from ``grant_pending`` leaves the message showing an actionable "still pending"
forever. These tests pin the write side of that fix.
"""

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src.models.request import AccessRequest


@pytest.fixture
def dynamodb():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1")
        dynamo.reset_dynamodb()


def _stored_request(status="grant_pending") -> AccessRequest:
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status=status,
        created_at="2026-08-25T08:00:00+00:00",
    )
    from src.services.dynamo import save_access_request

    save_access_request(request)
    return request


class TestUpdateApprovalMessageCoordinates:
    def test_writes_only_the_two_display_fields(self, dynamodb):
        from src.services.dynamo import (
            get_access_request,
            update_approval_message_coordinates,
        )

        _stored_request()

        assert (
            update_approval_message_coordinates(
                "req-1",
                channel_id="C_APPROVALS",
                message_ts="1723456789.000100",
            )
            is True
        )

        reloaded = get_access_request("req-1", consistent=True)
        assert reloaded.approval_message_channel == "C_APPROVALS"
        assert reloaded.approval_message_ts == "1723456789.000100"
        # Nothing else moved: this is display metadata, not a transition.
        assert reloaded.status == "grant_pending"

    def test_does_not_clobber_a_concurrent_status_write(self, dynamodb):
        """The update must be a targeted SET, never a whole-row save.

        A whole-row ``save_access_request`` of a stale in-memory object would
        roll a concurrently-written status back to ``grant_pending`` -- exactly
        the class of bug the fenced transition helpers exist to prevent.
        """
        from src.services.dynamo import (
            get_access_request,
            update_approval_message_coordinates,
        )

        _stored_request()
        # Another writer resolves the request between our read and our write.
        dynamodb.Table("test-access-requests").update_item(
            Key={"request_id": "req-1"},
            UpdateExpression="SET #status = :approved, approver_id = :approver",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={":approved": "approved", ":approver": "U_ADMIN"},
        )

        update_approval_message_coordinates(
            "req-1",
            channel_id="C_APPROVALS",
            message_ts="1723456789.000100",
        )

        reloaded = get_access_request("req-1", consistent=True)
        assert reloaded.status == "approved"
        assert reloaded.approver_id == "U_ADMIN"
        assert reloaded.approval_message_channel == "C_APPROVALS"

    def test_missing_request_is_not_resurrected_as_a_stub_row(self, dynamodb):
        """``update_item`` on an absent key CREATES the item. A backfill against
        a deleted request must return False, not write a keys-only ghost row
        that later reads would hydrate (and crash on, lacking required fields).
        """
        from src.services.dynamo import update_approval_message_coordinates

        assert (
            update_approval_message_coordinates(
                "req-missing",
                channel_id="C_APPROVALS",
                message_ts="1723456789.000100",
            )
            is False
        )

        item = (
            dynamodb.Table("test-access-requests")
            .get_item(Key={"request_id": "req-missing"}, ConsistentRead=True)
            .get("Item")
        )
        assert item is None

    @pytest.mark.parametrize(
        "channel_id,message_ts",
        [
            ("", "1723456789.000100"),
            ("C_APPROVALS", ""),
            (None, "1723456789.000100"),
            ("C_APPROVALS", None),
        ],
    )
    def test_rejects_empty_coordinates(self, dynamodb, channel_id, message_ts):
        from src.services.dynamo import update_approval_message_coordinates

        _stored_request()
        with pytest.raises(ValueError):
            update_approval_message_coordinates(
                "req-1",
                channel_id=channel_id,
                message_ts=message_ts,
            )

    def test_non_conditional_client_errors_propagate(self, dynamodb):
        """Only a ConditionalCheckFailed means "no such request". Anything else
        is a real fault and must not be silently reported as a clean False."""
        from unittest.mock import MagicMock, patch

        from src.services import dynamo

        table = MagicMock()
        table.update_item.side_effect = ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException"}},
            "UpdateItem",
        )
        resource = MagicMock()
        resource.Table.return_value = table
        with (
            patch.object(dynamo, "_get_dynamodb", return_value=resource),
            pytest.raises(ClientError),
        ):
            dynamo.update_approval_message_coordinates(
                "req-1",
                channel_id="C_APPROVALS",
                message_ts="1723456789.000100",
            )
