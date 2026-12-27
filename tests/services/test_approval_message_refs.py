"""Every button-carrying approval copy and the Auto-Approved notice are
recorded as refs, so a later decision can update ALL of them (Task 6) and the
manual fallback can edit the notice in place (Task 5)."""

from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from src.models.request import AccessRequest


@pytest.fixture
def dynamodb():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


def _request(kind="approval"):
    request = AccessRequest(
        request_id="req-1",
        user_email="u@acme.example",
        slack_user_id="U_REQ",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="work",
        status="pending",
        created_at="2026-09-30T08:00:00+00:00",
    )
    request.submission_account_name = "dev"
    request.submission_approval_channel = "C_APPROVALS"
    request.submission_admin_user_ids = ["U_ADMIN1"]
    request.submission_message_kind = kind
    return request


class TestAppendApprovalMessageRefs:
    def test_appends_without_touching_status(self, dynamodb):
        from src.services.dynamo import append_approval_message_refs, get_access_request, save_access_request

        save_access_request(_request())
        assert append_approval_message_refs("req-1", [{"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"}])
        assert append_approval_message_refs("req-1", [{"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"}])
        reloaded = get_access_request("req-1", consistent=True)
        assert reloaded.approval_message_refs == [
            {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"},
            {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"},
        ]
        assert reloaded.status == "pending"

    def test_missing_request_is_not_resurrected(self, dynamodb):
        from src.services.dynamo import append_approval_message_refs, get_access_request

        assert append_approval_message_refs("nope", [{"channel": "C", "ts": "1", "kind": "approval"}]) is False
        assert get_access_request("nope", consistent=True) is None

    @pytest.mark.parametrize(
        "ref",
        [{"channel": "", "ts": "1", "kind": "approval"}, {"channel": "C", "ts": "1", "kind": "other"}],
    )
    def test_rejects_malformed_refs(self, dynamodb, ref):
        from src.services.dynamo import append_approval_message_refs

        with pytest.raises(ValueError):
            append_approval_message_refs("req-1", [ref])


class TestDeliveryRecordsRefs:
    def test_dm_copy_records_the_conversation_id_not_the_user_id(self):
        import src.services.submission_delivery as delivery

        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "2.2", "channel": "D_ADMIN1"}
        with (
            patch.object(delivery, "update_approval_message_coordinates") as coords,
            patch.object(delivery, "append_approval_message_refs") as append,
        ):
            delivery._send_destination(
                client,
                _request(),
                destination_key="approval:U_ADMIN1",
                destination_kind="approval",
                channel="U_ADMIN1",
            )
        coords.assert_not_called()  # unchanged: only the channel copy is THE coordinate
        append.assert_called_once_with("req-1", [{"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"}])

    def test_auto_approved_notice_is_a_ref_but_never_the_coordinate(self):
        import src.services.submission_delivery as delivery

        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "3.3", "channel": "C_APPROVALS"}
        with (
            patch.object(delivery, "_deciding_workflow_name", return_value=None),
            patch.object(delivery, "update_approval_message_coordinates") as coords,
            patch.object(delivery, "append_approval_message_refs") as append,
        ):
            delivery._send_destination(
                client,
                _request("auto_approved"),
                destination_key="auto_approved:C_APPROVALS",
                destination_kind="auto_approved",
                channel="C_APPROVALS",
            )
        coords.assert_not_called()
        append.assert_called_once_with("req-1", [{"channel": "C_APPROVALS", "ts": "3.3", "kind": "auto_approved"}])

    def test_a_failed_ref_write_never_fails_the_delivery(self):
        import src.services.submission_delivery as delivery

        client = MagicMock()
        client.chat_postMessage.return_value = {"ok": True, "ts": "1.1", "channel": "C_APPROVALS"}
        with (
            patch.object(delivery, "update_approval_message_coordinates"),
            patch.object(delivery, "append_approval_message_refs", side_effect=RuntimeError("boom")),
        ):
            delivery._send_destination(
                client,
                _request(),
                destination_key="approval:C_APPROVALS",
                destination_kind="approval",
                channel="C_APPROVALS",
            )
