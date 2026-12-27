"""pending_request_for_account against a REAL moto by_status GSI, for the
in-flight statuses added 2026-09-30. Complements
tests/test_dynamo.py::TestDuplicateGuardAgainstTheRealIndex (pending only)."""

from datetime import datetime, timezone
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.models.request import AccessRequest


@pytest.fixture
def table():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "by_status",
                    "KeySchema": [
                        {"AttributeName": "status", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        with patch("src.core.requests.query_requests_by_status", dynamo.query_requests_by_status):
            yield boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests")
        dynamo.reset_dynamodb()


def _stored(table, *, request_id, status):
    record = AccessRequest.create(
        user_email="joel@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="work",
        request_id=request_id,
    )
    record.status = status
    record.processing_started_at = datetime.now(timezone.utc).isoformat()
    table.put_item(Item=record.to_item())


@pytest.mark.parametrize("status", ["processing", "grant_pending"])
def test_a_real_in_flight_row_blocks(table, status):
    from src.core.requests import pending_request_for_account

    _stored(table, request_id="req-a", status=status)
    found = pending_request_for_account("joel@acme.example", "900000001003", exclude_request_id="req-b")
    assert found is not None and found.request_id == "req-a"


def test_a_real_grant_pending_row_in_manual_review_does_not_block(table):
    """The stamp must survive the real GSI projection, not just the stub."""
    from src.core.requests import pending_request_for_account

    _stored(table, request_id="req-a", status="grant_pending")
    table.update_item(
        Key={"request_id": "req-a"},
        UpdateExpression="SET reconciliation_manual_review_at = :at",
        ExpressionAttributeValues={":at": datetime.now(timezone.utc).isoformat()},
    )
    assert pending_request_for_account("joel@acme.example", "900000001003") is None


def test_a_real_approved_row_does_not_block(table):
    from src.core.requests import pending_request_for_account

    _stored(table, request_id="req-a", status="approved")
    assert pending_request_for_account("joel@acme.example", "900000001003") is None
