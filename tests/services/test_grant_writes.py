"""The writes which record a grant are refused after an offboarding, and ``dynamo`` cannot make them alone."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from src.core.errors import OffboardedSinceApproval
from src.services import dynamo, grant_writes, lane_request_store

REQUESTS_TABLE = "test-access-requests"
MARKERS_TABLE = "test-deprovision-markers"
EMAIL = "alice@example.com"
STARTED = datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc)

GRANTING_WRITES = {
    "processing_to_granted": (
        "processing",
        "transition_processing_request",
        {"attempt_id": "attempt-1", "status": "granted"},
    ),
    "grant_pending_to_granted": (
        "grant_pending",
        "transition_grant_pending_request",
        {
            "attempt_id": "attempt-1",
            "operation_id": "operation-1",
            "reconciliation_generation": 1,
            "reconciliation_owner": "owner-1",
            "status": "granted",
        },
    ),
    "finalizing_to_approved": (
        "finalizing",
        "transition_request_status",
        {"expected_statuses": ("finalizing",), "status": "approved", "resolved": True},
    ),
}


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("ACCESS_REQUESTS_TABLE", REQUESTS_TABLE)
    monkeypatch.setenv("DEPROVISION_MARKERS_TABLE", MARKERS_TABLE)
    with mock_aws():
        dynamo.reset_dynamodb()
        lane_request_store.reset_client()
        resource = boto3.resource("dynamodb")
        for name, key in ((REQUESTS_TABLE, "request_id"), (MARKERS_TABLE, "email")):
            resource.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )
        yield resource.Table(REQUESTS_TABLE)
        dynamo.reset_dynamodb()
        lane_request_store.reset_client()


def _row(table, status: str) -> dict:
    item = {
        "request_id": "r1",
        "user_email": EMAIL,
        "slack_user_id": "U1",
        "account_id": "111111111111",
        "cloud_provider": "aws",
        "permission": "ReadOnly",
        "justification": "test",
        "status": status,
        "created_at": STARTED.isoformat(),
        "processing_attempt_id": "attempt-1",
        "provider_operation_id": "operation-1",
        "reconciliation_generation": 1,
        "reconciliation_owner": "owner-1",
    }
    table.put_item(Item=item)
    return item


def _stored(table) -> dict:
    return table.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"]


@pytest.mark.parametrize("shape", GRANTING_WRITES)
def test_a_granting_write_is_refused_after_an_offboarding(table, shape):
    status, name, arguments = GRANTING_WRITES[shape]
    before = _row(table, status)
    lane_request_store.put_deprovision_marker(EMAIL, deprovisioned_at=(STARTED + timedelta(seconds=1)).isoformat())

    with pytest.raises(OffboardedSinceApproval):
        getattr(grant_writes, name)("r1", **arguments)

    assert _stored(table) == before


@pytest.mark.parametrize("shape", GRANTING_WRITES)
def test_dynamo_does_not_make_a_granting_write_itself(table, shape):
    status, name, arguments = GRANTING_WRITES[shape]
    before = _row(table, status)

    with pytest.raises(ValueError, match="grant_writes"):
        getattr(dynamo, name)("r1", **arguments)

    assert _stored(table) == before
