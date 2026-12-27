"""mark_request_superseded is fenced on the live processing attempt, and a
human retry of a superseded row starts clean."""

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


def _save(status="pending"):
    from src.services.dynamo import save_access_request

    save_access_request(
        AccessRequest(
            request_id="req-b",
            user_email="u@acme.example",
            slack_user_id="U_REQ",
            account_id="900000001003",
            cloud_provider="aws",
            permission="DevAdministratorAccess",
            justification="work",
            status=status,
            created_at="2026-09-30T08:00:03+00:00",
        )
    )


def _claim(attempt_id="attempt-1"):
    from src.services.dynamo import claim_request_processing

    assert claim_request_processing("req-b", approver_id="auto-approve", attempt_id=attempt_id, lease_seconds=600)


class TestMarkRequestSuperseded:
    def test_writes_while_the_attempt_is_processing(self, dynamodb):
        from src.services.dynamo import get_access_request, mark_request_superseded

        _save()
        _claim()
        assert mark_request_superseded("req-b", attempt_id="attempt-1", superseded_by_request_id="req-a") is True
        assert get_access_request("req-b", consistent=True).superseded_by_request_id == "req-a"

    def test_refuses_a_different_attempt(self, dynamodb):
        from src.services.dynamo import get_access_request, mark_request_superseded

        _save()
        _claim()
        assert mark_request_superseded("req-b", attempt_id="other", superseded_by_request_id="req-a") is False
        assert get_access_request("req-b", consistent=True).superseded_by_request_id is None

    def test_refuses_a_row_that_is_not_processing(self, dynamodb):
        from src.services.dynamo import get_access_request, mark_request_superseded

        _save()
        assert mark_request_superseded("req-b", attempt_id="attempt-1", superseded_by_request_id="req-a") is False
        assert get_access_request("req-b", consistent=True).superseded_by_request_id is None

    def test_a_missing_row_is_not_resurrected(self, dynamodb):
        from src.services.dynamo import get_access_request, mark_request_superseded

        assert mark_request_superseded("nope", attempt_id="attempt-1", superseded_by_request_id="req-a") is False
        assert get_access_request("nope", consistent=True) is None

    @pytest.mark.parametrize("field", ["request_id", "attempt_id", "superseded_by_request_id"])
    def test_rejects_empty_identifiers(self, dynamodb, field):
        from src.services.dynamo import mark_request_superseded

        kwargs = {"request_id": "req-b", "attempt_id": "attempt-1", "superseded_by_request_id": "req-a"}
        kwargs[field] = ""
        with pytest.raises(ValueError, match=field):
            mark_request_superseded(kwargs.pop("request_id"), **kwargs)


class TestReclaimClearsTheMarker:
    def test_a_failed_row_reclaimed_by_a_human_retry_starts_clean(self, dynamodb):
        from src.services.dynamo import (
            claim_request_processing,
            get_access_request,
            mark_request_superseded,
            transition_processing_request,
        )

        _save()
        _claim()
        assert mark_request_superseded("req-b", attempt_id="attempt-1", superseded_by_request_id="req-a")
        assert transition_processing_request("req-b", attempt_id="attempt-1", status="failed")
        failed = get_access_request("req-b", consistent=True)
        assert failed.status == "failed"
        assert failed.superseded_by_request_id == "req-a"

        assert claim_request_processing("req-b", approver_id="U_ADMIN", attempt_id="attempt-2", lease_seconds=600)
        assert get_access_request("req-b", consistent=True).superseded_by_request_id is None

    def test_a_stale_processing_reclaim_also_clears_it(self, dynamodb):
        from src.services.dynamo import claim_request_processing, get_access_request, mark_request_superseded

        _save()
        _claim()
        assert mark_request_superseded("req-b", attempt_id="attempt-1", superseded_by_request_id="req-a")
        # Age the lease past PROCESSING_LEASE_SECONDS so the second claim is a reclaim.
        from src.services import dynamo

        table = dynamo._get_dynamodb().Table(dynamo.get_table_name("access_requests"))
        table.update_item(
            Key={"request_id": "req-b"},
            UpdateExpression="SET processing_started_at = :old",
            ExpressionAttributeValues={":old": "2026-01-01T00:00:00+00:00"},
        )
        assert claim_request_processing("req-b", approver_id="U_ADMIN", attempt_id="attempt-2", lease_seconds=600)
        assert get_access_request("req-b", consistent=True).superseded_by_request_id is None
