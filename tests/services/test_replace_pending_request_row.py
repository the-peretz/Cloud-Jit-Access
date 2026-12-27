"""replace_pending_request_row: ONE conditional UpdateItem, fenced on status,
source, grant_kind and schedule, returning the new row on success and the row
that beat it on loss -- so the caller decides without a re-read."""

from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.exceptions import ClientError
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


def _save(*, request_id="req-old", status="pending", source="mcp", **fields):
    from src.services.dynamo import save_access_request

    record = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="900000001002",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="renewal bot",
        request_id=request_id,
        source=source,
    )
    record.status = status
    record.created_at = "2026-09-06T11:02:00+00:00"
    for name, value in fields.items():
        setattr(record, name, value)
    save_access_request(record)


def _replace(request_id="req-old", by="req-new"):
    from src.services.dynamo import replace_pending_request_row

    return replace_pending_request_row(request_id, replaced_by_request_id=by)


def _stored(request_id="req-old"):
    from src.services.dynamo import get_access_request

    return get_access_request(request_id, consistent=True)


@pytest.mark.parametrize("source", ["mcp", "api"])
def test_a_pending_automated_row_is_replaced_and_the_new_row_returned(dynamodb, source):
    _save(source=source)
    written, row = _replace()
    assert written is True
    assert row.status == "denied"
    assert row.replaced_by_request_id == "req-new"
    assert row.denial_reason == "replaced_by:req-new"
    assert row.resolved_at == row.status_updated_at
    assert row.resolved_at
    # Not an approver decision, and not #43's failed-duplicate marker.
    assert row.approver_id is None
    assert row.superseded_by_request_id is None
    assert _stored().status == "denied"


@pytest.mark.parametrize(
    "status", ["processing", "grant_pending", "granted", "finalizing", "approved", "failed", "denied", "rejected"]
)
def test_a_non_pending_row_is_untouched_and_the_winner_is_returned(dynamodb, status):
    """M2 + admin-wins: failed is redrivable and processing/grant_pending are
    an admin's in-flight decision -- none may be replaced."""
    _save(status=status)
    written, row = _replace()
    assert written is False
    assert row is not None and row.status == status and row.replaced_by_request_id is None
    assert _stored().status == status


@pytest.mark.parametrize("source", ["web", "slack", "scim", None])
def test_the_store_itself_enforces_the_direction_rule(dynamodb, source):
    """Defence in depth: even a caller that skipped replacement_permitted
    cannot replace a human (or legacy/absent-source) row."""
    _save(source=source)
    written, row = _replace()
    assert written is False
    assert row.status == "pending"
    assert _stored().status == "pending"


def test_an_agent_session_row_is_never_replaced(dynamodb):
    _save(grant_kind="agent_session")
    written, _ = _replace()
    assert written is False
    assert _stored().status == "pending"


def test_a_row_that_carries_a_schedule_is_never_replaced(dynamodb):
    _save(scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/default/x")
    written, _ = _replace()
    assert written is False


def test_a_missing_row_reports_no_winner(dynamodb):
    written, row = _replace(request_id="req-gone")
    assert written is False and row is None


def test_a_second_replacement_by_the_same_request_reports_it_already_happened(dynamodb):
    _save()
    assert _replace()[0] is True
    written, row = _replace()
    assert written is False
    assert row.replaced_by_request_id == "req-new"


@pytest.mark.parametrize("request_id, by", [("", "req-new"), ("req-old", ""), ("req-x", "req-x")])
def test_malformed_ids_are_refused_before_any_call(request_id, by):
    from src.services.dynamo import replace_pending_request_row

    with patch("src.services.dynamo._get_dynamodb") as get:
        with pytest.raises(ValueError):
            replace_pending_request_row(request_id, replaced_by_request_id=by)
    get.assert_not_called()


def test_one_call_with_both_return_modes_and_the_pinned_condition():
    from src.services.dynamo import replace_pending_request_row

    table = MagicMock()
    table.update_item.return_value = {
        "Attributes": {
            "request_id": "req-old",
            "user_email": "d@x",
            "slack_user_id": "U1",
            "account_id": "1",
            "cloud_provider": "aws",
            "permission": "P",
            "justification": "j",
            "status": "denied",
            "created_at": "2026-09-06T11:02:00+00:00",
            "replaced_by_request_id": "req-new",
        }
    }
    with patch("src.services.dynamo._get_dynamodb") as get:
        get.return_value.Table.return_value = table
        replace_pending_request_row("req-old", replaced_by_request_id="req-new")
    assert table.update_item.call_count == 1
    kwargs = table.update_item.call_args.kwargs
    assert kwargs["ConditionExpression"] == (
        "#status = :pending AND #source IN (:mcp, :api) "
        "AND attribute_not_exists(grant_kind) AND attribute_not_exists(scheduler_arn)"
    )
    assert kwargs["ReturnValues"] == "ALL_NEW"
    assert kwargs["ReturnValuesOnConditionCheckFailure"] == "ALL_OLD"


def test_a_transport_error_propagates_untouched():
    from src.services.dynamo import replace_pending_request_row

    table = MagicMock()
    table.update_item.side_effect = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "UpdateItem"
    )
    with patch("src.services.dynamo._get_dynamodb") as get:
        get.return_value.Table.return_value = table
        with pytest.raises(ClientError):
            replace_pending_request_row("req-old", replaced_by_request_id="req-new")
    assert table.update_item.call_count == 1
