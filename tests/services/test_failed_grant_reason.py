from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.models.request import AccessRequest
from src.services import dynamo, grant_reconciliation, lane_notices
from tests.api.conftest import make_client  # noqa: F401
from tests.services.test_lane_add_refusal import failure


@pytest.fixture
def row():
    return AccessRequest(
        request_id="req-dev",
        user_email="alice@acme.example",
        slack_user_id="U1",
        account_id="sub-dev",
        cloud_provider="azure-dev",
        permission="Reader",
        justification="investigate",
        status="pending",
        created_at="2026-12-19T09:00:00+00:00",
        provider_principal_id="alice@acme.example",
        provider_permission_id="reader-id",
    )


def _create_failure(table, row):
    table.put_item(Item=row.to_item())
    with (
        patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
        patch.object(approvals, "_get_validated_account"),
        patch.object(approvals, "validate_role_policy", return_value={"time_limited": True}),
        patch.object(approvals, "get_provider"),
        patch.object(approvals, "maybe_schedule_revocation"),
        patch.object(approvals, "persist_processing_grant_safety", return_value=True),
        patch.object(approvals, "verification_enabled", return_value=False),
        patch.object(approvals, "execute_assign_role", return_value=failure("lane_user_not_found")) as worker,
        patch.object(lane_notices, "notify_add_refusal"),
    ):
        approvals.approve(
            request_id=row.request_id,
            approver_id=approvals.SYSTEM_APPROVER_ID,
            client=MagicMock(),
            presenter=MagicMock(),
            source="auto_approve",
        )
    worker.assert_called_once()
    stored = dynamo.get_access_request(row.request_id)
    assert stored.status == "failed"
    return stored


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on")], indirect=True)
def test_create_path_stores_the_azure_reason(moto_access_requests_table, row, azure_flag_state):
    stored = _create_failure(moto_access_requests_table, row)
    assert stored.denial_reason == lane_notices.requester_refusal_text(row, "lane_user_not_found")
    assert "Dev" in stored.denial_reason


@pytest.mark.parametrize("gcp_flag_state", ["on"], indirect=True)
def test_other_failures_store_no_reason(moto_access_requests_table, row, gcp_flag_state):
    row.cloud_provider = "gcp"
    assert _create_failure(moto_access_requests_table, row).denial_reason is None


def test_reconcile_path_stores_the_azure_reason(moto_access_requests_table, row):
    row.status = "grant_pending"
    row.processing_attempt_id = "attempt"
    row.provider_operation_id = "operation"
    row.reconciliation_generation = 1
    row.reconciliation_owner = "owner"
    moto_access_requests_table.put_item(Item=row.to_item())
    with (
        patch.object(grant_reconciliation, "_notify_ops"),
        patch.object(grant_reconciliation, "_render_terminal"),
        patch.object(lane_notices, "notify_add_refusal"),
    ):
        result = grant_reconciliation._reconcile_lane_result(
            row, failure("lane_assignment_exists"), MagicMock(), claimed_generation=1, presenter_factory=MagicMock()
        )
    assert result["result"] == "failed"
    stored = dynamo.get_access_request(row.request_id)
    assert stored.status == "failed"
    assert stored.denial_reason == lane_notices.requester_refusal_text(row, "lane_assignment_exists")
    assert "existing role assignment" in stored.denial_reason
    assert "already have" not in stored.denial_reason


@pytest.fixture
def failed_row(moto_access_requests_table, row):
    row.status = "failed"
    row.denial_reason = lane_notices.requester_refusal_text(row, "lane_user_not_found")
    moto_access_requests_table.put_item(Item=row.to_item())
    return row


def test_a_retried_attempt_clears_the_old_reason(failed_row):
    assert dynamo.claim_request_processing(
        failed_row.request_id, approver_id="U2", attempt_id="retry", lease_seconds=60
    )
    assert dynamo.get_access_request(failed_row.request_id).denial_reason is None


def test_api_request_carries_the_reason(make_client, failed_row):  # noqa: F811
    with patch("src.api.routers.requests.query_audit_events_for_request", return_value=[]):
        response = make_client(email=failed_row.user_email).get(f"/v1/requests/{failed_row.request_id}")
    assert response.status_code == 200
    assert response.json()["request"]["denial_reason"] == failed_row.denial_reason
