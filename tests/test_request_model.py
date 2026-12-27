from src.models.request import AccessRequest


def test_create_access_request():
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need to debug production issue",
    )
    assert req.user_email == "user@company.com"
    assert req.slack_user_id == "U12345"
    assert req.account_id == "100012345678"
    assert req.cloud_provider == "tencent"
    assert req.permission == "AdminPermissions"
    assert req.status == "pending"
    assert req.request_id is not None
    assert req.created_at is not None
    assert req.approver_id is None
    assert req.resolved_at is None


def test_access_request_to_dynamo_item():
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    item = req.to_item()
    assert item["request_id"] == req.request_id
    assert item["user_email"] == "user@company.com"
    assert item["status"] == "pending"
    assert "approver_id" not in item  # None values excluded


def test_access_request_from_dynamo_item():
    item = {
        "request_id": "abc-123",
        "user_email": "user@company.com",
        "slack_user_id": "U12345",
        "account_id": "100012345678",
        "cloud_provider": "tencent",
        "permission": "AdminPermissions",
        "justification": "Need access",
        "status": "approved",
        "approver_id": "U99999",
        "created_at": "2026-03-07T12:00:00Z",
        "resolved_at": "2026-03-07T12:05:00Z",
    }
    req = AccessRequest.from_item(item)
    assert req.request_id == "abc-123"
    assert req.status == "approved"
    assert req.approver_id == "U99999"


def test_access_request_from_item_hydrates_provider_processing_fields():
    item = {
        "request_id": "abc-123",
        "user_email": "user@company.com",
        "slack_user_id": "U12345",
        "account_id": "100012345678",
        "cloud_provider": "alicloud",
        "permission": "AdminAccess",
        "justification": "Need access",
        "status": "grant_pending",
        "created_at": "2026-07-13T08:00:00+00:00",
        "processing_started_at": "2026-07-13T08:01:00+00:00",
        "processing_attempt_id": "attempt-1",
        "provider_operation_id": "task-123",
        "provider_principal_id": "principal-123",
        "provider_permission_id": "permission-456",
        "grant_started_at": "2026-07-13T08:01:30+00:00",
        "grant_expiry_due_at": "2026-07-13T20:01:31+00:00",
    }

    request = AccessRequest.from_item(item)

    assert request.processing_started_at == "2026-07-13T08:01:00+00:00"
    assert request.processing_attempt_id == "attempt-1"
    assert request.provider_operation_id == "task-123"
    assert request.provider_principal_id == "principal-123"
    assert request.provider_permission_id == "permission-456"
    assert request.grant_started_at == "2026-07-13T08:01:30+00:00"
    assert request.grant_expiry_due_at == "2026-07-13T20:01:31+00:00"
    assert request.to_item()["provider_operation_id"] == "task-123"
    assert request.to_item()["provider_principal_id"] == "principal-123"
    assert request.to_item()["provider_permission_id"] == "permission-456"
    assert request.to_item()["grant_expiry_due_at"] == "2026-07-13T20:01:31+00:00"


def test_access_request_round_trips_submission_outbox_fields():
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        request_id="deterministic-request-id",
    )
    request.submission_identity = '["T123","","A123","U12345","V123"]'
    request.submission_account_name = "Production-Main"
    request.submission_approval_channel = "C12345678"
    request.submission_admin_user_ids = ["U87654321", "W12345678"]
    request.submission_message_kind = "approval"
    request.submission_requester_target = "U12345"
    request.submission_rejection_reason = None
    request.submission_delivery_status = "delivering"
    request.submission_delivery_owner = "owner-1"
    request.submission_delivery_started_at = "2026-07-13T10:00:00+00:00"
    request.submission_delivery_transition_owner = "owner-previous"
    request.submission_delivery_transitioned_at = "2026-07-13T09:59:00+00:00"
    request.submission_delivered_destinations = ["approval:C12345678"]
    request.submission_delivered_at = None

    reloaded = AccessRequest.from_item(request.to_item())

    assert reloaded.request_id == "deterministic-request-id"
    assert reloaded.submission_identity == request.submission_identity
    assert reloaded.submission_account_name == "Production-Main"
    assert reloaded.submission_approval_channel == "C12345678"
    assert reloaded.submission_admin_user_ids == ["U87654321", "W12345678"]
    assert reloaded.submission_message_kind == "approval"
    assert reloaded.submission_requester_target == "U12345"
    assert reloaded.submission_rejection_reason is None
    assert reloaded.submission_delivery_status == "delivering"
    assert reloaded.submission_delivery_owner == "owner-1"
    assert reloaded.submission_delivery_started_at == "2026-07-13T10:00:00+00:00"
    assert reloaded.submission_delivery_transition_owner == "owner-previous"
    assert reloaded.submission_delivery_transitioned_at == "2026-07-13T09:59:00+00:00"
    assert reloaded.submission_delivered_destinations == ["approval:C12345678"]
    assert reloaded.submission_delivered_at is None
