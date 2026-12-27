from src.models.request import AccessRequest
from datetime import datetime, timezone


def test_access_request_has_expires_at_and_scheduler_arn_fields():
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )
    # Fields exist and default to None
    assert req.expires_at is None
    assert req.scheduler_arn is None


def test_access_request_from_item_reads_new_fields():
    item = {
        "request_id": "req-123",
        "user_email": "user@example.com",
        "slack_user_id": "U123",
        "account_id": "900000001000",
        "cloud_provider": "tencent",
        "permission": "AdminPermissions",
        "justification": "testing",
        "status": "approved",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status_updated_at": "2026-03-13T11:55:00+00:00",
        "expires_at": "2026-03-13T12:00:00+00:00",
        "scheduler_arn": "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-123",
    }
    req = AccessRequest.from_item(item)
    assert req.status_updated_at == "2026-03-13T11:55:00+00:00"
    assert req.expires_at == "2026-03-13T12:00:00+00:00"
    assert req.scheduler_arn == "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-123"


def test_to_item_omits_none_fields():
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )
    item = req.to_item()
    assert "expires_at" not in item
    assert "scheduler_arn" not in item


def test_source_round_trips_through_to_item_and_from_item():
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
        source="api",
    )
    assert req.source == "api"

    item = req.to_item()
    assert item["source"] == "api"

    reloaded = AccessRequest.from_item(item)
    assert reloaded.source == "api"


def test_legacy_item_without_source_field_stays_none():
    """A record written before Task 7 has no `source` key at all.

    `from_item(...).source` must be None -- the FIELD itself, not a
    "slack" default. Readers coerce missing source to "slack" at their
    own call sites (`request.source or "slack"`); from_item must not.
    """
    item = {
        "request_id": "legacy-123",
        "user_email": "user@company.com",
        "slack_user_id": "U12345",
        "account_id": "100012345678",
        "cloud_provider": "tencent",
        "permission": "AdminPermissions",
        "justification": "Need access",
        "status": "approved",
        "created_at": "2026-03-07T12:00:00Z",
    }
    assert "source" not in item

    req = AccessRequest.from_item(item)
    assert req.source is None


def test_source_omitted_from_to_item_when_none():
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )
    assert req.source is None
    assert "source" not in req.to_item()


def test_revocation_fields_round_trip_through_to_item_and_from_item():
    """Both directions. `from_item` enumerates every field by hand, so a field
    added to the dataclass but not to `from_item` silently round-trips to None
    while to_item-only assertions still pass (the trap Task 7 hit with
    `source`). Because `save_access_request` is a whole-item put_item, that
    failure mode would DELETE the audit trail on any read->write cycle."""
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )
    req.status = "revoked"
    req.revoked_by = "U-ADMIN"
    req.revoked_at = "2026-08-09T10:00:00+00:00"

    # direction 1: model -> item
    item = req.to_item()
    assert item["revoked_by"] == "U-ADMIN"
    assert item["revoked_at"] == "2026-08-09T10:00:00+00:00"

    # direction 2: item -> model
    reloaded = AccessRequest.from_item(item)
    assert reloaded.revoked_by == "U-ADMIN"
    assert reloaded.revoked_at == "2026-08-09T10:00:00+00:00"

    # and the full cycle preserves them, so a read->write cannot drop the trail
    assert AccessRequest.from_item(reloaded.to_item()).revoked_by == "U-ADMIN"
    assert AccessRequest.from_item(reloaded.to_item()).revoked_at == ("2026-08-09T10:00:00+00:00")


def test_legacy_item_without_revocation_fields_stays_none():
    """Records written before this change have no revoked_* keys at all."""
    req = AccessRequest.from_item(
        {
            "request_id": "req-legacy",
            "user_email": "user@example.com",
            "slack_user_id": "U123",
            "account_id": "900000001000",
            "cloud_provider": "tencent",
            "permission": "AdminPermissions",
            "justification": "testing",
            "status": "approved",
            "created_at": "2026-08-01T00:00:00+00:00",
        }
    )

    assert req.revoked_by is None
    assert req.revoked_at is None


def test_revocation_fields_omitted_from_to_item_when_none():
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )

    item = req.to_item()
    assert "revoked_by" not in item
    assert "revoked_at" not in item


def test_approval_message_coordinates_round_trip():
    """The approval message's (channel, ts) must survive a read->write cycle.

    `from_item` enumerates every field by hand, so a field added to the
    dataclass but omitted there silently hydrates as None -- and because
    `save_access_request` is a whole-item put_item, the next read->write would
    DELETE the coordinates and strand the message on "still pending" again.
    """
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )
    req.approval_message_channel = "C_APPROVALS"
    req.approval_message_ts = "1723456789.000100"

    item = req.to_item()
    assert item["approval_message_channel"] == "C_APPROVALS"
    assert item["approval_message_ts"] == "1723456789.000100"

    reloaded = AccessRequest.from_item(item)
    assert reloaded.approval_message_channel == "C_APPROVALS"
    assert reloaded.approval_message_ts == "1723456789.000100"

    cycled = AccessRequest.from_item(reloaded.to_item())
    assert cycled.approval_message_channel == "C_APPROVALS"
    assert cycled.approval_message_ts == "1723456789.000100"


def test_legacy_item_without_approval_message_coordinates_stays_none():
    """Rows written before this change simply lack the keys -- no migration."""
    req = AccessRequest.from_item(
        {
            "request_id": "req-legacy",
            "user_email": "user@example.com",
            "slack_user_id": "U123",
            "account_id": "900000001000",
            "cloud_provider": "tencent",
            "permission": "AdminPermissions",
            "justification": "testing",
            "status": "grant_pending",
            "created_at": "2026-08-01T00:00:00+00:00",
        }
    )

    assert req.approval_message_channel is None
    assert req.approval_message_ts is None


def test_approval_message_coordinates_omitted_from_to_item_when_none():
    req = AccessRequest.create(
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
    )

    item = req.to_item()
    assert "approval_message_channel" not in item
    assert "approval_message_ts" not in item
