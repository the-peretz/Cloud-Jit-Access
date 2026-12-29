import pytest

from src.models.request import AccessRequest


def _request(**overrides):
    base = dict(
        request_id="req-1",
        user_email="alice@acme.example",
        slack_user_id="U123",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="debugging prod",
        status="granted",
        created_at="2026-08-08T09:00:00+00:00",
    )
    base.update(overrides)
    return AccessRequest(**base)


class TestRequestSummary:
    def test_maps_model_fields_to_api_names(self):
        from src.api.schemas import request_summary

        summary = request_summary(_request())
        assert summary.request_id == "req-1"
        assert summary.requester == "alice@acme.example"
        assert summary.provider == "aws"
        assert summary.account_id == "123456789012"
        assert summary.role == "ReadOnly"
        assert summary.status == "granted"
        assert summary.created_at == "2026-08-08T09:00:00+00:00"

    def test_absent_source_reads_as_slack(self):
        """Phase-2 rule: source is additive; missing means slack."""
        from src.api.schemas import request_summary

        assert request_summary(_request(source=None)).source == "slack"

    def test_explicit_source_is_preserved(self):
        from src.api.schemas import request_summary

        assert request_summary(_request(source="api")).source == "api"

    def test_justification_is_included(self):
        from src.api.schemas import request_summary

        assert request_summary(_request()).justification == "debugging prod"

    def test_optional_lifecycle_fields_are_carried(self):
        from src.api.schemas import request_summary

        summary = request_summary(
            _request(
                approver_id="U999",
                resolved_at="2026-08-08T09:05:00+00:00",
                granted_at="2026-08-08T09:06:00+00:00",
                expires_at="2026-08-08T17:06:00+00:00",
                denial_reason=None,
            )
        )
        assert summary.approver == "U999"
        assert summary.resolved_at == "2026-08-08T09:05:00+00:00"
        assert summary.granted_at == "2026-08-08T09:06:00+00:00"
        assert summary.expires_at == "2026-08-08T17:06:00+00:00"
        assert summary.denial_reason is None

    def test_unset_optional_fields_are_none(self):
        from src.api.schemas import request_summary

        summary = request_summary(_request())
        assert summary.approver is None
        assert summary.resolved_at is None
        assert summary.granted_at is None
        assert summary.expires_at is None
        assert summary.account_name is None

    def test_account_name_override_wins_over_snapshot(self):
        from src.api.schemas import request_summary

        summary = request_summary(_request(submission_account_name="stale-name"), account_name="live-name")
        assert summary.account_name == "live-name"

    def test_account_name_falls_back_to_submission_snapshot(self):
        from src.api.schemas import request_summary

        summary = request_summary(_request(submission_account_name="prod-account"))
        assert summary.account_name == "prod-account"

    def test_timestamps_keep_utc_offset_form_through_serialization(self):
        """Timestamps are ISO-8601 UTC strings and must survive model_dump verbatim."""
        from src.api.schemas import request_summary

        dumped = request_summary(_request()).model_dump()
        assert dumped["created_at"] == "2026-08-08T09:00:00+00:00"
        assert dumped["created_at"].endswith("+00:00")

    def test_internal_fields_are_not_exposed(self):
        """The API surface must not leak scheduler ARNs or delivery bookkeeping."""
        from src.api.schemas import request_summary

        dumped = request_summary(
            _request(
                scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/g/x",
                slack_user_id="U123",
                submission_admin_user_ids=["U1", "U2"],
                provider_principal_id="p-1",
            )
        ).model_dump()
        for leaked in (
            "scheduler_arn",
            "scheduler_name",
            "slack_user_id",
            "submission_admin_user_ids",
            "submission_approval_channel",
            "provider_principal_id",
            "processing_attempt_id",
        ):
            assert leaked not in dumped, leaked


class TestGrantSummary:
    def test_maps_grant_fields(self):
        from src.api.schemas import grant_summary

        grant = grant_summary(_request(granted_at="2026-08-08T09:06:00+00:00", expires_at="2026-08-08T17:06:00+00:00"))
        assert grant.request_id == "req-1"
        assert grant.requester == "alice@acme.example"
        assert grant.provider == "aws"
        assert grant.account_id == "123456789012"
        assert grant.role == "ReadOnly"
        assert grant.status == "granted"
        assert grant.granted_at == "2026-08-08T09:06:00+00:00"
        assert grant.expires_at == "2026-08-08T17:06:00+00:00"
        assert grant.source == "slack"

    def test_grant_source_defaults_to_slack(self):
        from src.api.schemas import grant_summary

        assert grant_summary(_request(source=None)).source == "slack"


class TestAuditEventSerializer:
    def test_maps_stored_item_to_api_shape(self):
        from src.api.schemas import audit_event

        event = audit_event(
            {
                "date": "2026-08-08",
                "timestamp": "2026-08-08T10:00:00+00:00#e1",
                "event_id": "e1",
                "event_time": "2026-08-08T10:00:00+00:00",
                "actor": "admin@acme.example",
                "actor_type": "user",
                "action": "request.approved",
                "provider": "aws",
                "request_id": "req-1",
                "details": {"role": "ReadOnly"},
            }
        )
        assert event.event_id == "e1"
        assert event.timestamp == "2026-08-08T10:00:00+00:00"
        assert event.actor_type == "user"
        assert event.action == "request.approved"
        assert event.details == {"role": "ReadOnly"}

    def test_composite_sort_key_is_never_exposed(self):
        """The '#event_id' suffix is storage detail, not API surface."""
        from src.api.schemas import audit_event

        event = audit_event(
            {
                "timestamp": "2026-08-08T10:00:00+00:00#e1",
                "event_id": "e1",
                "actor": "system",
                "actor_type": "system",
                "action": "grant.expired",
            }
        )
        assert "#" not in event.timestamp

    def test_missing_optional_fields_become_none(self):
        from src.api.schemas import audit_event

        event = audit_event(
            {
                "event_id": "e1",
                "event_time": "2026-08-08T10:00:00+00:00",
                "timestamp": "2026-08-08T10:00:00+00:00#e1",
                "actor": "system",
                "actor_type": "system",
                "action": "sync.completed",
            }
        )
        assert event.request_id is None
        assert event.provider is None
        assert event.details is None

    def test_partition_date_is_not_exposed(self):
        """'date' is the storage partition key, not part of the API contract."""
        from src.api.schemas import audit_event

        dumped = audit_event(
            {
                "date": "2026-08-08",
                "timestamp": "2026-08-08T10:00:00+00:00#e1",
                "event_id": "e1",
                "event_time": "2026-08-08T10:00:00+00:00",
                "actor": "system",
                "actor_type": "system",
                "action": "sync.completed",
            }
        ).model_dump()
        assert "date" not in dumped

    def test_real_audit_writer_item_shape_serializes(self):
        """Guards against drift from src.core.audit's emitted item shape."""
        from src.api.schemas import audit_event

        event_time = "2026-08-08T10:00:00+00:00"
        event_id = "1a2b"
        item = {
            "date": event_time[:10],
            "timestamp": f"{event_time}#{event_id}",
            "event_id": event_id,
            "event_time": event_time,
            "actor": "admin@acme.example",
            "actor_type": "user",
            "action": "request.approved",
        }
        event = audit_event(item)
        assert event.timestamp == event_time
        assert event.event_id == event_id

    def test_non_dict_details_is_dropped(self):
        from src.api.schemas import audit_event

        for bad in ["a string", 5, ["a"], None]:
            event = audit_event(
                {
                    "event_id": "e1",
                    "event_time": "2026-08-08T10:00:00+00:00",
                    "actor": "system",
                    "actor_type": "system",
                    "action": "sync.completed",
                    "details": bad,
                }
            )
            assert event.details is None


class TestPagedEnvelope:
    def test_list_envelope_shape(self):
        from src.api.schemas import RequestListResponse, request_summary

        response = RequestListResponse(items=[request_summary(_request())], next_token=None)
        dumped = response.model_dump()
        assert set(dumped) == {"items", "next_token"}
        assert dumped["next_token"] is None

    @pytest.mark.parametrize(
        "name",
        [
            "RequestListResponse",
            "GrantListResponse",
            "AuditListResponse",
            "AccountListResponse",
            "RoleListResponse",
        ],
    )
    def test_every_envelope_has_the_same_two_keys(self, name):
        import src.api.schemas as schemas

        model = getattr(schemas, name)
        dumped = model(items=[], next_token=None).model_dump()
        assert set(dumped) == {"items", "next_token"}

    def test_envelope_carries_next_token(self):
        from src.api.schemas import AuditListResponse
        from src.api.pagination import encode_token

        token = encode_token({"date": "2026-08-08"})
        assert AuditListResponse(items=[], next_token=token).model_dump()["next_token"] == token


class TestRemainingSchemas:
    def test_request_detail_shape(self):
        from src.api.schemas import RequestDetail, audit_event, request_summary

        detail = RequestDetail(
            request=request_summary(_request()),
            audit_timeline=[
                audit_event(
                    {
                        "event_id": "e1",
                        "event_time": "2026-08-08T10:00:00+00:00",
                        "actor": "system",
                        "actor_type": "system",
                        "action": "request.created",
                    }
                )
            ],
        )
        dumped = detail.model_dump()
        assert set(dumped) == {"request", "audit_timeline"}
        assert dumped["request"]["request_id"] == "req-1"
        assert dumped["audit_timeline"][0]["event_id"] == "e1"

    def test_account_summary_shape(self):
        from src.api.schemas import AccountSummary

        dumped = AccountSummary(
            account_id="123456789012",
            account_name="prod",
            provider="aws",
            label="prod (123456789012)",
        ).model_dump()
        assert set(dumped) == {"account_id", "account_name", "provider", "label", "sandbox"}
        assert dumped["sandbox"] is None

    def test_role_summary_defaults(self):
        from src.api.schemas import RoleSummary

        role = RoleSummary(name="ReadOnly", provider="aws")
        assert role.time_limited is False
        assert role.duration_hours is None

    def test_role_summary_time_limited(self):
        from src.api.schemas import RoleSummary

        role = RoleSummary(name="AdminPermissions", provider="aws", time_limited=True, duration_hours=8)
        assert role.time_limited is True
        assert role.duration_hours == 8

    def test_identity_matches_auth_principal_fields(self):
        """Identity mirrors src.api.auth.Principal so Task 9 can map it directly.

        ``permissions`` lists eight areas since 2026-12-23 (view-only areas).
        """
        from src.api.auth import Principal
        from src.api.schemas import Identity

        principal = Principal(email="alice@acme.example", actor_type="user", is_admin=True)
        identity = Identity(
            email=principal.email,
            actor_type=principal.actor_type,
            is_admin=principal.is_admin,
        )
        dumped = identity.model_dump()
        assert set(dumped) == {"email", "actor_type", "is_admin", "sandbox", "permissions"}
        assert dumped == {
            "email": "alice@acme.example",
            "actor_type": "user",
            "is_admin": True,
            # Unset means the CLOSED capability: forgetting to compute it hides the section.
            "sandbox": {"visible": False, "accepting": False},
            # Unset means the CLOSED level for every area.
            "permissions": dict.fromkeys(
                ("api_keys", "rules", "scim_tokens", "account_sync", "audit", "workflows", "requests", "sandboxes"),
                "none",
            ),
        }
        # Principal's raw claims must never reach the API surface.
        assert "claims" not in dumped


class TestPydanticV2Idioms:
    def test_no_deprecated_v1_apis(self):
        import inspect

        import src.api.schemas as schemas

        source = inspect.getsource(schemas)
        assert "class Config" not in source
        assert "@validator" not in source
