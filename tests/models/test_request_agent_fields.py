from src.models.request import AccessRequest


def _base_kwargs():
    return dict(
        user_email="dev@acme.example",
        slack_user_id="U1",
        account_id="123456789012",
        cloud_provider="aws",
        permission="agent_session",
        justification="agent task",
    )


_AGENT_FIELD_VALUES = {
    "grant_kind": "agent_session",
    "vending_generation": "none",
    "requested_scopes": ["s3-read"],
    "resource_selector": {"bucket": "my-bucket"},
    "request_facts_json": '{"a":1}',
    "request_facts_sha256": "ab" * 32,
    "owner_confirmation_status": "pending",
    "owner_confirmed_by": "U2",
    "owner_confirmed_at": "2026-08-26T00:00:00+00:00",
    "admin_decision_status": "approved",
    "admin_approver_id": "U3",
    "admin_decided_at": "2026-08-26T00:01:00+00:00",
    "credential_ttl_class": "read",
}


def _set_agent_fields(req: AccessRequest) -> None:
    for field, value in _AGENT_FIELD_VALUES.items():
        setattr(req, field, value)


def test_agent_fields_round_trip_via_item():
    req = AccessRequest.create(**_base_kwargs())
    _set_agent_fields(req)
    hydrated = AccessRequest.from_item(req.to_item())
    for field, value in _AGENT_FIELD_VALUES.items():
        assert getattr(hydrated, field) == value, field


def test_legacy_row_hydrates_with_agent_fields_none():
    req = AccessRequest.create(**_base_kwargs())
    _set_agent_fields(req)
    item = req.to_item()
    for key in _AGENT_FIELD_VALUES:
        item.pop(key, None)
    hydrated = AccessRequest.from_item(item)
    for field in _AGENT_FIELD_VALUES:
        assert getattr(hydrated, field) is None, field
