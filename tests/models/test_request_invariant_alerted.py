from src.models.request import AccessRequest


def _row():
    return AccessRequest(
        request_id="r1",
        user_email="casey@example.test",
        slack_user_id="U1",
        account_id="a1",
        cloud_provider="aws",
        permission="p1",
        justification="j",
        status="approved",
        created_at="2026-10-07T12:00:00+00:00",
    )


def test_invariant_alert_fields_round_trip_through_to_item_and_from_item():
    row = _row()
    row.invariant_alerted_at = "2026-10-07T12:30:00+00:00"
    row.invariant_alerted_kind = "D1"
    assert AccessRequest.from_item(row.to_item()).invariant_alerted_at == row.invariant_alerted_at
    assert AccessRequest.from_item(row.to_item()).invariant_alerted_kind == row.invariant_alerted_kind


def test_absent_fields_load_as_none():
    hydrated = AccessRequest.from_item(_row().to_item())
    assert hydrated.invariant_alerted_at is None
    assert hydrated.invariant_alerted_kind is None
