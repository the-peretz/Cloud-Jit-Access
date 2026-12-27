"""Two additive attributes for the replace port (2026-10-01).

replaced_by_request_id: set on a DENIED row its requester replaced.
self_submitted: True only when the submitting principal was proven to be the
requester. Both absent on every legacy row; to_item drops None so a row that
carries neither is byte-identical to one written before this branch.
"""

from src.core import requests as core_requests
from src.models.request import AccessRequest


def _record(**overrides):
    record = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="900000001002",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        **overrides,
    )
    return record


def test_both_fields_default_to_absent_and_are_dropped_from_the_item():
    item = _record().to_item()
    assert "replaced_by_request_id" not in item
    assert "self_submitted" not in item


def test_both_fields_round_trip_through_dynamodb_items():
    record = _record(self_submitted=True)
    record.replaced_by_request_id = "req-new"
    hydrated = AccessRequest.from_item(record.to_item())
    assert hydrated.self_submitted is True
    assert hydrated.replaced_by_request_id == "req-new"


def test_replaced_is_a_different_attribute_from_superseded():
    record = _record()
    record.replaced_by_request_id = "req-new"
    item = record.to_item()
    assert "superseded_by_request_id" not in item


def test_begin_submission_persists_the_stamp_only_when_given():
    stored = {}

    def persist(provisional):
        stored["item"] = provisional.to_item()
        return provisional, True

    core_requests.begin_submission(
        request_id="req-1",
        submission_identity="cloud-access-web-request:t",
        slack_user_id="U01ABCDEFGH",
        provider="aws",
        account_id="900000001002",
        role="ReadOnly",
        justification="j",
        source="web",
        self_submitted=True,
        _persist=persist,
    )
    assert stored["item"]["self_submitted"] is True

    core_requests.begin_submission(
        request_id="req-2",
        submission_identity="x",
        slack_user_id="U01ABCDEFGH",
        provider="aws",
        account_id="900000001002",
        role="ReadOnly",
        justification="j",
        source="slack",
        _persist=persist,
    )
    assert "self_submitted" not in stored["item"]


def test_only_a_real_true_is_ever_stored():
    for not_true in (False, 1, "true"):
        built = core_requests.build_provisional(
            request_id="req-3",
            submission_identity="x",
            slack_user_id="U01ABCDEFGH",
            provider="aws",
            account_id="900000001002",
            role="ReadOnly",
            justification="j",
            source="web",
            self_submitted=not_true,
        )
        assert "self_submitted" not in built.to_item(), not_true
