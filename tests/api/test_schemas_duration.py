"""RequestSummary surfaces both durations, so a capped requester sees 12 -> 4."""

from __future__ import annotations

from src.api.schemas import RequestSummary, request_summary
from src.models.request import AccessRequest


def _request(*, requested=None, approved=None) -> AccessRequest:
    request = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
        requested_duration_hours=requested,
    )
    request.approved_duration_hours = approved
    return request


class TestRequestSummaryDurations:
    def test_both_durations_are_serialized(self):
        summary = request_summary(_request(requested=12, approved=4))

        assert summary.requested_duration_hours == 12
        assert summary.approved_duration_hours == 4

    def test_absent_durations_serialize_as_null(self):
        summary = request_summary(_request())

        assert summary.requested_duration_hours is None
        assert summary.approved_duration_hours is None

    def test_the_fields_are_optional_on_the_model(self):
        """Every existing client constructs RequestSummary without them (the
        web console's own fixtures included). A required field here would be a
        422 on a response model -- a 500 to the caller."""
        summary = RequestSummary(
            request_id="r-1",
            requester="dana@acme.example",
            provider="aws",
            account_id="123456789012",
            role="ReadOnly",
            status="pending",
            justification="x",
            source="web",
            created_at="2026-08-16T10:00:00+00:00",
        )

        assert summary.requested_duration_hours is None
        assert summary.approved_duration_hours is None

    def test_approval_mode_is_not_exposed(self):
        """Deliberately absent from the public schema. "workflow:wf_abc123"
        names an internal rule id, and the spec's requirement is that a
        requester sees the two DURATIONS -- not which rule shortened them.
        Admins read the rule from the audit row, which carries it."""
        summary = request_summary(_request(requested=12, approved=4))

        assert not hasattr(summary, "approval_mode")
