"""row_blocks_new_request is the guard's per-row blocking rule, shared with
the replace path's lost-write classification so the two can never disagree."""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from src.core import requests as core_requests
from src.models.request import AccessRequest


def _row(*, status="pending", request_id="req-a", created_at="2026-08-20T10:00:00+00:00", **fields):
    record = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="900000001002",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
    )
    record.request_id = request_id
    record.status = status
    record.created_at = created_at
    for name, value in fields.items():
        setattr(record, name, value)
    return record


class TestRowBlocksNewRequest:
    def test_pending_blocks(self):
        assert core_requests.row_blocks_new_request(_row()) is True

    def test_a_live_processing_lease_blocks(self):
        row = _row(status="processing", processing_started_at=datetime.now(timezone.utc).isoformat())
        assert core_requests.row_blocks_new_request(row) is True

    def test_a_stale_processing_lease_does_not_block(self):
        row = _row(status="processing", processing_started_at="2026-01-01T00:00:00+00:00")
        assert core_requests.row_blocks_new_request(row) is False

    def test_grant_pending_blocks_until_an_operator_owns_it(self):
        assert core_requests.row_blocks_new_request(_row(status="grant_pending")) is True
        assert (
            core_requests.row_blocks_new_request(
                _row(status="grant_pending", reconciliation_alerted_at="2026-08-20T11:00:00+00:00")
            )
            is False
        )
        assert (
            core_requests.row_blocks_new_request(
                _row(status="grant_pending", reconciliation_manual_review_at="2026-08-20T11:00:00+00:00")
            )
            is False
        )

    @pytest.mark.parametrize("status", ["approved", "granted", "finalizing", "denied", "failed", "rejected"])
    def test_settled_or_handed_off_rows_do_not_block(self, status):
        assert core_requests.row_blocks_new_request(_row(status=status)) is False


class TestAlsoExclude:
    def test_a_second_id_is_skipped_inside_the_walk(self):
        newest = _row(request_id="req-replace-target", created_at="2026-08-20T10:00:00+00:00")
        older = _row(request_id="req-other", created_at="2026-08-20T09:00:00+00:00")

        def query(status, *, limit=25, start_key=None):
            return ([newest, older] if status == "pending" else []), None

        with patch("src.core.requests.query_requests_by_status", query):
            found = core_requests.pending_request_for_account(
                "dana@acme.example",
                "900000001002",
                exclude_request_id="req-self",
                also_exclude=("req-replace-target",),
            )
        assert found is not None and found.request_id == "req-other"

    def test_without_also_exclude_the_first_match_is_returned_as_before(self):
        newest = _row(request_id="req-replace-target")

        def query(status, *, limit=25, start_key=None):
            return ([newest] if status == "pending" else []), None

        with patch("src.core.requests.query_requests_by_status", query):
            found = core_requests.pending_request_for_account("dana@acme.example", "900000001002")
        assert found.request_id == "req-replace-target"
