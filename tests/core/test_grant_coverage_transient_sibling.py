from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from src.core import grant_coverage
from src.models.request import AccessRequest


def _row(request_id="req", status="approved", **overrides):
    values = {
        "request_id": request_id,
        "user_email": "user@example.com",
        "slack_user_id": "U1",
        "account_id": "123",
        "cloud_provider": "aws",
        "permission": "ReadOnly",
        "justification": "test",
        "status": status,
        "created_at": "2026-09-30T09:00:00+00:00",
    }
    values.update(overrides)
    return AccessRequest(**values)


@pytest.fixture
def index():
    rows = {}
    with patch.object(
        grant_coverage,
        "query_requests_by_status",
        side_effect=lambda status, *, limit=25, start_key=None: (rows.get(status, []), None),
    ):
        yield rows


def test_a_newer_live_processing_sibling_is_returned(index):
    now = datetime.now(timezone.utc)
    request = _row("req", created_at="2026-09-30T09:00:00+00:00")
    sibling = _row(
        "sib",
        "processing",
        created_at="2026-10-07T10:00:00+00:00",
        processing_started_at=(now - timedelta(seconds=60)).isoformat(),
    )
    index["processing"] = [sibling]

    assert grant_coverage.transient_identical_sibling(request) == sibling


def test_a_stale_processing_lease_is_ignored(index):
    stale = _row(
        "sib",
        "processing",
        processing_started_at=(datetime.now(timezone.utc) - timedelta(seconds=601)).isoformat(),
    )
    index["processing"] = [stale]

    assert grant_coverage.transient_identical_sibling(_row()) is None


def test_an_approved_identical_row_is_not_transient(index):
    index["approved"] = [_row("sib", "approved")]

    assert grant_coverage.transient_identical_sibling(_row()) is None


@pytest.mark.parametrize("status", ["grant_pending", "granted", "finalizing"])
def test_each_transient_status_counts(index, status):
    sibling = _row("sib", status)
    index[status] = [sibling]

    assert grant_coverage.transient_identical_sibling(_row()) == sibling


def test_case_and_whitespace_in_email_and_account_still_match(index):
    sibling = _row("sib", "granted", user_email=" USER@EXAMPLE.COM ", account_id=" 123 ")
    index["granted"] = [sibling]

    assert grant_coverage.transient_identical_sibling(_row()) == sibling


def test_the_row_itself_is_never_its_own_sibling(index):
    request = _row("same", "granted")
    index["granted"] = [request]

    assert grant_coverage.transient_identical_sibling(request) is None


@pytest.mark.parametrize(
    "changes",
    [
        {"permission": "Admin"},
        {"cloud_provider": "tencent"},
        {"user_email": "other@example.com"},
        {"account_id": "456"},
    ],
    ids=["permission", "provider", "email", "account"],
)
def test_a_different_assignment_or_identity_is_not_a_sibling(index, changes):
    index["granted"] = [_row("sib", "granted", **changes)]

    assert grant_coverage.transient_identical_sibling(_row()) is None


def test_a_query_error_propagates(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("index unavailable")

    monkeypatch.setattr(grant_coverage, "query_requests_by_status", fail)

    with pytest.raises(RuntimeError, match="index unavailable"):
        grant_coverage.transient_identical_sibling(_row())


def test_a_matching_sibling_on_page_two_is_returned(monkeypatch):
    sibling = _row("sib", "granted")
    calls = []

    def page(status, *, limit=25, start_key=None):
        calls.append((status, start_key))
        if status == "granted":
            if start_key is None:
                return [], {"page": 1}
            if start_key == {"page": 1}:
                return [sibling], None
        return [], None

    monkeypatch.setattr(grant_coverage, "query_requests_by_status", page)

    assert grant_coverage.transient_identical_sibling(_row()) == sibling
    assert calls[:2] == [("processing", None), ("grant_pending", None)]
    assert calls[2:4] == [("granted", None), ("granted", {"page": 1})]


def test_the_walk_stops_after_ten_pages_per_status(monkeypatch, caplog):
    calls = []

    def page(status, *, limit=25, start_key=None):
        calls.append((status, limit, start_key))
        return [], {"page": len([call for call in calls if call[0] == status])}

    monkeypatch.setattr(grant_coverage, "query_requests_by_status", page)

    assert grant_coverage.transient_identical_sibling(_row()) is None
    assert [status for status, _, _ in calls] == [
        status for status in ("processing", "grant_pending", "granted", "finalizing") for _ in range(10)
    ]
    assert all(limit == 100 for _, limit, _ in calls)
    assert [key for status, _, key in calls if status == "processing"] == [
        None,
        *({"page": page} for page in range(1, 10)),
    ]
    assert "Conflict sibling lookup stopped after 10 pages of processing" in caplog.text
