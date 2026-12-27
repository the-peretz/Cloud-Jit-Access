"""query_requests_by_status_created_after against a REAL by_status GSI (moto)."""

import pytest

from src.models.request import AccessRequest
from src.services import dynamo


def _row(request_id, *, status, created_at):
    return AccessRequest(
        request_id=request_id,
        user_email="dana@acme.example",
        slack_user_id="U0DANA",
        account_id="900000001002",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        status=status,
        created_at=created_at,
    )


def _store(table, *rows):
    for row in rows:
        table.put_item(Item=row.to_item())


def test_only_rows_of_that_status_created_after_the_bound_newest_first(moto_access_requests_table):
    _store(
        moto_access_requests_table,
        _row("old", status="approved", created_at="2026-08-01T00:00:00+00:00"),
        _row("mid", status="approved", created_at="2026-09-20T00:00:00+00:00"),
        _row("new", status="approved", created_at="2026-09-30T00:00:00+00:00"),
        _row("other", status="expired", created_at="2026-09-30T01:00:00+00:00"),
    )

    page, cursor = dynamo.query_requests_by_status_created_after("approved", "2026-09-01T00:00:00+00:00", limit=10)

    assert [row.request_id for row in page] == ["new", "mid"]
    assert cursor is None


def test_the_bound_is_exclusive(moto_access_requests_table):
    _store(
        moto_access_requests_table,
        _row("on-the-bound", status="approved", created_at="2026-09-01T00:00:00+00:00"),
        _row("just-after", status="approved", created_at="2026-09-01T00:00:01+00:00"),
    )

    page, _ = dynamo.query_requests_by_status_created_after("approved", "2026-09-01T00:00:00+00:00")

    assert [row.request_id for row in page] == ["just-after"]


def test_it_pages_with_the_dynamodb_cursor(moto_access_requests_table):
    _store(
        moto_access_requests_table,
        _row("a", status="approved", created_at="2026-09-29T00:00:00+00:00"),
        _row("b", status="approved", created_at="2026-09-30T00:00:00+00:00"),
    )

    first, cursor = dynamo.query_requests_by_status_created_after("approved", "2026-09-01T00:00:00+00:00", limit=1)
    second, end = dynamo.query_requests_by_status_created_after(
        "approved", "2026-09-01T00:00:00+00:00", limit=1, start_key=cursor
    )

    assert [row.request_id for row in first] == ["b"]
    assert cursor is not None
    assert [row.request_id for row in second] == ["a"]


def test_a_blank_status_reads_nothing():
    assert dynamo.query_requests_by_status_created_after("", "2026-09-01T00:00:00+00:00") == ([], None)


@pytest.mark.parametrize("bound", ["", None])
def test_a_missing_bound_is_refused(bound):
    with pytest.raises(ValueError):
        dynamo.query_requests_by_status_created_after("approved", bound)
