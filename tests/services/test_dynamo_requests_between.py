"""query_requests_by_status_between against a REAL by_status GSI (moto)."""

import pytest

from src.models.request import AccessRequest
from src.services import dynamo


def _row(request_id, *, status, created_at):
    return AccessRequest(
        request_id=request_id,
        user_email="dana@acme.example",
        slack_user_id="U0DANA",
        account_id="900000000004",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        status=status,
        created_at=created_at,
    )


def _store(table, *rows):
    for row in rows:
        table.put_item(Item=row.to_item())


def _seed(table):
    _store(
        table,
        _row("before", status="expired", created_at="2026-08-04T23:59:59.999999+00:00"),
        _row("first", status="expired", created_at="2026-08-05T00:00:00+00:00"),
        _row("last", status="expired", created_at="2026-08-06T23:59:59+00:00"),
        _row("after", status="expired", created_at="2026-08-07T00:00:00+00:00"),
        _row("other-status", status="granted", created_at="2026-08-05T12:00:00+00:00"),
    )


def test_between_returns_only_rows_inside_the_inclusive_day_window_newest_first(moto_access_requests_table):
    _seed(moto_access_requests_table)
    page, key = dynamo.query_requests_by_status_between(
        "expired", created_from="2026-08-05", created_before="2026-08-07", limit=10
    )
    assert [r.request_id for r in page] == ["last", "first"] and key is None


def test_lower_bound_only_has_no_upper_limit(moto_access_requests_table):
    _seed(moto_access_requests_table)
    page, _ = dynamo.query_requests_by_status_between(
        "expired", created_from="2026-08-05", created_before=None, limit=10
    )
    assert [r.request_id for r in page] == ["after", "last", "first"]


def test_upper_bound_only_has_no_lower_limit(moto_access_requests_table):
    _seed(moto_access_requests_table)
    page, _ = dynamo.query_requests_by_status_between(
        "expired", created_from=None, created_before="2026-08-07", limit=10
    )
    assert [r.request_id for r in page] == ["last", "first", "before"]


def test_a_page_resumes_inside_the_window(moto_access_requests_table):
    _seed(moto_access_requests_table)
    kwargs = dict(created_from="2026-08-05", created_before="2026-08-07", limit=1)
    page, key = dynamo.query_requests_by_status_between("expired", **kwargs)
    assert [r.request_id for r in page] == ["last"] and key
    page, _ = dynamo.query_requests_by_status_between("expired", start_key=key, **kwargs)
    assert [r.request_id for r in page] == ["first"]


def test_window_listing_equals_undated_listing_post_filtered_by_day(moto_access_requests_table):
    """The pushed-down read returns exactly what the old read + day post-filter did."""
    _seed(moto_access_requests_table)
    old, _ = dynamo.query_requests_by_status("expired", limit=100)
    expected = [r.request_id for r in old if "2026-08-05" <= r.created_at[:10] <= "2026-08-06"]
    new, _ = dynamo.query_requests_by_status_between(
        "expired", created_from="2026-08-05", created_before="2026-08-07", limit=100
    )
    assert [r.request_id for r in new] == expected


def test_no_bound_at_all_is_a_value_error():
    with pytest.raises(ValueError):
        dynamo.query_requests_by_status_between("expired", created_from=None, created_before=None)
