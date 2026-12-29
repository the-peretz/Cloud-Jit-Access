from datetime import datetime, timedelta, timezone

import pytest

from src.models.request import AccessRequest
from src.services import grant_invariants as invariants
from src.services.dynamo import save_access_request


NOW = datetime(2026, 10, 8, 12, 0, tzinfo=timezone.utc)


def _row(request_id="r1", *, status="expired", resolved_minutes=20, **kwargs):
    fields = dict(
        request_id=request_id,
        user_email="user@example.com",
        slack_user_id="U1",
        account_id="123",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="test",
        status=status,
        created_at=NOW.isoformat(),
        resolved_at=(NOW - timedelta(minutes=resolved_minutes)).isoformat(),
        provider_principal_id="principal",
        provider_permission_id="permission-id",
    )
    fields.update(kwargs)
    return AccessRequest(**fields)


@pytest.mark.parametrize(
    "status",
    ("approved", "granted", "finalizing", "grant_pending", "processing", "failed", "expired"),
    ids=("approved", "granted", "finalizing", "grant_pending", "processing", "failed", "expired"),
)
def test_reader_reports_truncation_for_each_status(moto_access_requests_table, monkeypatch, caplog, status):
    monkeypatch.setattr(invariants, "MAX_PAGES", 1)
    monkeypatch.setattr(invariants, "PAGE_SIZE", 1)

    save_access_request(_row(status, status=status, created_at=(NOW - timedelta(days=1)).isoformat()))
    save_access_request(
        _row(f"{status}-second", status=status, created_at=(NOW - timedelta(days=1, hours=1)).isoformat())
    )

    rows = invariants.load_rows(NOW)

    assert rows.truncated is True
    assert caplog.text.count("cloud_access.grant_invariant.read_truncated") == 1
    assert f"cloud_access.grant_invariant.read_truncated status={status}" in caplog.text
    bucket = rows.failed if status == "failed" else rows.expired if status == "expired" else rows.active
    assert [row.request_id for row in bucket if row.status == status] == [status]


def test_reader_rejects_nonpositive_page_cap(monkeypatch):
    monkeypatch.setattr(invariants, "MAX_PAGES", 0)

    with pytest.raises(ValueError, match="MAX_PAGES must be positive"):
        invariants._read_status("failed")


def test_reader_walks_every_status_without_truncation(moto_access_requests_table):
    from src.services.grant_invariants import ACTIVE_STATUSES

    for status in (*ACTIVE_STATUSES, "failed", "expired"):
        save_access_request(
            _row(
                status,
                status=status,
                created_at=(NOW - timedelta(days=1)).isoformat() if status == "expired" else NOW.isoformat(),
            )
        )

    rows = invariants.load_rows(NOW)

    assert rows.truncated is False
    assert {row.status for row in rows.active} == set(ACTIVE_STATUSES)
    assert [row.status for row in rows.failed] == ["failed"]
    assert [row.status for row in rows.expired] == ["expired"]


def test_reader_bounds_expired_by_created_at_lookback(moto_access_requests_table, monkeypatch):
    recent_expired = _row("recent-expired", created_at=(NOW - timedelta(days=8)).isoformat())
    old = _row("old", created_at=(NOW - timedelta(days=10)).isoformat())
    same_age_active = _row("same-age-active", status="approved", created_at=(NOW - timedelta(days=8)).isoformat())
    save_access_request(recent_expired)
    save_access_request(old)
    save_access_request(same_age_active)
    original_query = invariants.query_requests_by_status_created_after
    calls = []

    def record_query(status, created_after_iso, *, limit, start_key):
        calls.append((status, created_after_iso, limit, start_key))
        return original_query(status, created_after_iso, limit=limit, start_key=start_key)

    monkeypatch.setattr(invariants, "query_requests_by_status_created_after", record_query)

    rows = invariants.load_rows(NOW)

    assert [row.request_id for row in rows.expired] == ["recent-expired"]
    assert "same-age-active" in [row.request_id for row in rows.active]
    assert calls == [("expired", (NOW - timedelta(days=9)).isoformat(), 100, None)]


def test_d5_reports_an_expired_row_whose_assignment_is_still_listed():
    row = _row()
    found = invariants.detect_expired_but_present(
        [row], now=NOW, verify=lambda _: True, coverage=lambda **_: _coverage("uncovered"), sibling=lambda _: None
    )
    assert found == [(row, _coverage("uncovered"))]


def _coverage(kind):
    from src.core.grant_coverage import Coverage

    return Coverage(kind=kind, covering=None)


def test_d5_skips_a_row_covered_by_a_newer_approved_grant():
    row = _row()
    assert (
        invariants.detect_expired_but_present(
            [row], now=NOW, verify=lambda _: True, coverage=lambda **_: _coverage("covered"), sibling=lambda _: None
        )
        == []
    )


def test_d5_window_is_five_to_thirty_five_minutes():
    rows = [
        _row("four-fifty-nine", resolved_at=(NOW - timedelta(minutes=4, seconds=59)).isoformat()),
        _row("five", resolved_minutes=5),
        _row("thirty-four-fifty-nine", resolved_at=(NOW - timedelta(minutes=34, seconds=59)).isoformat()),
        _row("thirty-five", resolved_minutes=35),
        _row("thirty-five-oh-one", resolved_at=(NOW - timedelta(minutes=35, seconds=1)).isoformat()),
    ]
    found = invariants.detect_expired_but_present(
        rows, now=NOW, verify=lambda _: True, coverage=lambda **_: _coverage("uncovered"), sibling=lambda _: None
    )
    assert [row.request_id for row, _ in found] == ["five", "thirty-four-fifty-nine"]


def test_d5_skips_non_aws_agent_and_github_rows():
    rows = [
        _row("agent", grant_kind="agent_session"),
        _row("github", cloud_provider="github"),
        _row("tencent", cloud_provider="tencent"),
        _row("aws-gov", cloud_provider="aws-gov"),
    ]
    found = invariants.detect_expired_but_present(
        rows, now=NOW, verify=lambda _: True, coverage=lambda **_: _coverage("uncovered"), sibling=lambda _: None
    )
    assert [row.request_id for row, _ in found] == ["aws-gov"]


def test_d5_reports_unknown_coverage():
    row = _row()
    unknown = _coverage("unknown")
    found = invariants.detect_expired_but_present(
        [row], now=NOW, verify=lambda _: True, coverage=lambda **_: unknown, sibling=lambda _: None
    )
    assert found == [(row, unknown)]


def test_d5_propagates_verify_exception():
    def raising_verify(_):
        raise RuntimeError("verification failed")

    with pytest.raises(RuntimeError, match="verification failed"):
        invariants.detect_expired_but_present(
            [_row()],
            now=NOW,
            verify=raising_verify,
            coverage=lambda **_: _coverage("uncovered"),
            sibling=lambda _: None,
        )


@pytest.mark.parametrize("verification", [None, False])
def test_d5_treats_verify_none_or_false_as_not_a_finding(verification):
    assert (
        invariants.detect_expired_but_present(
            [_row()],
            now=NOW,
            verify=lambda _: verification,
            coverage=lambda **_: _coverage("uncovered"),
            sibling=lambda _: None,
        )
        == []
    )


@pytest.mark.parametrize("sibling", ["row", "raises"])
def test_d5_skips_a_row_with_a_transient_sibling(sibling, caplog):
    row = _row()

    def find_sibling(_):
        if sibling == "raises":
            raise RuntimeError("transient")
        return row

    assert (
        invariants.detect_expired_but_present(
            [row], now=NOW, verify=lambda _: True, coverage=lambda **_: _coverage("uncovered"), sibling=find_sibling
        )
        == []
    )
    if sibling == "raises":
        assert "sibling_check_skipped exception_class=RuntimeError" in caplog.text
        assert "transient" not in caplog.text


def test_d5_passes_expires_at_none_and_now_to_coverage():
    row = _row(expires_at=(NOW - timedelta(minutes=20)).isoformat())
    calls = []
    invariants.detect_expired_but_present(
        [row],
        now=NOW,
        verify=lambda _: True,
        coverage=lambda **kwargs: calls.append(kwargs) or _coverage("uncovered"),
        sibling=lambda _: None,
    )
    assert calls == [
        {
            "request_id": row.request_id,
            "user_email": row.user_email,
            "account_id": row.account_id,
            "permission": row.permission,
            "cloud_provider": row.cloud_provider,
            "expires_at": None,
            "provider_principal_id": row.provider_principal_id,
            "provider_permission_id": row.provider_permission_id,
            "now": NOW,
        }
    ]
