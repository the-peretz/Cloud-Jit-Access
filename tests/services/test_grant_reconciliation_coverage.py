from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.core import grant_coverage
from src.services import grant_reconciliation
from tests.support.coverage_store import NOW, CoverageStore, grant_row

MANUAL_REVIEW = {"statusCode": 202, "result": "manual_review"}


def _pending_due():
    row = grant_row("req-pending", expires_in=timedelta(0), status="grant_pending", created_ago=timedelta(hours=1))
    row.processing_attempt_id = "attempt-1"
    row.provider_operation_id = "op-1"
    row.reconciliation_generation = 0
    row.reconciliation_owner = "owner-1"
    return row


@pytest.fixture
def run():
    def _run(store, request, *, query_error=None, expire=True, expire_write_error=None):
        provider = MagicMock()
        provider.revoke_role.return_value = {"success": True}
        query = patch.object(
            grant_coverage,
            "query_requests_by_status_created_after",
            side_effect=query_error or store.query,
        )
        with (
            query as query_mock,
            patch.object(grant_coverage, "get_access_request", side_effect=store.get),
            patch.object(grant_coverage, "_utc_now", return_value=NOW),
            patch.object(
                grant_reconciliation,
                "expire_grant_pending_after_reconciliation",
                return_value=expire,
                side_effect=expire_write_error,
            ),
            # The ambiguous-write branch re-reads the row; an unreadable row must not look expired.
            patch.object(grant_reconciliation, "get_access_request", return_value=None),
            patch.object(grant_reconciliation, "_manual_review", return_value=MANUAL_REVIEW),
            patch("src.core.grants.emit_access_ended") as dm,
            patch("src.core.audit.emit") as emit,
        ):
            result = grant_reconciliation._expire_reconciled_grant(request, provider, MagicMock())
        return result, provider, dm, emit, query_mock

    return _run


def _grant_expired_calls(emit):
    return [c for c in emit.call_args_list if c.args[0] == "grant.expired"]


def _details(emit):
    (call,) = _grant_expired_calls(emit)
    return call.kwargs["details"]


def test_a_covered_reconciliation_expiry_skips_the_delete(run):
    pending = _pending_due()
    later = grant_row("req-later", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=10))
    store = CoverageStore(pending, later)

    result, provider, dm, emit, _ = run(store, pending)

    assert result == {"statusCode": 200, "result": "expired"}
    provider.revoke_role.assert_not_called()
    dm.assert_not_called()
    assert _details(emit)["provider_revoke"] == "skipped_covered"
    assert _details(emit)["covered_by_request_id"] == "req-later"


def test_an_uncovered_reconciliation_expiry_deletes_as_before(run):
    pending = _pending_due()
    result, provider, dm, emit, _ = run(CoverageStore(pending), pending)

    assert result == {"statusCode": 200, "result": "expired"}
    provider.revoke_role.assert_called_once()
    dm.assert_called_once()
    assert "provider_revoke" not in _details(emit)
    assert "covered_by_request_id" not in _details(emit)


def test_a_coverage_failure_deletes_as_before_after_one_attempt(run):
    pending = _pending_due()
    later = grant_row("req-later", expires_in=timedelta(hours=11))

    result, provider, dm, emit, query = run(
        CoverageStore(pending, later), pending, query_error=RuntimeError("throttled")
    )

    assert query.call_count == 1
    provider.revoke_role.assert_called_once()
    dm.assert_called_once()
    assert result["result"] == "expired"
    assert "provider_revoke" not in _details(emit)


def test_a_covered_row_that_is_stale_neither_deletes_nor_announces(run):
    pending = _pending_due()
    later = grant_row("req-later", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=10))

    result, provider, dm, emit, _ = run(CoverageStore(pending, later), pending, expire=False)

    assert result == {"statusCode": 200, "result": "stale"}
    provider.revoke_role.assert_not_called()
    dm.assert_not_called()
    assert _grant_expired_calls(emit) == []


def test_a_covered_expiry_write_that_cannot_be_confirmed_goes_to_manual_review_without_deleting(run):
    pending = _pending_due()
    later = grant_row("req-later", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=10))

    result, provider, dm, emit, _ = run(
        CoverageStore(pending, later), pending, expire_write_error=RuntimeError("write ambiguous")
    )

    assert result == MANUAL_REVIEW
    provider.revoke_role.assert_not_called()
    dm.assert_not_called()
    assert _grant_expired_calls(emit) == []


# Real by_status GSI + real fenced expiry write (moto); only provider, Slack and the clock are faked.


def _moto_pending():
    row = _pending_due()
    row.reconciliation_generation = 1  # the real fenced write rejects generation < 1
    row.grant_expiry_due_at = NOW.isoformat()
    return row


def _run_against_moto(table, pending, *others):
    from src.services import dynamo

    for row in (pending, *others):
        table.put_item(Item=row.to_item())
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    with (
        patch.object(
            grant_coverage, "query_requests_by_status_created_after", dynamo.query_requests_by_status_created_after
        ),
        patch.object(grant_coverage, "_utc_now", return_value=NOW),
        patch("src.core.grants.emit_access_ended") as dm,
        patch("src.core.audit.emit") as emit,
    ):
        result = grant_reconciliation._expire_reconciled_grant(pending, provider, MagicMock())
    return result, provider, dm, emit


@pytest.mark.parametrize(
    "later_created_ago",
    [timedelta(minutes=10), timedelta(hours=3)],
    ids=["coverer-created-after-pending", "coverer-created-before-pending"],
)
def test_against_the_real_index_a_covered_expiry_keeps_the_assignment(moto_access_requests_table, later_created_ago):
    from src.services import dynamo

    later = grant_row("req-later", expires_in=timedelta(hours=12), created_ago=later_created_ago)

    result, provider, dm, emit = _run_against_moto(moto_access_requests_table, _moto_pending(), later)

    assert result == {"statusCode": 200, "result": "expired"}
    provider.revoke_role.assert_not_called()
    dm.assert_not_called()
    assert dynamo.get_access_request("req-pending", consistent=True).status == "expired"
    assert dynamo.get_access_request("req-later", consistent=True).status == "approved"
    assert _details(emit)["provider_revoke"] == "skipped_covered"
    assert _details(emit)["covered_by_request_id"] == "req-later"


def test_against_the_real_index_an_ended_later_row_does_not_cover(moto_access_requests_table):
    ended = grant_row("req-ended", expires_in=timedelta(hours=12), status="revoked", created_ago=timedelta(minutes=10))

    result, provider, dm, emit = _run_against_moto(moto_access_requests_table, _moto_pending(), ended)

    assert result == {"statusCode": 200, "result": "expired"}
    provider.revoke_role.assert_called_once()
    dm.assert_called_once()
    assert "provider_revoke" not in _details(emit)
