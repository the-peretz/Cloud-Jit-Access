"""The duplicate-blocking predicate lives in core.request_blocking."""

from types import SimpleNamespace
from unittest.mock import patch

from src.core import request_blocking


def _row(status, **kw):
    return SimpleNamespace(
        status=status,
        reconciliation_alerted_at=kw.get("alerted"),
        reconciliation_manual_review_at=kw.get("manual"),
    )


def test_patched_approvals_lease_check_reaches_request_blocking():
    # Do-not-hoist pin: the lease check is resolved through core.approvals at call time.
    with patch("src.core.approvals.processing_lease_is_live", return_value=False):
        assert request_blocking.row_blocks_new_request(_row("processing")) is False
    with patch("src.core.approvals.processing_lease_is_live", return_value=True):
        assert request_blocking.row_blocks_new_request(_row("processing")) is True


def test_status_rules():
    assert request_blocking.DUPLICATE_BLOCKING_STATUSES == ("pending", "processing", "grant_pending")
    assert request_blocking.row_blocks_new_request(_row("pending")) is True
    assert request_blocking.row_blocks_new_request(_row("approved")) is False
    assert request_blocking.row_blocks_new_request(_row("grant_pending")) is True
    assert request_blocking.row_blocks_new_request(_row("grant_pending", alerted="t")) is False
    assert request_blocking.row_blocks_new_request(_row("grant_pending", manual="t")) is False


def test_requests_reexports_the_same_objects():
    from src.core import requests

    assert requests.row_blocks_new_request is request_blocking.row_blocks_new_request
    assert requests.DUPLICATE_BLOCKING_STATUSES is request_blocking.DUPLICATE_BLOCKING_STATUSES
