from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from src.core import approvals, grants, processing_lease
from src.services import ops_notify


def _row(started_at: datetime) -> SimpleNamespace:
    return SimpleNamespace(processing_started_at=started_at.isoformat())


def test_approvals_wrapper_uses_patched_approvals_clock():
    row = _row(datetime.now(timezone.utc))
    assert approvals.processing_lease_is_live(row) is True
    future = datetime.now(timezone.utc) + timedelta(seconds=approvals.PROCESSING_LEASE_SECONDS + 60)
    with patch("src.core.approvals._utc_now", return_value=future):
        assert approvals.processing_lease_is_live(row) is False


def test_processing_lease_module_uses_real_clock_by_default():
    fresh = _row(datetime.now(timezone.utc))
    stale = _row(datetime.now(timezone.utc) - timedelta(seconds=processing_lease.PROCESSING_LEASE_SECONDS + 60))
    assert processing_lease.processing_lease_is_live(fresh) is True
    assert processing_lease.processing_lease_is_live(stale) is False
    future = datetime.now(timezone.utc) + timedelta(seconds=processing_lease.PROCESSING_LEASE_SECONDS + 60)
    assert processing_lease.processing_lease_is_live(fresh, now=future) is False


def test_unreadable_stamp_counts_as_live():
    assert processing_lease.processing_lease_is_live(SimpleNamespace(processing_started_at="garbage")) is True


def test_lease_seconds_identical_in_both_modules():
    assert approvals.PROCESSING_LEASE_SECONDS == processing_lease.PROCESSING_LEASE_SECONDS == 600
    assert approvals._normalized_utc_timestamp is processing_lease.normalized_utc_timestamp


def test_grants_notify_name_is_ops_notify():
    assert grants.notify_reconciliation_operators is ops_notify.notify_operators
