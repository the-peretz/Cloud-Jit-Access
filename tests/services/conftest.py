from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _no_real_sleep_in_fast_poll():
    """Keep src.services.grant_reconciliation's bounded AWS fast-poll from
    ever really sleeping in this directory.

    grant_reconciliation._sleep defaults to time.sleep, and any test here
    that drives handle_grant_reconciliation_event through a real "pending"
    AWS status/verification result (rather than mocking _sleep itself, the
    way tests/services/test_grant_reconciliation_fast_poll.py does) pays the
    full ~15s _FAST_POLL_TOTAL_SECONDS wall-clock budget per test --
    test_grant_verification_gate.py's
    test_unlisted_assignment_does_not_notify_the_requester went from
    effectively instant to ~14-16s real time once the fast poll shipped. A
    module-level default keeps callers that never think about the fast poll
    at all from silently inheriting a real sleep; tests that DO want to
    observe sleep/timing behavior patch _sleep themselves, which overrides
    this fixture for their duration exactly like _stub_audit_put in
    tests/conftest.py.
    """
    with patch("src.services.grant_reconciliation._sleep"):
        yield
