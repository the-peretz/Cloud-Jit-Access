import logging
from unittest.mock import MagicMock, patch

import pytest

from src.app_revoke import lambda_handler

EVENT = {"action": "sweep_grant_invariants"}
READERS = (
    "src.services.grant_invariants.query_requests_by_status",
    "src.services.grant_invariants.query_requests_by_status_created_after",
)


@pytest.mark.parametrize("expiry_sweep_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_and_killed_return_disabled_without_reading_requests(expiry_sweep_flag_state, caplog):
    caplog.set_level(logging.INFO)
    with (
        patch(READERS[0], side_effect=AssertionError("read")) as plain,
        patch(READERS[1], side_effect=AssertionError("read")) as created_after,
    ):
        result = lambda_handler(dict(EVENT), MagicMock())

    assert result == {"statusCode": 200, "body": "disabled"}
    assert not plain.called and not created_after.called
    assert sum("cloud_access.grant_invariant.sweep_disabled" in r.getMessage() for r in caplog.records) == 1


@pytest.mark.parametrize("expiry_sweep_flag_state", ["on"], indirect=True)
def test_flag_on_reaches_the_reader(expiry_sweep_flag_state):
    with (
        patch(READERS[0], side_effect=RuntimeError("reader reached")),
        patch(READERS[1], side_effect=RuntimeError("reader reached")),
    ):
        with pytest.raises(RuntimeError, match="reader reached"):
            lambda_handler(dict(EVENT), MagicMock())
