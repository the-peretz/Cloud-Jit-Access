"""Hook 2: every shared call site that talks to a lane passes the bot's request id, and only to a lane."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src import app_grant_worker as worker
from src import app_revoke
from src.services import grant_execution, grant_reconciliation as gr, lane_cleanup

from tests.services.lane_site_helpers import EXPIRES_AT, NOW, _row, _run_scheduled_expiry  # noqa: E402,F401


def _provider():
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "pending", "success": False, "error": None}
    provider.revoke_role.return_value = {"success": True, "error": None}
    return provider


def _last(provider):
    call = provider.assign_role.call_args or provider.revoke_role.call_args
    return call.kwargs


def _run_worker_create(provider, request_id):
    with (
        patch.object(worker, "get_provider", return_value=provider),
        patch.object(worker.lane_request_store, "stamp_add_window_for_create", return_value="stamped"),
        patch.object(worker.lane_request_store, "STAMPED", "stamped"),
    ):
        worker._handle_lane_create(_row(request_id=request_id), "att-1", None)


def _run_worker_check(provider, request_id):
    with (
        patch.object(worker, "get_provider", return_value=provider),
        patch.object(worker, "is_grant_tombstoned", return_value=False),
        patch.object(worker.lane_request_store, "stamp_add_window_for_reensure", return_value="stamped"),
        patch.object(worker.lane_request_store, "STAMPED", "stamped"),
    ):
        worker._handle_lane_check(
            _row(request_id=request_id),
            "op-1",
            reconciliation_generation=1,
            reconciliation_owner="owner",
            deadline_ms=None,
        )


def _run_provider_revoke(provider, request_id, provider_id="oci"):
    with (
        patch.object(app_revoke, "get_access_request", return_value=_row(provider_id, request_id)),
        patch.object(app_revoke, "get_provider", return_value=provider),
    ):
        app_revoke.process_provider_revoke(request_id, deadline_ms=123)


def _run_revoke_in_worker(provider, request_id):
    with patch.object(grant_execution, "_refuse_github", return_value=None):
        grant_execution.execute_revoke_role(
            provider, _row(request_id=request_id), {"provider_principal_id": "u1"}, in_revoke_worker=True
        )


def _run_followup_remove(provider, request_id):
    event = {
        "request_id": request_id,
        "provider": "oci",
        "account_id": "DEFAULT",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
    }
    with (
        patch.object(lane_cleanup, "get_provider", return_value=provider),
        patch.object(lane_cleanup, "shares_membership", return_value=False),
    ):
        lane_cleanup.process_lane_followup_remove(event, client=MagicMock(), deadline_ms=5)


SITES = {
    "worker_create": _run_worker_create,
    "worker_check": _run_worker_check,
    "provider_revoke": _run_provider_revoke,
    "scheduled_expiry": _run_scheduled_expiry,
    "revoke_in_worker": _run_revoke_in_worker,
    "followup_remove": _run_followup_remove,
}


@pytest.mark.parametrize("site", list(SITES))
def test_every_lane_call_site_passes_the_request_id(site):
    provider = _provider()
    SITES[site](provider, "r-123")
    assert _last(provider)["request_id"] == "r-123"


@pytest.mark.parametrize("site", ["provider_revoke", "scheduled_expiry"])
def test_non_lane_providers_are_not_passed_a_request_id(site):
    provider = _provider()
    SITES[site](provider, "r-123", "aws")
    assert "request_id" not in _last(provider)


def test_a_reensure_sends_the_same_expiry_as_the_create():
    provider = _provider()
    _run_worker_create(provider, "r-123")
    first = provider.assign_role.call_args.kwargs["expires_epoch"]
    _run_worker_check(provider, "r-123")
    assert provider.assign_role.call_args.kwargs["expires_epoch"] == first  # spec 5.3: a request's expiry is fixed


def test_the_pending_operation_id_is_built_with_the_request_id():
    with patch.object(worker, "lane_operation_id", return_value="op") as build:
        worker._lane_pending(_row(request_id="r-123"), 99)
    assert build.call_args.kwargs["request_id"] == "r-123"


def test_adoption_builds_the_operation_id_with_the_request_id():
    row = SimpleNamespace(
        cloud_provider="oci",
        request_id="r-123",
        account_id="DEFAULT",
        processing_started_at=(NOW - timedelta(days=1)).isoformat(),
        expires_at=EXPIRES_AT,
        provider_principal_id="u1",
        provider_permission_id="g1",
        processing_attempt_id="att",
        scheduler_arn="arn",
        grant_started_at=NOW.isoformat(),
    )
    with (
        patch.object(gr, "lane_operation_id", return_value="op") as build,
        patch.object(gr.lane_request_store, "adopt_lapsed_lane_row", return_value=False),
    ):
        gr._adopt_page([row], MagicMock(), NOW, NOW.isoformat(), "oci")
    assert build.call_args.kwargs["request_id"] == "r-123"
