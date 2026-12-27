"""Task 5: the grant worker refuses a sandbox pool account.

The worker is the only principal that mints provider access, so it re-reads the
account row for itself (fail closed on an unreadable row, like the tombstone
read). A pool account is answered in the same shape as the provider-disabled
branch.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src import app_grant_worker

POOL = "222222222222"
NORMAL = "111111111111"
EVENT = {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


def _request(account_id=POOL, provider="aws"):
    return SimpleNamespace(
        request_id="req-1",
        status="processing",
        processing_attempt_id="att-1",
        cloud_provider=provider,
        user_email="user@example.com",
        account_id=account_id,
        permission="ReadOnly",
        grant_expiry_due_at=None,
        provider_principal_id=None,
        provider_permission_id=None,
    )


def _run(request, *, get_account):
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.app_grant_worker.get_access_request", return_value=request),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch("src.app_grant_worker.require_provider_enabled"),
        patch("src.app_grant_worker.get_provider", return_value=provider),
        patch("src.services.dynamo.get_account", **get_account) as read,
    ):
        result = app_grant_worker.lambda_handler(EVENT, None)
    return result, provider, read


def test_grant_worker_refuses_pool_account_without_calling_provider():
    result, provider, _ = _run(_request(), get_account={"return_value": {"account_id": POOL, "sandbox_pool": True}})

    assert result == {"ok": True, "result": {"status": "failure", "success": False, "error": "sandbox_not_leased"}}
    provider.assign_role.assert_not_called()


def test_grant_worker_fails_closed_when_gate_cannot_read():
    result, provider, _ = _run(_request(), get_account={"side_effect": RuntimeError("throttled")})

    assert result == {"ok": False, "error_code": "internal_error"}
    provider.assign_role.assert_not_called()


def test_grant_worker_still_grants_a_normal_aws_account():
    result, provider, _ = _run(
        _request(NORMAL), get_account={"return_value": {"account_id": NORMAL, "cloud_provider": "aws"}}
    )

    assert result == {"ok": True, "result": {"status": "success", "success": True}}
    provider.assign_role.assert_called_once()


@pytest.mark.parametrize("provider_id", ["tencent", "alicloud", "aws-gov"])
def test_grant_worker_does_not_gate_other_providers(provider_id):
    result, provider, read = _run(_request(provider=provider_id), get_account={"return_value": None})

    assert result["ok"] is True
    read.assert_not_called()
    provider.assign_role.assert_called_once()


def test_the_gate_runs_after_the_provider_disabled_check_and_before_assign():
    """A disabled provider keeps its own answer; the gate never reads for it."""
    from src.core.errors import ProviderDisabled

    with (
        patch("src.app_grant_worker.get_access_request", return_value=_request()),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch(
            "src.app_grant_worker.require_provider_enabled", side_effect=ProviderDisabled("aws", "grant_create", "AWS")
        ),
        patch("src.services.dynamo.get_account") as read,
    ):
        result = app_grant_worker.lambda_handler(EVENT, None)

    assert result["result"]["error"] == "provider_disabled"
    read.assert_not_called()


# --- Plan 2 Task 2 (F2): the worker checks the current lease against the request's stamp ---------


def _bound_run(request, *, current):
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.app_grant_worker.get_access_request", return_value=request),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch("src.app_grant_worker.require_provider_enabled"),
        patch("src.app_grant_worker.get_provider", return_value=provider),
        patch("src.app_grant_worker.require_sandbox_access_allowed", return_value=current),
    ):
        result = app_grant_worker.lambda_handler(EVENT, None)
    return result, provider


def test_the_worker_assigns_when_the_current_lease_is_the_stamped_one():
    request = _request()
    request.sandbox_lease_id = "L1"
    result, provider = _bound_run(request, current="L1")

    assert result["ok"] is True and result["result"]["success"] is True
    provider.assign_role.assert_called_once()


def test_the_worker_refuses_when_the_lease_changed_since_the_stamp():
    request = _request()
    request.sandbox_lease_id = "L1"
    result, provider = _bound_run(request, current="L2")

    assert result == {"ok": True, "result": {"status": "failure", "success": False, "error": "sandbox_not_leased"}}
    provider.assign_role.assert_not_called()


def test_the_worker_refuses_a_pool_grant_that_was_never_stamped():
    result, provider = _bound_run(_request(), current="L1")

    assert result["result"]["error"] == "sandbox_not_leased"
    provider.assign_role.assert_not_called()


def test_the_worker_refuses_a_stamped_request_once_the_account_is_no_longer_leased():
    request = _request()
    request.sandbox_lease_id = "L1"
    result, provider = _bound_run(request, current=None)

    assert result["result"]["error"] == "sandbox_not_leased"
    provider.assign_role.assert_not_called()
