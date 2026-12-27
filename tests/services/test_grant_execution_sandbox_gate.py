"""Task 5: ``execute_assign_role`` refuses a sandbox pool account.

The gate sits right after ``require_provider_enabled`` and before the
grant-worker branch, so neither the worker invoke nor the direct provider call
can happen for a pool account. Callers already map ``PolicyViolation``.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import PolicyViolation, Transient
from src.services import grant_execution

POOL = "222222222222"
NORMAL = "111111111111"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


def _request(account_id=POOL, provider="aws"):
    return SimpleNamespace(
        request_id="req-1",
        processing_attempt_id="att-1",
        provider_operation_id=None,
        cloud_provider=provider,
        user_email="user@example.com",
        account_id=account_id,
        permission="ReadOnly",
    )


def _row(account_id, pool):
    row = {"account_id": account_id, "cloud_provider": "aws"}
    if pool:
        row["sandbox_pool"] = True
    return row


def test_execute_assign_role_refuses_pool_account_before_worker_or_provider():
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=True),
        patch("src.services.grant_execution.invoke_grant_worker") as invoke,
        patch("src.services.dynamo.get_account", return_value=_row(POOL, True)),
    ):
        with pytest.raises(PolicyViolation, match="sandbox_not_leased"):
            grant_execution.execute_assign_role(provider, _request(), {})

    invoke.assert_not_called()
    provider.assign_role.assert_not_called()


def test_execute_assign_role_refuses_pool_account_on_the_direct_path_too():
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.dynamo.get_account", return_value=_row(POOL, True)),
    ):
        with pytest.raises(PolicyViolation, match="sandbox_not_leased"):
            grant_execution.execute_assign_role(provider, _request(), {})

    provider.assign_role.assert_not_called()


def test_execute_assign_role_re_raises_transient_and_calls_nothing():
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=True),
        patch("src.services.grant_execution.invoke_grant_worker") as invoke,
        patch("src.services.dynamo.get_account", side_effect=RuntimeError("throttled")),
    ):
        with pytest.raises(Transient):
            grant_execution.execute_assign_role(provider, _request(), {})

    invoke.assert_not_called()
    provider.assign_role.assert_not_called()


def test_execute_assign_role_still_grants_a_normal_aws_account():
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.dynamo.get_account", return_value=_row(NORMAL, False)),
    ):
        result = grant_execution.execute_assign_role(provider, _request(NORMAL), {"region": None})

    assert result == {"status": "success", "success": True}
    provider.assign_role.assert_called_once()


@pytest.mark.parametrize("provider_id", ["tencent", "alicloud"])
def test_other_providers_pay_no_gate_read(provider_id):
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.dynamo.get_account") as get_account,
    ):
        grant_execution.execute_assign_role(provider, _request(provider=provider_id), {})

    get_account.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_aws_gov_is_never_gated(aws_gov_flag_state):
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.dynamo.get_account") as get_account,
    ):
        # An access-key provider never falls back to a direct call without the
        # worker; the point here is only that the gate pays no catalog read.
        result = grant_execution.execute_assign_role(provider, _request(provider="aws-gov"), {})

    get_account.assert_not_called()
    assert result == {"status": "pending", "success": False, "error": None}


# --- Plan 2 Task 2 (F2): the grant is bound to the lease it was authorized under ----------------


def _leased(lease_id, *, stamp_ok=True):
    return (
        patch("src.services.grant_execution.require_sandbox_access_allowed", return_value=lease_id),
        patch("src.services.grant_execution.stamp_sandbox_lease_id", return_value=stamp_ok),
    )


def test_a_leased_pool_account_stamps_then_assigns():
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    gate, stamp = _leased("L1")
    request = _request()
    request.sandbox_lease_id = None
    with gate, stamp as stamp_write, patch("src.services.grant_execution.grant_worker_enabled", return_value=False):
        result = grant_execution.execute_assign_role(provider, request, {})

    stamp_write.assert_called_once_with("req-1", "L1")
    assert request.sandbox_lease_id == "L1"
    assert result["success"] is True


def test_a_stamp_conflict_means_the_lease_changed_and_nothing_is_assigned():
    provider = MagicMock()
    gate, stamp = _leased("L2", stamp_ok=False)
    with (
        gate,
        stamp,
        patch("src.services.grant_execution.grant_worker_enabled", return_value=True),
        patch("src.services.grant_execution.invoke_grant_worker") as invoke,
    ):
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            grant_execution.execute_assign_role(provider, _request(), {})

    invoke.assert_not_called()
    provider.assign_role.assert_not_called()


def test_a_stamp_write_error_assigns_nothing():
    provider = MagicMock()
    gate, _ = _leased("L1")
    with (
        gate,
        patch("src.services.grant_execution.stamp_sandbox_lease_id", side_effect=RuntimeError("throttled")),
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
    ):
        with pytest.raises(RuntimeError):
            grant_execution.execute_assign_role(provider, _request(), {})

    provider.assign_role.assert_not_called()


def test_a_request_stamped_for_a_lease_is_refused_once_the_account_is_not_leased():
    provider = MagicMock()
    request = _request()
    request.sandbox_lease_id = "L1"
    with (
        patch("src.services.grant_execution.require_sandbox_access_allowed", return_value=None),
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
    ):
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            grant_execution.execute_assign_role(provider, request, {})

    provider.assign_role.assert_not_called()


def test_an_unleased_ordinary_account_is_not_stamped():
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.services.grant_execution.require_sandbox_access_allowed", return_value=None),
        patch("src.services.grant_execution.stamp_sandbox_lease_id") as stamp,
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
    ):
        grant_execution.execute_assign_role(provider, _request(NORMAL), {})

    stamp.assert_not_called()
