"""Grant-worker handler tests (2026-09-01 minimal public-exposure reduction).

Mirrors tests/test_app_revoke.py's flat-module location for a top-level src/
module, and src/app_vend.py's "never raises, always returns a dict" contract.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src import app_grant_worker


@pytest.mark.parametrize(
    "event",
    [
        None,
        "not-a-dict",
        {},
        {"action": "grant_create"},
        {"action": "grant_create", "request_id": ""},
        {"action": "grant_create", "request_id": "req-1"},
        {"action": "grant_create", "request_id": "req-1", "attempt_id": ""},
        {"action": "unknown_action", "request_id": "req-1"},
        {"action": "grant_check", "request_id": "req-1"},
    ],
)
def test_malformed_events_are_refused_without_raising(event):
    result = app_grant_worker.lambda_handler(event, None)

    assert result == {"ok": False, "error_code": "bad_request"}


def _processing_request(**overrides):
    fields = {
        "request_id": "req-1",
        "status": "processing",
        "processing_attempt_id": "att-1",
        "cloud_provider": "tencent",
        "user_email": "user@example.com",
        "account_id": "900000001004",
        "permission": "ReadOnly",
        "grant_expiry_due_at": None,
        "provider_principal_id": "pid-1",
        "provider_permission_id": "perm-1",
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def test_create_refuses_when_the_request_row_is_gone():
    with patch("src.app_grant_worker.get_access_request", return_value=None):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}, None
        )

    assert result == {"ok": False, "error_code": "not_found"}


@pytest.mark.parametrize(
    "overrides",
    [
        {"status": "granted"},
        {"status": "denied"},
        {"processing_attempt_id": "att-OTHER"},
        {"grant_expiry_due_at": "2026-09-01T00:00:00+00:00"},
    ],
)
def test_create_refuses_a_stale_or_expired_row(overrides):
    with patch("src.app_grant_worker.get_access_request", return_value=_processing_request(**overrides)):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}, None
        )

    assert result == {"ok": False, "error_code": "stale"}


def test_create_refuses_a_tombstoned_grant():
    with (
        patch("src.app_grant_worker.get_access_request", return_value=_processing_request()),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=True),
    ):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}, None
        )

    assert result == {"ok": False, "error_code": "tombstoned"}


def test_create_calls_assign_role_with_the_snapshot_and_returns_the_raw_result():
    captured = {}

    def _assign_role(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return {"status": "success", "operation_id": "op-9"}

    provider = SimpleNamespace(assign_role=_assign_role)
    with (
        patch("src.app_grant_worker.get_access_request", return_value=_processing_request()) as get_access_request_mock,
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch("src.app_grant_worker.get_provider", return_value=provider) as get_provider_mock,
    ):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}, None
        )

    get_access_request_mock.assert_called_once_with("req-1", consistent=True)
    get_provider_mock.assert_called_once_with("tencent")
    assert captured["args"] == ("user@example.com", "900000001004", "ReadOnly")
    assert captured["kwargs"] == {
        "provider_principal_id": "pid-1",
        "provider_permission_id": "perm-1",
    }
    assert result == {"ok": True, "result": {"status": "success", "operation_id": "op-9"}}


def test_create_fails_closed_when_the_tombstone_read_itself_raises():
    """An unreadable tombstone table must never be treated as "no tombstone
    exists" on the path that mints access -- see the module docstring's
    fail-closed note. The provider must never be called in this case."""
    with (
        patch("src.app_grant_worker.get_access_request", return_value=_processing_request()),
        patch("src.app_grant_worker.is_grant_tombstoned", side_effect=RuntimeError("table unreachable")),
        patch("src.app_grant_worker.get_provider") as get_provider_mock,
    ):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}, None
        )

    assert result == {"ok": False, "error_code": "internal_error"}
    get_provider_mock.assert_not_called()


@pytest.mark.parametrize(
    "principal_id,permission_id",
    [("pid-1", None), (None, "perm-1"), (None, None), ("", "perm-1"), ("pid-1", "")],
)
def test_a_partial_snapshot_is_dropped_entirely(principal_id, permission_id):
    """Matches both core twins: a half-stale pair of identifiers is worse than
    none, because the provider would act on it instead of resolving the
    principal itself."""
    request = SimpleNamespace(provider_principal_id=principal_id, provider_permission_id=permission_id)

    assert app_grant_worker._snapshot_kwargs(request) == {}


def test_a_complete_snapshot_is_passed_through():
    request = SimpleNamespace(provider_principal_id="pid-1", provider_permission_id="perm-1")

    assert app_grant_worker._snapshot_kwargs(request) == {
        "provider_principal_id": "pid-1",
        "provider_permission_id": "perm-1",
    }


def test_create_reports_provider_error_without_leaking_exception_text():
    def _boom(*args, **kwargs):
        raise RuntimeError("secret-bearing AWS text")

    with (
        patch("src.app_grant_worker.get_access_request", return_value=_processing_request()),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch("src.app_grant_worker.get_provider", return_value=SimpleNamespace(assign_role=_boom)),
    ):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_create", "request_id": "req-1", "attempt_id": "att-1"}, None
        )

    assert result == {"ok": False, "error_code": "provider_error"}
    assert "secret-bearing" not in repr(result)


def _pending_request(**overrides):
    return _processing_request(
        status="grant_pending",
        provider_operation_id="op-9",
        **overrides,
    )


def test_check_refuses_when_the_operation_id_does_not_match():
    with patch("src.app_grant_worker.get_access_request", return_value=_pending_request()):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_check", "request_id": "req-1", "operation_id": "op-OTHER"}, None
        )

    assert result == {"ok": False, "error_code": "stale"}


def test_check_returns_the_raw_provider_status_dict():
    provider = SimpleNamespace(check_role_assignment=lambda op: {"status": "success", "success": True})
    with (
        patch("src.app_grant_worker.get_access_request", return_value=_pending_request()),
        patch("src.app_grant_worker.get_provider", return_value=provider),
    ):
        result = app_grant_worker.lambda_handler(
            {"action": "grant_check", "request_id": "req-1", "operation_id": "op-9"}, None
        )

    assert result == {"ok": True, "result": {"status": "success", "success": True}}


def test_verify_returns_the_raw_provider_verified_dict():
    captured = {}

    def _verify(**kwargs):
        captured.update(kwargs)
        return {"verified": True}

    with (
        patch("src.app_grant_worker.get_access_request", return_value=_pending_request()),
        patch(
            "src.app_grant_worker.get_provider",
            return_value=SimpleNamespace(verify_role_assignment=_verify),
        ),
    ):
        result = app_grant_worker.lambda_handler({"action": "grant_verify", "request_id": "req-1"}, None)

    assert result == {"ok": True, "result": {"verified": True}}
    assert captured == {
        "account_id": "900000001004",
        "provider_principal_id": "pid-1",
        "provider_permission_id": "perm-1",
    }


def test_verify_reports_unsupported_when_the_provider_has_no_verify_method():
    with (
        patch("src.app_grant_worker.get_access_request", return_value=_pending_request()),
        patch("src.app_grant_worker.get_provider", return_value=SimpleNamespace()),
    ):
        result = app_grant_worker.lambda_handler({"action": "grant_verify", "request_id": "req-1"}, None)

    assert result == {"ok": False, "error_code": "unsupported"}
