from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_catalog import UnknownProvider
from tests.core._scheduled_revoke_support import (
    ACCOUNT,
    EMAIL,
    FAILED,
    REQUEST_ID,
    _event,
    _fire,
    _provider,
    _row,
)


def _snapshot_event():
    event = _event()
    event.update(provider_principal_id="principal-46", provider_permission_id="permission-46")
    return event


def _snapshot_row():
    row = _row()
    row.provider_principal_id = "principal-46"
    row.provider_permission_id = "permission-46"
    return row


def _enable(monkeypatch, enabled=True):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_VERIFY_CLOSE", "true")
    monkeypatch.setattr(
        "src.services.grant_reconciliation.get_config_value",
        lambda _key: enabled,
    )


def test_flag_off_never_calls_verify_and_alerts_as_today(monkeypatch, caplog):
    monkeypatch.delenv("FLAG_REVOKE_EXPIRY_VERIFY_CLOSE", raising=False)
    monkeypatch.setattr("src.services.grant_reconciliation.get_config_value", lambda _key: True)
    provider = _provider({"success": False, "error_code": "ConflictException"})

    result, expire, _ = _fire(caplog, provider=provider)

    assert result == FAILED
    provider.verify_role_assignment.assert_not_called()
    expire.assert_not_called()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text


def test_aws_conflict_then_verified_absent_expires_and_audits(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.return_value = {"verified": False}
    audit = MagicMock()

    result, expire, _ = _fire(caplog, provider=provider, audit=audit, event=_snapshot_event(), row=_snapshot_row())

    assert result == {"statusCode": 200, "body": "ok"}
    provider.verify_role_assignment.assert_called_once()
    expire.assert_called_once()
    details = audit.call_args.kwargs["details"]
    assert details["provider_revoke"] == "verified_absent"
    assert "cloud_access.revoke.expiry_delete_failed" not in caplog.text


@pytest.mark.parametrize("verified", [True, None])
def test_conflict_with_verify_true_or_none_alerts_and_keeps_row(monkeypatch, caplog, verified):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.return_value = {"verified": verified}

    result, expire, _ = _fire(caplog, provider=provider, event=_snapshot_event(), row=_snapshot_row())

    assert result == FAILED
    expire.assert_not_called()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text


def test_a_raising_delete_then_verified_absent_expires(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider(raises=RuntimeError("provider exception"))
    provider.verify_role_assignment.return_value = {"verified": False}

    result, expire, _ = _fire(caplog, provider=provider, event=_snapshot_event(), row=_snapshot_row())

    assert result == {"statusCode": 200, "body": "ok"}
    expire.assert_called_once()


def test_verify_raising_alerts(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.side_effect = RuntimeError("verification failed")

    result, expire, _ = _fire(caplog, provider=provider)

    assert result == FAILED
    expire.assert_not_called()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text


def test_killed_flag_behaves_as_off(monkeypatch, caplog):
    from src.core import flags, kill_switches

    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_VERIFY_CLOSE", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == "revoke.expiry_verify_close")
    monkeypatch.setattr("src.services.grant_reconciliation.get_config_value", lambda _key: True)
    kill_switches.reset_cache()
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.return_value = {"verified": False}

    try:
        result, expire, _ = _fire(caplog, provider=provider, event=_snapshot_event(), row=_snapshot_row())
    finally:
        kill_switches.reset_cache()

    assert result == FAILED
    provider.verify_role_assignment.assert_not_called()
    expire.assert_not_called()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text


def test_verification_disabled_in_config_never_calls_verify(monkeypatch, caplog):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_VERIFY_CLOSE", "true")
    monkeypatch.setattr("src.services.grant_reconciliation.get_config_value", lambda _key: False)
    provider = _provider({"success": False, "error_code": "ConflictException"})

    result, _, _ = _fire(caplog, provider=provider)

    assert result == FAILED
    provider.verify_role_assignment.assert_not_called()


def test_incomplete_snapshot_never_calls_verify(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    event = _event()
    event.pop("provider_principal_id", None)
    row = _row()
    row.provider_principal_id = None
    row.provider_permission_id = None

    result, _, _ = _fire(caplog, provider=provider, event=event, row=row)

    assert result == FAILED
    provider.verify_role_assignment.assert_not_called()


@pytest.mark.parametrize("provider_name", ["tencent", "alicloud"])
def test_non_aws_failures_never_resolve_here(monkeypatch, caplog, provider_name):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "FailedOperation.ZoneIdNotExist"})
    event = _event()
    event["cloud_provider"] = provider_name

    result, expire, _ = _fire(caplog, provider=provider, event=event)

    assert result == FAILED
    expire.assert_not_called()
    provider.verify_role_assignment.assert_not_called()


def test_an_unresolvable_provider_calls_nothing_and_alerts(monkeypatch, caplog):
    _enable(monkeypatch)
    get_config = MagicMock(return_value=True)
    monkeypatch.setattr("src.services.grant_reconciliation.get_config_value", get_config)

    result, expire, _ = _fire(caplog, get_provider_raises=UnknownProvider("aws"))

    assert result == FAILED
    expire.assert_not_called()
    get_config.assert_not_called()


def test_a_covered_row_never_calls_verify(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    covering = MagicMock(request_id="req-later")
    with patch("src.app_revoke.find_covering_grant", return_value=covering):
        result, _, _ = _fire(caplog, provider=provider)

    assert result == {"statusCode": 200, "body": "covered"}
    provider.verify_role_assignment.assert_not_called()


def test_resolution_log_line_has_no_email_or_request_id(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.return_value = {"verified": False}

    _fire(caplog, provider=provider, event=_snapshot_event(), row=_snapshot_row())

    line = next(record.getMessage() for record in caplog.records if "expiry_delete_resolved" in record.getMessage())
    assert EMAIL not in line
    assert REQUEST_ID not in line
    assert f"account_id={ACCOUNT}" in line
    assert "reason=verified_absent" in line
    assert "error_code=ConflictException" in line


def test_verify_helper_logs_only_safe_exception_metadata(monkeypatch, caplog):
    _enable(monkeypatch)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.side_effect = RuntimeError("secret-payload")

    result, _, _ = _fire(caplog, provider=provider, event=_snapshot_event(), row=_snapshot_row())

    assert result == FAILED
    line = next(record.getMessage() for record in caplog.records if "expiry_verify_unavailable" in record.getMessage())
    assert f"provider=aws account_id={ACCOUNT}" in line
    assert "exception_class=RuntimeError" in line
    assert "error_code=ConflictException" in line
    assert "secret-payload" not in line
