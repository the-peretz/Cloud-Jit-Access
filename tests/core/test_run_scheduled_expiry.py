"""run_scheduled_expiry is the scheduled-expiry path, extracted so the sweep can re-drive it."""

from unittest.mock import MagicMock, patch

import pytest

import src.app_revoke as revoke_module
from src.core.errors import Transient
from src.core.grant_coverage import Coverage
from tests.core._scheduled_revoke_support import EXPIRES_AT, FAILED, _assert_no_leak, _fire, _provider, _row


def _event():
    return {
        "request_id": "req-1",
        "account_id": "111111111111",
        "user_email": "user@acme.example",
        "role_name": "ReadOnly",
        "cloud_provider": "aws",
    }


def test_lambda_handler_delegates_with_origin_schedule():
    ctx = MagicMock()
    event = _event()
    with patch.object(revoke_module, "run_scheduled_expiry", return_value={"statusCode": 200}) as run:
        result = revoke_module.lambda_handler(event, ctx)
    run.assert_called_once_with(event, ctx, origin="schedule")
    assert result == {"statusCode": 200}


def test_unknown_origin_is_rejected():
    with pytest.raises(NotImplementedError):
        revoke_module.run_scheduled_expiry(_event(), MagicMock(), origin="bogus")


def _sweep(caplog, coverage, **kwargs):
    with patch("src.app_revoke.classify_coverage", return_value=coverage) as classify:
        result, expire, slack = _fire(caplog, origin="sweep", **kwargs)
    return result, expire, classify


def test_sweep_origin_unknown_coverage_makes_no_call_and_no_write(caplog):
    provider = _provider({"success": True})
    audit = MagicMock()
    with patch("src.app_revoke._queue_pool_row_retire") as pool:
        result, expire, _ = _sweep(caplog, Coverage("unknown", None), provider=provider, audit=audit)
    assert result == {"statusCode": 200, "body": "coverage_unknown"}
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    pool.assert_not_called()
    audit.assert_not_called()


def test_sweep_origin_covered_closes_without_provider_call(caplog):
    provider = _provider({"success": True})
    audit = MagicMock()
    result, expire, classify = _sweep(caplog, Coverage("covered", _row()), provider=provider, audit=audit)
    assert result == {"statusCode": 200, "body": "covered"}
    provider.revoke_role.assert_not_called()
    expire.assert_called_once()
    assert classify.call_args.kwargs["expires_at"] == EXPIRES_AT
    assert audit.call_args.kwargs["details"]["provider_revoke"] == "skipped_covered"


def test_sweep_redrive_never_schedules_a_retry(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::123:role/scheduler")
    notify = MagicMock(return_value=True)
    schedule = MagicMock()
    with patch("src.app_revoke.create_one_shot_schedule", schedule):
        result, expire, _ = _sweep(
            caplog,
            Coverage("uncovered", None),
            provider=_provider({"success": False, "error_code": "temporary"}),
            notify=notify,
        )
    assert result == FAILED
    schedule.assert_not_called()
    notify.assert_not_called()
    expire.assert_not_called()
    assert "cloud_access.revoke.sweep_redrive_failed" in caplog.text
    assert "cloud_access.revoke.expiry_delete_failed" not in caplog.text
    _assert_no_leak(caplog.text)


def test_sweep_origin_coverage_exception_fails_closed(caplog):
    provider = _provider({"success": True})
    with (
        patch("src.app_revoke.work_hook.queue_enabled", return_value=True),
        patch(
            "src.app_revoke.sandbox_gate.is_sandbox_pool_account",
            side_effect=Transient("down", reason_code="sandbox_gate_unavailable"),
        ),
        patch("src.app_revoke._record_unreadable_pool_check"),
    ):
        result, expire, _ = _sweep(caplog, Coverage("uncovered", None), provider=provider)
    assert result == FAILED
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()


def test_sweep_origin_classify_raising_fails_closed(caplog):
    provider = _provider({"success": True})
    with patch("src.app_revoke.classify_coverage", side_effect=RuntimeError("boom")):
        result, expire, _ = _fire(caplog, origin="sweep", provider=provider)
    assert result == FAILED
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()


def test_sweep_origin_audits_trigger_sweep_expiry(caplog):
    audit = MagicMock()
    result, expire, _ = _sweep(caplog, Coverage("uncovered", None), provider=_provider({"success": True}), audit=audit)
    assert result["statusCode"] == 200
    expire.assert_called_once()
    assert audit.call_args.kwargs["details"]["trigger"] == "sweep_expiry"


def test_sweep_origin_pool_row_is_queued_not_deleted_inline(caplog):
    provider = _provider({"success": True})
    with (
        patch("src.app_revoke.work_hook.queue_enabled", return_value=True),
        patch("src.app_revoke.sandbox_gate.is_sandbox_pool_account", return_value=True),
        patch("src.app_revoke.work_hook.enqueue_retire_request", return_value=True) as enqueue,
    ):
        result, expire, _ = _sweep(caplog, Coverage("uncovered", None), provider=provider)
    assert result == {"statusCode": 200, "body": "revoke_queued"}
    enqueue.assert_called_once()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()


def test_schedule_origin_unknown_coverage_still_deletes(caplog):
    provider = _provider({"success": True})
    with patch("src.app_revoke.find_covering_grant", side_effect=RuntimeError("unreadable")):
        result, expire, _ = _fire(caplog, provider=provider)
    assert result["statusCode"] == 200
    provider.revoke_role.assert_called_once()
    expire.assert_called_once()
