from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.services.dynamo import ExpiryAttempt
from tests.core._scheduled_revoke_support import FAILED, _event, _fire, _provider, _row

LIVE_CONTEXT = SimpleNamespace(
    invoked_function_arn="arn:aws:lambda:us-east-1:900000001001:function:cloud-access-bot-revoke:live"
)
SCHEDULER_ROLE = "arn:aws:iam::123:role/scheduler"


def test_flag_off_declined_delete_alerts_and_schedules_nothing(caplog, monkeypatch):
    monkeypatch.delenv("FLAG_REVOKE_EXPIRY_RETRY", raising=False)
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    provider = _provider({"success": False, "error_code": "temporary"})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with patch("src.app_revoke.create_one_shot_schedule", schedule):
        result, _, _ = _fire(caplog, provider=provider, notify=notify, context=LIVE_CONTEXT)

    assert result == FAILED
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "expiry_delete_retry_scheduled" not in caplog.text
    assert not any("expiry_retry." in record.getMessage() for record in caplog.records)
    assert "nothing will retry it" in notify.call_args.kwargs["detail"]


def test_first_failure_schedules_attempt_1_at_plus_120s_on_live(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "temporary"}),
            context=LIVE_CONTEXT,
        )

    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    schedule.assert_called_once()
    kwargs = schedule.call_args.kwargs
    assert kwargs["name"] == "expiry-retry-req-secret-46-a1"
    assert kwargs["delay_seconds"] == 120
    assert kwargs["target_arn"].endswith(":live")
    assert kwargs["scheduler_role_arn"] == SCHEDULER_ROLE
    assert kwargs["payload"] == {**_event(), "attempt": 1}
    assert kwargs["caller"] == "expiry_retry"
    assert "attempt=1" in caplog.text


@pytest.mark.parametrize("missing_field", ["schedule_name", "expires_at", "both"])
def test_legacy_event_without_fence_alerts_and_never_retries(caplog, monkeypatch, missing_field):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    event = _event()
    if missing_field in {"schedule_name", "both"}:
        event.pop("schedule_name")
    if missing_field in {"expires_at", "both"}:
        event.pop("expires_at")
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "temporary"}),
            notify=notify,
            context=LIVE_CONTEXT,
            event=event,
        )

    assert result == FAILED
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "expiry_retry.not_scheduled reason=legacy_event" in caplog.text


@pytest.mark.parametrize(("attempt", "delay"), [(1, 600), (2, 3600)])
def test_failed_retry_n_schedules_n_plus_1(caplog, monkeypatch, attempt, delay):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", attempt)) as claim,
        patch("src.app_revoke._covering_grant", return_value=None) as coverage,
        patch("src.app_revoke.transient_identical_sibling", return_value=None) as sibling,
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "temporary"}),
            context=LIVE_CONTEXT,
            event={**_event(), "attempt": attempt},
        )

    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    claim.assert_called_once_with(
        "req-secret-46", schedule_name="revoke-req-secret-46", expires_at=_event()["expires_at"]
    )
    coverage.assert_called_once()
    sibling.assert_called_once()
    schedule.assert_called_once()
    assert schedule.call_args.kwargs["name"] == f"expiry-retry-req-secret-46-a{attempt + 1}"
    assert schedule.call_args.kwargs["delay_seconds"] == delay
    assert schedule.call_args.kwargs["payload"]["attempt"] == attempt + 1


def test_failed_attempt_3_alerts_with_retries_exhausted(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 3)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "temporary"}),
            notify=notify,
            context=LIVE_CONTEXT,
            event={**_event(), "attempt": 3},
        )

    assert result == FAILED
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert "after 3 automatic retries" in notify.call_args.kwargs["detail"]


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:lambda:us-east-1:123:function:cloud-access-bot-revoke",
        "arn:aws:lambda:us-east-1:123:function:cloud-access-bot-revoke:$LATEST",
    ],
    ids=["unqualified", "latest"],
)
def test_unqualified_invoke_arn_alerts_instead_of_retrying(caplog, monkeypatch, arn):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "temporary"}),
            notify=notify,
            context=SimpleNamespace(invoked_function_arn=arn),
        )

    assert result == FAILED
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "expiry_retry.not_scheduled reason=unqualified_target" in caplog.text


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("scheduler_name", "revoke-new-generation"),
        ("expires_at", "2026-10-08T09:00:00+00:00"),
        ("status", "expired"),
        ("status", "revoked"),
    ],
)
def test_retry_with_stale_fence_deletes_nothing(monkeypatch, field, value):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    row = _row()
    setattr(row, field, value)
    provider = _provider({"success": True})
    claim = MagicMock(return_value=ExpiryAttempt("claimed", 1))
    coverage = MagicMock(return_value=None)

    with (
        patch("src.app_revoke.claim_expiry_attempt", claim),
        patch("src.app_revoke._covering_grant", coverage),
    ):
        result, expire, _ = _fire(
            MagicMock(),
            provider=provider,
            row=row,
            event={**_event(), "attempt": 1},
        )

    assert result == {"statusCode": 200, "body": "stale"}
    claim.assert_not_called()
    coverage.assert_not_called()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()


def test_retry_with_stale_claim_deletes_nothing_and_returns_stale(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    claim = MagicMock(return_value=ExpiryAttempt("stale", None))

    with patch("src.app_revoke.claim_expiry_attempt", claim):
        result, expire, _ = _fire(
            MagicMock(),
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 1},
        )

    assert result == {"statusCode": 200, "body": "stale"}
    claim.assert_called_once()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    notify.assert_not_called()


def test_retry_with_exhausted_claim_alerts_without_provider_delete(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    claim = MagicMock(return_value=ExpiryAttempt("exhausted", 3))

    with patch("src.app_revoke.claim_expiry_attempt", claim):
        result, expire, _ = _fire(
            MagicMock(),
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 1},
        )

    assert result == FAILED
    claim.assert_called_once()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    notify.assert_called_once()
    assert "after 3 automatic retries" in notify.call_args.kwargs["detail"]


def test_retry_with_a_new_covering_grant_closes_without_delete(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    covering = SimpleNamespace(request_id="req-new-cover")
    audit = MagicMock()
    sibling = MagicMock(return_value=None)

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 1)),
        patch("src.app_revoke._covering_grant", return_value=covering) as coverage,
        patch("src.app_revoke.transient_identical_sibling", sibling),
    ):
        result, expire, _ = _fire(
            MagicMock(),
            provider=provider,
            event={**_event(), "attempt": 1},
            audit=audit,
        )

    assert result == {"statusCode": 200, "body": "covered"}
    coverage.assert_called_once()
    sibling.assert_not_called()
    provider.revoke_role.assert_not_called()
    expire.assert_called_once_with(
        "req-secret-46", schedule_name="revoke-req-secret-46", expires_at=_event()["expires_at"]
    )
    assert audit.call_args.kwargs["details"]["provider_revoke"] == "skipped_covered"


@pytest.mark.parametrize("attempt", [1, 2, 3])
def test_retry_checks_coverage_before_sibling_probe_and_delete(monkeypatch, attempt):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    order = []
    provider = _provider()
    provider.revoke_role.side_effect = lambda *args, **kwargs: order.append("delete") or {"success": False}
    coverage = MagicMock(side_effect=lambda *args, **kwargs: order.append("coverage") or None)
    sibling = MagicMock(side_effect=lambda *args: order.append("sibling") or None)

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", attempt)),
        patch("src.app_revoke._covering_grant", coverage),
        patch("src.app_revoke.transient_identical_sibling", sibling),
        patch("src.app_revoke.create_one_shot_schedule"),
    ):
        _fire(MagicMock(), provider=provider, event={**_event(), "attempt": attempt}, context=LIVE_CONTEXT)

    assert order == ["coverage", "sibling", "delete"]


def test_retry_skips_delete_while_a_newer_processing_sibling_is_live(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    provider = _provider({"success": True})
    sibling = SimpleNamespace(status="processing")
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 1)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=sibling),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            event={**_event(), "attempt": 1},
            context=LIVE_CONTEXT,
        )

    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_called_once()
    assert schedule.call_args.kwargs["payload"]["attempt"] == 2


def test_retry_probe_error_skips_delete_and_alerts(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    provider = _provider({"success": True})
    schedule = MagicMock()
    notify = MagicMock(return_value=True)

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 1)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", side_effect=RuntimeError("private detail")),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 1},
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text


def test_retry_coverage_probe_error_alerts_without_delete(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    claim = MagicMock(return_value=ExpiryAttempt("claimed", 1))
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", claim),
        patch("src.app_revoke.find_covering_grant", side_effect=RuntimeError("private coverage payload")),
        patch("src.app_revoke.transient_identical_sibling", return_value=None) as sibling,
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 1},
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    claim.assert_called_once()
    sibling.assert_not_called()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert "expiry_retry.coverage_probe_failed exception_class=RuntimeError" in caplog.text
    assert "private coverage payload" not in caplog.text


def test_retry_pre_read_error_alerts_without_consuming_attempt(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    claim = MagicMock()
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", claim),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 1},
            context=LIVE_CONTEXT,
            get_access_request_side_effect=RuntimeError("private read payload"),
        )

    assert result == FAILED
    claim.assert_not_called()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert "body': 'stale'" not in repr(result)
    assert "private read payload" not in caplog.text


def test_retry_claim_error_alerts_without_delete_or_consuming_attempt(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    claim = MagicMock(side_effect=RuntimeError("private claim payload"))
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", claim),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 1},
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    claim.assert_called_once_with(
        "req-secret-46", schedule_name="revoke-req-secret-46", expires_at=_event()["expires_at"]
    )
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert notify.call_args.kwargs["reason"] == "scheduled_expiry_revoke_failed"
    assert "exception_class=RuntimeError" in caplog.text
    assert "private claim payload" not in caplog.text


def test_attempt_3_sibling_block_alerts_without_scheduling(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 3)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=SimpleNamespace(status="processing")),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": 3},
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert "after 3 automatic retries" in notify.call_args.kwargs["detail"]


@pytest.mark.parametrize("attempt", [0, 4, "1", True])
def test_invalid_retry_attempt_alerts_without_delete_or_claim(caplog, monkeypatch, attempt):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    claim = MagicMock()

    with patch("src.app_revoke.claim_expiry_attempt", claim):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            event={**_event(), "attempt": attempt},
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    claim.assert_not_called()
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    notify.assert_called_once()


def test_retry_conflict_verifies_assignment_before_rescheduling(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_VERIFY_CLOSE", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    monkeypatch.setattr("src.services.grant_reconciliation.get_config_value", lambda _key: True)
    provider = _provider({"success": False, "error_code": "ConflictException"})
    provider.verify_role_assignment.return_value = {"verified": True}
    row = _row()
    row.provider_principal_id = "principal-46"
    row.provider_permission_id = "permission-46"
    event = {**_event(), "provider_principal_id": "principal-46", "provider_permission_id": "permission-46"}
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 1)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            event={**event, "attempt": 1},
            row=row,
            context=LIVE_CONTEXT,
        )

    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    provider.verify_role_assignment.assert_called_once_with(
        account_id=_event()["account_id"],
        provider_principal_id="principal-46",
        provider_permission_id="permission-46",
    )
    expire.assert_not_called()
    schedule.assert_called_once()
    assert schedule.call_args.kwargs["payload"]["attempt"] == 2
    assert "reason=verified_absent" not in caplog.text


def test_retry_on_a_grant_pending_row_deletes_and_alerts_on_failure(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    row = _row()
    row.status = "grant_pending"
    provider = _provider({"success": False, "error_code": "temporary"})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 3)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            MagicMock(),
            provider=provider,
            notify=notify,
            row=row,
            event={**_event(), "attempt": 3},
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()
    notify.assert_called_once()
    expire.assert_not_called()


def test_retry_success_expires_the_row_once(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    provider = _provider({"success": True})

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 1)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
    ):
        result, expire, _ = _fire(MagicMock(), provider=provider, event={**_event(), "attempt": 1})

    assert result == {"statusCode": 200, "body": "ok"}
    provider.revoke_role.assert_called_once()
    expire.assert_called_once_with(
        "req-secret-46", schedule_name="revoke-req-secret-46", expires_at=_event()["expires_at"]
    )


def test_schedule_name_is_52_chars_for_a_uuid4_request_id():
    from src.app_revoke import expiry_retry_schedule_name

    assert len(expiry_retry_schedule_name("12345678-1234-4234-9234-123456789012", 1)) == 52


@pytest.mark.parametrize("request_id", ["x" * 60, "bad id/with space"])
def test_schedule_name_rejects_long_or_bad_names(request_id):
    from src.app_revoke import expiry_retry_schedule_name

    with pytest.raises(ValueError):
        expiry_retry_schedule_name(request_id, 1)


def test_scheduling_failure_alerts_and_logs_safe_exception_metadata(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    notify = MagicMock(return_value=True)

    class ScheduleError(RuntimeError):
        response = {"Error": {"Code": "AccessDeniedException", "Message": "private scheduler detail"}}

    schedule = MagicMock(side_effect=ScheduleError("private scheduler detail"))

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "temporary"}),
            notify=notify,
            context=LIVE_CONTEXT,
        )

    assert result == FAILED
    schedule.assert_called_once()
    notify.assert_called_once()
    assert "expiry_retry.schedule_failed exception_class=ScheduleError error_code=AccessDeniedException" in caplog.text
    assert "private scheduler detail" not in caplog.text


def test_retry_event_with_flag_off_deletes_nothing_and_alerts(monkeypatch):
    monkeypatch.delenv("FLAG_REVOKE_EXPIRY_RETRY", raising=False)
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with patch("src.app_revoke.create_one_shot_schedule", schedule):
        result, expire, _ = _fire(
            MagicMock(),
            provider=provider,
            notify=notify,
            row=_row(),
            event={**_event(), "attempt": 1},
        )

    assert result == FAILED
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()


def test_retry_event_with_flag_killed_deletes_nothing_and_alerts(monkeypatch):
    from src.core import flags, kill_switches

    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == "revoke.expiry_retry")
    kill_switches.reset_cache()
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()
    claim = MagicMock(return_value=ExpiryAttempt("claimed", 1))

    try:
        with (
            patch("src.app_revoke.claim_expiry_attempt", claim),
            patch("src.app_revoke.create_one_shot_schedule", schedule),
        ):
            result, expire, _ = _fire(
                MagicMock(),
                provider=provider,
                notify=notify,
                row=_row(),
                event={**_event(), "attempt": 1},
            )
    finally:
        kill_switches.reset_cache()

    assert result == FAILED
    provider.revoke_role.assert_not_called()
    expire.assert_not_called()
    claim.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()


def test_exhausted_dm_says_three_retries_and_flag_off_dm_is_unchanged(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    exhausted_notify = MagicMock(return_value=True)
    schedule = MagicMock()
    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 3)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        _fire(
            MagicMock(),
            provider=_provider({"success": False, "error_code": "temporary"}),
            notify=exhausted_notify,
            context=LIVE_CONTEXT,
            event={**_event(), "attempt": 3},
        )
    schedule.assert_not_called()
    exhausted_detail = exhausted_notify.call_args.kwargs["detail"]
    assert "could not remove cloud access after 3 automatic retries" in exhausted_detail
    assert "nothing will retry it" not in exhausted_detail

    monkeypatch.delenv("FLAG_REVOKE_EXPIRY_RETRY", raising=False)
    legacy_notify = MagicMock(return_value=True)
    _fire(
        MagicMock(),
        provider=_provider({"success": False, "error_code": "temporary"}),
        notify=legacy_notify,
    )
    legacy_detail = legacy_notify.call_args.kwargs["detail"]
    assert (
        "could not remove cloud access; it may still be live past its approved expiry and nothing will retry it."
        in legacy_detail
    )
    assert "after 3 automatic retries" not in legacy_detail


def test_attempt_three_never_schedules_even_if_a_fourth_delay_is_configured(monkeypatch):
    from src import app_revoke

    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    monkeypatch.setattr(app_revoke, "EXPIRY_RETRY_DELAYS_SECONDS", (120, 600, 3600, 7200))
    schedule = MagicMock()

    with (
        patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", 3)),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        _fire(
            MagicMock(),
            provider=_provider({"success": False, "error_code": "temporary"}),
            event={**_event(), "attempt": 3},
            context=LIVE_CONTEXT,
        )

    schedule.assert_not_called()


# --- Follow-up from batch H final re-review: fence the first-fire retry after a failed delete. ---

_STALE_SHAPES = {
    "schedule_name_moved": ({"schedule_name": "revoke-older-schedule"}, None),
    "expires_at_moved": ({"expires_at": "2026-09-30T09:00:00+00:00"}, None),
    "row_gone": ({}, lambda *args, **kwargs: None),
    "row_unreadable": ({}, RuntimeError("dynamo throttled")),
}


@pytest.mark.parametrize("shape", list(_STALE_SHAPES))
@pytest.mark.parametrize(
    "failure",
    [{"result": {"success": False, "error_code": "temporary"}}, {"raises": RuntimeError("boom")}],
    ids=["declined", "raised"],
)
def test_a_stale_first_fire_whose_delete_fails_pages_instead_of_scheduling_a_silent_retry(
    caplog, monkeypatch, shape, failure
):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    event_overrides, read = _STALE_SHAPES[shape]
    provider = _provider(failure.get("result"), raises=failure.get("raises"))
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            context=LIVE_CONTEXT,
            event={**_event(), **event_overrides},
            get_access_request_side_effect=read,
        )

    assert result == FAILED
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()
    expire.assert_not_called()
    notify.assert_called_once()
    assert "nothing will retry it" in notify.call_args.kwargs["detail"]
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert "expiry_delete_retry_scheduled" not in caplog.text


@pytest.mark.parametrize("status", ["expired", "revoked"])
def test_a_first_fire_on_a_closed_row_whose_delete_fails_pages_instead_of_retrying(caplog, monkeypatch, status):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    row = _row()
    row.status = status
    provider = _provider({"success": False, "error_code": "temporary"})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(caplog, provider=provider, notify=notify, context=LIVE_CONTEXT, row=row)

    assert result == FAILED
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()
    expire.assert_not_called()
    notify.assert_called_once()
    assert "nothing will retry it" in notify.call_args.kwargs["detail"]
    assert row.request_id in repr(notify.call_args)
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert "expiry_delete_retry_scheduled" not in caplog.text


def test_a_stale_first_fire_whose_delete_succeeds_still_deletes_without_paging(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            context=LIVE_CONTEXT,
            event={**_event(), "schedule_name": "revoke-older-schedule"},
            # The real fenced write refuses a schedule the row no longer carries.
            expire_side_effect=lambda *args, **kwargs: False,
        )

    assert result == {"statusCode": 200, "body": "stale"}
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()
    notify.assert_not_called()


def test_a_stale_first_fire_with_a_pending_deletion_pages_instead_of_re_polling(caplog, monkeypatch):
    from src.services.providers.aws import DELETION_PENDING

    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    provider = _provider({"success": False, "error": None, "error_code": DELETION_PENDING, "operation_id": "op-1"})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()

    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            notify=notify,
            context=LIVE_CONTEXT,
            event={**_event(), "schedule_name": "revoke-older-schedule"},
        )

    assert result == FAILED
    schedule.assert_not_called()
    expire.assert_not_called()
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
    assert DELETION_PENDING in caplog.text
    assert "expiry_delete_retry_scheduled" not in caplog.text


def test_the_claim_condition_and_the_retry_fence_share_one_closed_status_set():
    from unittest.mock import MagicMock as _MM

    from src.services import dynamo

    table = _MM()
    with patch.object(dynamo, "_get_dynamodb") as get_db:
        get_db.return_value.Table.return_value = table
        table.update_item.return_value = {"Attributes": {"expiry_attempts": 1}}
        dynamo.claim_expiry_attempt("r1", schedule_name="s", expires_at="e")
    kwargs = table.update_item.call_args.kwargs
    values = kwargs["ExpressionAttributeValues"]
    placeholders = {k for k in values if k.startswith(":closed")}
    assert {values[k] for k in placeholders} == set(dynamo.EXPIRY_CLOSED_STATUSES)
    assert all(k in kwargs["ConditionExpression"] for k in placeholders)
