import dataclasses
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.services.dynamo import ExpiryAttempt
from tests.core._scheduled_revoke_support import _event, _fire, _provider, _row

LIVE_CONTEXT = SimpleNamespace(
    invoked_function_arn="arn:aws:lambda:us-east-1:900000000007:function:cloud-access-bot-revoke:live"
)
SCHEDULER_ROLE = "arn:aws:iam::123:role/scheduler"
RID = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
KEY = "aws_deletion_request_id"
PENDING = {"success": False, "error": None, "error_code": "DeletionPending", "operation_id": RID}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv("FLAG_REVOKE_AWS_CONFIRM_DELETION", "true")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)


def _run(
    caplog,
    *,
    attempt,
    event_extra=None,
    poll=None,
    provider_result=None,
    audit=None,
    cloud="aws",
    verify=None,
):
    provider = _provider(provider_result if provider_result is not None else {"success": True, "error": None})
    if isinstance(verify, Exception):
        provider.verify_role_assignment.side_effect = verify
    else:
        provider.verify_role_assignment.return_value = verify if verify is not None else {"verified": False}
    if isinstance(poll, Exception):
        provider.poll_assignment_deletion.side_effect = poll
    else:
        provider.poll_assignment_deletion.return_value = poll
    event = {**_event(), **(event_extra or {})}
    row = _row()
    if cloud != "aws":
        event["cloud_provider"] = cloud
        row = dataclasses.replace(row, cloud_provider=cloud)
    if attempt is not None:
        event["attempt"] = attempt
    schedule = MagicMock()
    notify = MagicMock(return_value=True)
    patches = [
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ]
    if attempt is not None:
        patches.append(patch("src.app_revoke.claim_expiry_attempt", return_value=ExpiryAttempt("claimed", attempt)))
    for p in patches:
        p.start()
    try:
        result, expire, _ = _fire(
            caplog, provider=provider, event=event, row=row, notify=notify, context=LIVE_CONTEXT, audit=audit
        )
    finally:
        for p in patches:
            p.stop()
    return result, provider, schedule, notify, expire


def test_pending_result_puts_request_id_in_next_retry_payload(caplog):
    result, _, schedule, _, _ = _run(caplog, attempt=None, provider_result=PENDING)
    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    assert schedule.call_args.kwargs["payload"] == {**_event(), "attempt": 1, KEY: RID}


def test_non_pending_failure_payload_is_unchanged(caplog):
    _, _, schedule, _, _ = _run(
        caplog, attempt=None, provider_result={"success": False, "error_code": "ConflictException"}
    )
    assert schedule.call_args.kwargs["payload"] == {**_event(), "attempt": 1}


def test_retry_with_succeeded_recheck_expires_without_delete(caplog):
    audit = MagicMock()
    result, provider, _, _, expire = _run(caplog, attempt=1, event_extra={KEY: RID}, poll="SUCCEEDED", audit=audit)
    provider.poll_assignment_deletion.assert_called_once_with(RID, timeout_seconds=0)
    provider.revoke_role.assert_not_called()
    expire.assert_called_once()
    assert result == {"statusCode": 200, "body": "ok"}
    assert audit.call_args.kwargs["details"]["provider_revoke"] == "deletion_confirmed"


def test_retry_with_in_progress_recheck_reschedules_same_id_without_delete(caplog):
    result, provider, schedule, _, _ = _run(caplog, attempt=1, event_extra={KEY: RID}, poll="IN_PROGRESS")
    provider.revoke_role.assert_not_called()
    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    assert schedule.call_args.kwargs["delay_seconds"] == 600
    assert schedule.call_args.kwargs["payload"][KEY] == RID


def test_attempt_3_in_progress_recheck_alerts_retries_exhausted(caplog):
    result, provider, schedule, notify, _ = _run(caplog, attempt=3, event_extra={KEY: RID}, poll="IN_PROGRESS")
    provider.revoke_role.assert_not_called()
    schedule.assert_not_called()
    notify.assert_called_once()
    assert "after 3 automatic retries" in notify.call_args.kwargs["detail"]


def test_retry_with_failed_recheck_deletes_again(caplog):
    _, provider, _, _, _ = _run(caplog, attempt=1, event_extra={KEY: RID}, poll="FAILED")
    provider.revoke_role.assert_called_once()


def test_recheck_error_falls_back_to_delete(caplog):
    _, provider, _, _, _ = _run(caplog, attempt=1, event_extra={KEY: RID}, poll=RuntimeError("boom"))
    provider.revoke_role.assert_called_once()
    assert "expiry_retry.deletion_recheck_failed exception_class=RuntimeError" in caplog.text


def test_flag_off_ignores_deletion_request_id(caplog, monkeypatch):
    monkeypatch.delenv("FLAG_REVOKE_AWS_CONFIRM_DELETION")
    _, provider, _, _, _ = _run(caplog, attempt=1, event_extra={KEY: RID}, poll="SUCCEEDED")
    provider.poll_assignment_deletion.assert_not_called()
    provider.revoke_role.assert_called_once()


@pytest.mark.parametrize("bad", ["not-a-uuid", RID.upper(), 123, None])
def test_malformed_deletion_request_id_is_ignored(caplog, bad):
    _, provider, _, _, _ = _run(caplog, attempt=1, event_extra={KEY: bad}, poll="SUCCEEDED")
    provider.poll_assignment_deletion.assert_not_called()
    provider.revoke_role.assert_called_once()


def test_non_aws_provider_never_rechecks(caplog):
    _, provider, _, _, _ = _run(caplog, attempt=1, event_extra={KEY: RID}, poll="SUCCEEDED", cloud="tencent")
    provider.poll_assignment_deletion.assert_not_called()


def test_first_fire_without_attempt_never_rechecks(caplog):
    _, provider, _, _, _ = _run(caplog, attempt=None, event_extra={KEY: RID}, poll="SUCCEEDED")
    provider.poll_assignment_deletion.assert_not_called()


@pytest.mark.parametrize("cloud", ["aws", "aws-gov"])
def test_succeeded_recheck_with_assignment_present_deletes_instead_of_closing(caplog, cloud):
    audit = MagicMock()
    result, provider, _, _, _ = _run(
        caplog, attempt=1, event_extra={KEY: RID}, poll="SUCCEEDED", verify={"verified": True}, audit=audit, cloud=cloud
    )
    provider.revoke_role.assert_called_once()
    assert audit.call_args.kwargs["details"].get("provider_revoke") != "deletion_confirmed"


@pytest.mark.parametrize("cloud", ["aws", "aws-gov"])
@pytest.mark.parametrize("verify", [{"verified": None}, RuntimeError("boom")])
def test_succeeded_recheck_with_unreadable_verify_deletes(caplog, cloud, verify):
    _, provider, _, _, _ = _run(caplog, attempt=1, event_extra={KEY: RID}, poll="SUCCEEDED", verify=verify, cloud=cloud)
    provider.revoke_role.assert_called_once()


@pytest.mark.parametrize("cloud", ["aws", "aws-gov"])
def test_succeeded_recheck_verified_absent_closes_without_delete(caplog, cloud):
    audit = MagicMock()
    result, provider, _, _, _ = _run(
        caplog,
        attempt=1,
        event_extra={KEY: RID},
        poll="SUCCEEDED",
        verify={"verified": False},
        audit=audit,
        cloud=cloud,
    )
    provider.revoke_role.assert_not_called()
    assert result == {"statusCode": 200, "body": "ok"}
    assert audit.call_args.kwargs["details"]["provider_revoke"] == "deletion_confirmed"
    assert provider.verify_role_assignment.call_args.kwargs["account_id"] == _event()["account_id"]
