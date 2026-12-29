from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from src.core.provider_registry import get
from src.services.providers.aws import AWSProvider
from src.services.providers.errors import ProviderCredentialsMissing, ProviderOperationFailed

INSTANCE_ARN = "arn:aws:sso:::instance/ssoins-1"


def _status(value):
    return {"AccountAssignmentDeletionStatus": {"Status": value}}


@pytest.fixture(params=["aws", "aws-gov"])
def poller(request, monkeypatch):
    provider = AWSProvider(get(request.param))
    config = {f"{request.param.replace('-', '_')}_sso_instance_arn": INSTANCE_ARN}
    monkeypatch.setattr("src.services.providers.aws.get_config_value", lambda key: config.get(key))
    sso = MagicMock()
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: sso)
    return provider, sso.describe_account_assignment_deletion_status


def test_poll_returns_each_terminal_status(poller):
    provider, describe = poller
    sleeps = []
    describe.side_effect = [_status("IN_PROGRESS"), _status("SUCCEEDED")]
    assert provider.poll_assignment_deletion("r1", timeout_seconds=60, sleep=sleeps.append) == "SUCCEEDED"
    assert sleeps == [2]
    describe.side_effect = [_status("FAILED")]
    assert provider.poll_assignment_deletion("r2", timeout_seconds=60, sleep=sleeps.append) == "FAILED"


def test_poll_returns_in_progress_at_budget(poller):
    provider, describe = poller
    sleeps = []
    describe.return_value = _status("IN_PROGRESS")
    assert provider.poll_assignment_deletion("r", timeout_seconds=6, sleep=sleeps.append) == "IN_PROGRESS"
    assert sum(sleeps) >= 6


def test_poll_with_zero_budget_describes_once(poller):
    provider, describe = poller
    sleeps = []
    describe.return_value = _status("IN_PROGRESS")
    assert provider.poll_assignment_deletion("r", timeout_seconds=0, sleep=sleeps.append) == "IN_PROGRESS"
    assert describe.call_count == 1
    assert sleeps == []


def test_poll_stops_at_deadline_even_when_calls_are_slow(poller):
    provider, describe = poller
    now = [1000.0]
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += 40

    describe.return_value = _status("IN_PROGRESS")
    result = provider.poll_assignment_deletion(
        "r", timeout_seconds=600, sleep=sleep, deadline=now[0] + 12, clock=lambda: now[0]
    )
    assert result == "IN_PROGRESS"
    assert len(sleeps) <= 1


def test_poll_raises_operation_failed_with_code(poller):
    provider, describe = poller
    describe.side_effect = ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "x"}}, "op")
    with pytest.raises(ProviderOperationFailed) as excinfo:
        provider.poll_assignment_deletion("r", timeout_seconds=0, sleep=lambda s: None)
    assert excinfo.value.error_code == "ResourceNotFoundException"


# --- revoke_role confirmation (revoke.aws_confirm_deletion) ---

RID = "11111111-2222-3333-4444-555555555555"
FLAG_ENV = "FLAG_REVOKE_AWS_CONFIRM_DELETION"
UNCONFIRMED = "Provider revoke was not confirmed."


@pytest.fixture(params=["aws", "aws-gov"])
def revoker(request, monkeypatch):
    provider = AWSProvider(get(request.param))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: INSTANCE_ARN)
    sso = MagicMock()
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: sso)
    bounded = MagicMock()
    provider._test_bounded = bounded
    monkeypatch.setattr(provider, "_get_confirm_sso_admin_client", lambda: bounded)
    poll = MagicMock(return_value="SUCCEEDED")
    verify = MagicMock(return_value={"verified": True})
    monkeypatch.setattr(provider, "poll_assignment_deletion", poll)
    monkeypatch.setattr(provider, "verify_role_assignment", verify)
    monkeypatch.delenv(FLAG_ENV, raising=False)
    return provider, sso, poll, verify


def _delete_returns(sso, status, request_id=RID, reason=None):
    obj = {"Status": status}
    if request_id:
        obj["RequestId"] = request_id
    if reason:
        obj["FailureReason"] = reason
    sso.delete_account_assignment.return_value = {"AccountAssignmentDeletionStatus": obj}


def _revoke(provider):
    return provider.revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )


def test_flag_off_accepts_in_progress_as_today(revoker):
    provider, sso, poll, verify = revoker
    _delete_returns(sso, "IN_PROGRESS")
    assert _revoke(provider) == {"success": True, "error": None}
    poll.assert_not_called()
    verify.assert_not_called()


def test_flag_off_accepts_failed_as_today(revoker):
    provider, sso, poll, verify = revoker
    _delete_returns(sso, "FAILED")
    assert _revoke(provider) == {"success": True, "error": None}
    poll.assert_not_called()
    verify.assert_not_called()


def test_immediate_succeeded_is_success_without_describe(revoker, monkeypatch):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "SUCCEEDED")
    assert _revoke(provider) == {"success": True, "error": None}
    poll.assert_not_called()
    verify.assert_not_called()


def test_in_progress_then_succeeded_is_success(revoker, monkeypatch):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "IN_PROGRESS")
    poll.return_value = "SUCCEEDED"
    assert _revoke(provider) == {"success": True, "error": None}
    args, kwargs = poll.call_args
    assert args == (RID,)
    assert kwargs["timeout_seconds"] == 12.0
    assert isinstance(kwargs["deadline"], float)
    verify.assert_not_called()


def test_in_progress_at_budget_is_pending_with_operation_id(revoker, monkeypatch):
    provider, sso, poll, _ = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "IN_PROGRESS")
    poll.return_value = "IN_PROGRESS"
    assert _revoke(provider) == {
        "success": False,
        "error": UNCONFIRMED,
        "error_code": "DeletionPending",
        "operation_id": RID,
    }


@pytest.mark.parametrize("verified", [{"verified": True}, {"verified": None}])
@pytest.mark.parametrize("route", ["immediate", "polled"])
def test_failed_deletion_with_assignment_present_is_failure(revoker, monkeypatch, verified, route):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "FAILED" if route == "immediate" else "IN_PROGRESS")
    poll.return_value = "FAILED"
    verify.return_value = verified
    result = _revoke(provider)
    assert result == {"success": False, "error": UNCONFIRMED, "error_code": "DeletionFailed"}
    verify.assert_called_once_with(
        account_id="123", provider_principal_id="u", provider_permission_id="p", client=provider._test_bounded
    )


@pytest.mark.parametrize("route", ["immediate", "polled"])
def test_failed_deletion_with_verified_absent_assignment_is_success(revoker, monkeypatch, caplog, route):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "FAILED" if route == "immediate" else "IN_PROGRESS")
    poll.return_value = "FAILED"
    verify.return_value = {"verified": False}
    with caplog.at_level("INFO"):
        assert _revoke(provider) == {"success": True, "error": None}
    assert "cloud_access.aws.revoke_deletion_verified_absent" in caplog.text


def test_describe_error_is_unavailable_not_success(revoker, monkeypatch):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "IN_PROGRESS")
    poll.side_effect = ProviderOperationFailed(provider.entry.id, "wait", "ClientError", "AccessDeniedException")
    result = _revoke(provider)
    assert result == {"success": False, "error": UNCONFIRMED, "error_code": "DeletionStatusUnavailable"}
    verify.assert_not_called()


def test_poll_credentials_missing_is_unavailable(revoker, monkeypatch):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "IN_PROGRESS")
    poll.side_effect = ProviderCredentialsMissing(provider.entry.id, "k")
    assert _revoke(provider)["error_code"] == "DeletionStatusUnavailable"
    verify.assert_not_called()


@pytest.mark.parametrize("response", [{"AccountAssignmentDeletionStatus": {"Status": "IN_PROGRESS"}}, {}, None])
def test_in_progress_without_request_id_is_unavailable(revoker, monkeypatch, response):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    sso.delete_account_assignment.return_value = response
    result = _revoke(provider)
    assert result == {"success": False, "error": UNCONFIRMED, "error_code": "DeletionStatusUnavailable"}
    poll.assert_not_called()
    verify.assert_not_called()


def test_not_found_on_delete_stays_success_without_poll(revoker, monkeypatch):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    sso.delete_account_assignment.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "synthetic"}}, "DeleteAccountAssignment"
    )
    assert _revoke(provider) == {"success": True, "error": None}
    poll.assert_not_called()
    verify.assert_not_called()


def test_unconfirmed_log_has_no_email_or_failure_reason(revoker, monkeypatch, caplog):
    provider, sso, poll, verify = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "FAILED", reason="Principal person@example.com is gone secret-reason")
    verify.return_value = {"verified": True}
    with caplog.at_level("WARNING"):
        _revoke(provider)
    assert "person@example.com" not in caplog.text
    assert "cloud_access.aws.revoke_deletion_unconfirmed" in caplog.text
    unconfirmed = [r.getMessage() for r in caplog.records if "revoke_deletion_unconfirmed" in r.getMessage()]
    assert len(unconfirmed) == 1
    assert "provider=" in unconfirmed[0] and "account_id=123" in unconfirmed[0]
    assert "secret-reason" not in caplog.text


def test_unsafe_poll_error_code_is_not_logged(revoker, monkeypatch, caplog):
    provider, sso, poll, _ = revoker
    monkeypatch.setenv(FLAG_ENV, "true")
    _delete_returns(sso, "IN_PROGRESS")
    poll.side_effect = ProviderOperationFailed(provider.entry.id, "wait", "ClientError", "bad code person@example.com")
    with caplog.at_level("WARNING"):
        _revoke(provider)
    assert "person@example.com" not in caplog.text
    assert "error_code=None" in caplog.text


@pytest.mark.parametrize("provider_id", ["aws", "aws-gov"])
def test_real_poller_end_to_end(provider_id, monkeypatch):
    provider = AWSProvider(get(provider_id))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: INSTANCE_ARN)
    sso, bounded = MagicMock(), MagicMock()
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: sso)
    monkeypatch.setattr(provider, "_get_confirm_sso_admin_client", lambda: bounded)
    monkeypatch.setenv(FLAG_ENV, "true")
    monkeypatch.setattr("src.services.providers.aws.time.sleep", lambda s: None)
    _delete_returns(sso, "IN_PROGRESS")
    bounded.describe_account_assignment_deletion_status.side_effect = [_status("IN_PROGRESS"), _status("SUCCEEDED")]
    assert _revoke(provider) == {"success": True, "error": None}
    assert bounded.describe_account_assignment_deletion_status.call_count == 2
    sso.describe_account_assignment_deletion_status.assert_not_called()


def test_delete_always_uses_the_default_client_polls_and_verify_use_the_bounded_one(revoker, monkeypatch):
    provider, sso, poll, verify = revoker
    bounded = provider._test_bounded
    for flag_on in (False, True):
        if flag_on:
            monkeypatch.setenv(FLAG_ENV, "true")
        sso.reset_mock()
        _delete_returns(sso, "IN_PROGRESS")
        poll.return_value = "FAILED"
        verify.return_value = {"verified": True}
        _revoke(provider)
        assert sso.delete_account_assignment.call_count == 1
        bounded.delete_account_assignment.assert_not_called()
    assert poll.call_args.kwargs["client"] is bounded
    assert verify.call_args.kwargs["client"] is bounded


def test_throttled_delete_retries_via_the_default_client_with_flag_on(monkeypatch):
    """The delete keeps today's retrying client; a throttle that boto3 retries must not fail the revoke."""
    provider = AWSProvider(get("aws"))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: INSTANCE_ARN)
    monkeypatch.setenv(FLAG_ENV, "true")
    default, bounded = MagicMock(), MagicMock()
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: default)
    monkeypatch.setattr(provider, "_get_confirm_sso_admin_client", lambda: bounded)
    _delete_returns(default, "SUCCEEDED")
    assert _revoke(provider) == {"success": True, "error": None}
    bounded.delete_account_assignment.assert_not_called()


def test_verify_role_assignment_uses_the_given_client(monkeypatch):
    provider = AWSProvider(get("aws"))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: INSTANCE_ARN)
    default, bounded = MagicMock(), MagicMock()
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: default)
    bounded.list_account_assignments.return_value = {"AccountAssignments": []}
    result = provider.verify_role_assignment(
        account_id="123", provider_principal_id="u", provider_permission_id="p", client=bounded
    )
    assert result == {"verified": False}
    default.list_account_assignments.assert_not_called()


def test_confirm_client_bounds_one_describe_call_below_the_budget_overrun(monkeypatch):
    """The poll deadline can be overrun by one describe call; that call must be bounded and not retried."""
    from src.services.providers import aws as aws_module

    cfg = aws_module._CONFIRM_CLIENT_CONFIG
    assert cfg.connect_timeout + cfg.read_timeout <= 5
    assert cfg.retries["max_attempts"] == 0

    provider = AWSProvider(get("aws"))
    monkeypatch.setattr(
        provider,
        "_get_assumed_session",
        lambda: {"credentials": {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}},
    )
    seen = []
    monkeypatch.setattr(aws_module.boto3, "client", lambda name, **kw: seen.append(kw) or MagicMock())
    provider._get_confirm_sso_admin_client()
    provider._get_sso_admin_client()
    assert seen[0]["config"] is cfg
    assert "config" not in seen[1]
