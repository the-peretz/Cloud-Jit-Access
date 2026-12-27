from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.approvals import approve, approve_for_actor, auto_approve, deny
from src.core.errors import ProviderDisabled
from src.core.provider_gate import is_provider_enabled
from src.models.request import AccessRequest


APPROVE_REFUSAL_COPY = (
    "AWS GovCloud is currently unavailable, so this request cannot be approved now. "
    "It stays pending; approve it again after it is re-enabled."
)


def _request(status="pending"):
    return AccessRequest(
        request_id="req-gov",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="aws-gov",
        permission="Billing",
        justification="test",
        status=status,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


class Presenter:
    def __init__(self):
        self.messages = []

    def notify_actor(self, actor, text):
        self.messages.append((actor, text))

    def render_status(self, request):
        pass


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_slack_approve_refused_before_claim(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is False
    request, presenter = _request(), Presenter()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing") as claim,
    ):
        approve(request_id=request.request_id, approver_id="UADMIN", client=MagicMock(), presenter=presenter)
    claim.assert_not_called()
    assert request.status == "pending"
    assert presenter.messages == [("UADMIN", APPROVE_REFUSAL_COPY)]


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_failed_row_stays_failed_on_refused_approve(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is False
    request, presenter = _request("failed"), Presenter()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing") as claim,
    ):
        approve(request_id=request.request_id, approver_id="UADMIN", client=MagicMock(), presenter=presenter)
    claim.assert_not_called()
    assert request.status == "failed"
    assert "It stays failed;" in presenter.messages[0][1]


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_approve_for_actor_raises_provider_disabled(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is False
    request = _request()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.evaluate_request") as evaluate,
    ):
        with pytest.raises(ProviderDisabled, match="AWS GovCloud is currently unavailable"):
            approve_for_actor(request_id=request.request_id, approver_id="admin@example.com", client=MagicMock())
    evaluate.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled"], indirect=True)
@pytest.mark.parametrize("status", ["grant_pending", "granted", "finalizing"])
def test_approve_for_actor_allows_flag_off_resumes(aws_gov_flag_state, status):
    assert is_provider_enabled("aws-gov") is False
    request = _request(status)
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.evaluate_request", return_value=MagicMock(action="allow")),
        patch("src.core.approvals.process_grant_pending") as pending,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        approve_for_actor(request_id=request.request_id, approver_id="admin@example.com", client=MagicMock())
    (pending if status == "grant_pending" else finalize).assert_called_once()


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize("status", ["grant_pending", "granted", "finalizing"])
def test_slack_approve_allows_flag_off_resumes(aws_gov_flag_state, status):
    assert is_provider_enabled("aws-gov") is False
    request, presenter = _request(status), Presenter()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.process_grant_pending") as pending,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        approve(request_id=request.request_id, approver_id="UADMIN", client=MagicMock(), presenter=presenter)
    (pending if status == "grant_pending" else finalize).assert_called_once()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_approve_for_actor_allows_flag_on(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is True
    request = _request()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.evaluate_request", return_value=MagicMock(action="allow")),
        patch("src.core.approvals.claim_request_processing", return_value=False) as claim,
    ):
        approve_for_actor(request_id=request.request_id, approver_id="admin@example.com", client=MagicMock())
    claim.assert_called_once()


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled"], indirect=True)
def test_auto_approve_refused_returns_false_without_claim(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is False
    request = _request()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals._auto_approve_enabled", return_value=True),
        patch("src.core.approvals.claim_request_processing") as claim,
    ):
        assert auto_approve(MagicMock(), request.request_id) is False
    claim.assert_not_called()
    assert request.status == "pending"


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled"], indirect=True)
def test_deny_is_allowed_when_disabled(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is False
    request = _request()
    with (
        patch("src.core.approvals.get_access_request", side_effect=[request, request]),
        patch("src.core.approvals.deny_access_request", return_value=True) as write,
        patch("src.core.approvals._emit_denial_audit") as audit,
    ):
        deny(request_id=request.request_id, approver_id="UADMIN", reason="not eligible", client=MagicMock())
    assert request.status == "denied"
    write.assert_called_once()
    audit.assert_called_once()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_slack_approve_allows_flag_on(aws_gov_flag_state):
    assert is_provider_enabled("aws-gov") is True
    request, presenter = _request(), Presenter()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=False) as claim,
    ):
        approve(request_id=request.request_id, approver_id="UADMIN", client=MagicMock(), presenter=presenter)
    claim.assert_called_once()


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize("worker_enabled", [False, True])
def test_execute_assign_role_refuses_before_worker_invoke_and_before_provider(aws_gov_flag_state, worker_enabled):
    assert is_provider_enabled("aws-gov") is False
    from src.services.grant_execution import execute_assign_role

    request = _request("processing")
    request.processing_attempt_id = "attempt-1"
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=worker_enabled),
        patch("src.services.grant_execution.invoke_grant_worker") as invoke,
    ):
        with pytest.raises(ProviderDisabled):
            execute_assign_role(provider, request, {})
    invoke.assert_not_called()
    provider.assign_role.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("worker_enabled", [False, True])
def test_execute_assign_role_allows_flag_on(aws_gov_flag_state, worker_enabled):
    assert is_provider_enabled("aws-gov") is True
    from src.services.grant_execution import execute_assign_role

    request = _request("processing")
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=worker_enabled),
        patch("src.services.grant_execution.invoke_grant_worker", return_value={"status": "success"}) as invoke,
    ):
        result = execute_assign_role(provider, request, {})
    if worker_enabled:
        invoke.assert_called_once()
        provider.assign_role.assert_not_called()
        assert result == {"status": "success"}
    else:
        provider.assign_role.assert_not_called()
        invoke.assert_not_called()
        assert result == {"status": "pending", "success": False, "error": None}


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_approve_refused_before_claim_when_killed_after_submit(aws_gov_flag_state, monkeypatch):
    from src.core import flags
    from src.core import requests as core_requests

    request_id = "req-gov-submitted"
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    assert is_provider_enabled("aws-gov") is True
    request = core_requests.begin_submission(
        request_id=request_id,
        submission_identity="submission-gov-1",
        slack_user_id="U123",
        provider="aws-gov",
        account_id="900000001000",
        role="Billing",
        justification="test",
        _persist=lambda provisional: provisional,
    )
    assert request.status == "pending"
    presenter = Presenter()
    monkeypatch.setattr(flags, "_killed", lambda name: name == "provider.aws_gov")
    assert is_provider_enabled("aws-gov") is False
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.evaluate_request", return_value=MagicMock(action="allow")),
        patch("src.core.approvals.claim_request_processing") as claim,
    ):
        approve(request_id=request_id, approver_id="UADMIN", client=MagicMock(), presenter=presenter)
    claim.assert_not_called()
    assert request.status == "pending"
    assert presenter.messages == [("UADMIN", APPROVE_REFUSAL_COPY)]
