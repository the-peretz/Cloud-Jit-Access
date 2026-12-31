"""The three verification call sites must agree.

Reconciliation guards on grant_expiry_due_at and demotes on a conclusive
absence. The synchronous and resume paths must do the same, or the same
signal produces different outcomes depending on which path observed it.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")

BODY = {
    "user": {"id": "U_ADMIN"},
    "actions": [{"value": "req-1"}],
    "channel": {"id": "C_APPROVALS"},
    "message": {"ts": "123.456"},
}


@pytest.fixture(autouse=True)
def _persist_safety_metadata():
    with patch("src.core.approvals.persist_processing_grant_safety", return_value=True):
        yield


def _request(status="pending", expiry_due=None, cloud_provider="aws"):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider=cloud_provider,
        permission="AdminAccess",
        justification="Need access",
        status=status,
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.grant_expiry_due_at = expiry_due
    request.provider_principal_id = "user-abc"
    request.provider_permission_id = "arn:ps"
    request.finalization_attempt_id = "attempt-1"
    request.grant_started_at = "2026-07-13T08:01:00+00:00"
    return request


ACCOUNT = {
    "account_id": "100012345678",
    "account_name": "Production",
    "cloud_provider": "aws",
    "available_roles": [{"name": "AdminAccess", "time_limited": False}],
}


class TestSynchronousPathExpiryGuard:
    def _approve(self, expiry_due):
        from src.handlers.actions import handle_approve_lazy

        request = _request(expiry_due=expiry_due)
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {
            "status": "success",
            "success": True,
            "operation_id": "task-1",
        }
        provider.verify_role_assignment.return_value = {"verified": False}
        targets = []

        def transition(request_id, attempt_id, target, **kwargs):
            targets.append(target)
            return True, None

        with (
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.claim_request_processing", return_value=True),
            patch("src.core.approvals.get_account", return_value=ACCOUNT),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch("src.core.approvals.maybe_schedule_revocation"),
            patch("src.core.approvals._reconcile_provider_transition", side_effect=transition),
            patch("src.core.approvals.enqueue_grant_reconciliation"),
            patch("src.core.approvals.finalize_approval"),
            patch("src.core.approvals.verification_enabled", return_value=True),
            patch(
                "src.services.grant_reconciliation.verification_enabled",
                return_value=True,
            ),
        ):
            handle_approve_lazy(BODY, MagicMock(), MagicMock())
        return provider, targets

    def test_expiry_due_skips_verification_on_the_latency_critical_path(self):
        provider, targets = self._approve("2026-07-13T09:00:00+00:00")

        provider.verify_role_assignment.assert_not_called()
        assert targets == ["granted"]

    def test_without_expiry_the_sync_path_still_verifies(self):
        provider, targets = self._approve(None)

        provider.verify_role_assignment.assert_called_once()
        assert targets == ["grant_pending"]


class TestResumePathParity:
    def _resume(self, verified, expiry_due=None):
        from src.core.approvals import approve

        request = _request(status="granted", expiry_due=expiry_due)
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.verify_role_assignment.return_value = {"verified": verified}
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch("src.core.approvals.verification_enabled", return_value=True),
            patch(
                "src.services.grant_reconciliation.verification_enabled",
                return_value=True,
            ),
            patch("src.core.approvals.finalize_approval") as finalize,
            patch("src.core.approvals.process_grant_pending") as pending,
            patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue,
        ):
            approve(request_id="req-1", approver_id="U_ADMIN", client=MagicMock())
        return provider, finalize, pending, enqueue

    def test_conclusive_absence_does_not_announce_access(self):
        """The sync path demotes on verified=False. Resume must not instead
        send an approved DM for a grant that is conclusively not there.
        """
        _, finalize, _, _ = self._resume(False)

        finalize.assert_not_called()

    def test_verified_resume_finalizes_with_the_proof(self):
        _, finalize, _, _ = self._resume(True)

        finalize.assert_called_once()
        assert finalize.call_args.kwargs["verified"] is True

    def test_unverifiable_resume_still_finalizes(self):
        _, finalize, _, _ = self._resume(None)

        finalize.assert_called_once()
        assert finalize.call_args.kwargs["verified"] is None

    def test_expiry_due_skips_verification_on_resume(self):
        provider, finalize, _, _ = self._resume(False, expiry_due="2026-07-13T09:00:00+00:00")

        provider.verify_role_assignment.assert_not_called()
        finalize.assert_called_once()

    @pytest.mark.parametrize("gov_enabled, expected_calls", [(True, 1), (False, 0)])
    def test_aws_gov_resume_uses_its_own_verification_key(self, gov_enabled, expected_calls):
        from src.core.approvals import approve

        request = _request(status="granted", cloud_provider="aws-gov")
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.verify_role_assignment.return_value = {"verified": True}
        values = {"aws_gov_verify_assignments": gov_enabled, "aws_verify_assignments": not gov_enabled}
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch("src.services.grant_reconciliation.get_config_value", side_effect=values.get) as config,
            patch(
                "src.core.approvals.verify_provider_assignment",
                wraps=__import__(
                    "src.services.grant_reconciliation", fromlist=["verify_provider_assignment"]
                ).verify_provider_assignment,
            ) as verify,
            patch("src.core.approvals.finalize_approval"),
        ):
            approve(request_id="req-1", approver_id="U_ADMIN", client=MagicMock())
        provider.verify_role_assignment.assert_called_once() if expected_calls else provider.verify_role_assignment.assert_not_called()
        assert verify.call_count == expected_calls
        assert "aws_gov_verify_assignments" in [call.args[0] for call in config.call_args_list]


@pytest.mark.parametrize("gov_enabled, expected_calls", [(True, 1), (False, 0)])
def test_aws_gov_synchronous_approval_uses_its_own_verification_key(gov_enabled, expected_calls, monkeypatch):
    from src.handlers.actions import handle_approve_lazy
    from src.app_grant_worker import GRANT_ACTION, VERIFY_ACTION

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    request = _request(cloud_provider="aws-gov")
    provider = MagicMock()
    without_existing_assignment(provider)
    worker_results = {
        GRANT_ACTION: {"status": "success", "success": True, "operation_id": "task-1"},
        VERIFY_ACTION: {"verified": True},
    }
    values = {"aws_gov_verify_assignments": gov_enabled, "aws_verify_assignments": not gov_enabled}
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value={**ACCOUNT, "cloud_provider": "aws-gov"}),
        patch("src.core.approvals.validate_role_policy", return_value={"time_limited": False}),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals._reconcile_provider_transition", return_value=(True, None)),
        patch("src.core.approvals.enqueue_grant_reconciliation"),
        patch("src.core.approvals.finalize_approval"),
        patch("src.services.grant_execution.grant_worker_enabled", return_value=True),
        patch(
            "src.services.grant_execution.invoke_grant_worker",
            side_effect=lambda action, *_args, **_kwargs: worker_results[action],
        ) as invoke,
        patch(
            "src.core.approvals.verify_provider_assignment",
            wraps=__import__(
                "src.services.grant_reconciliation", fromlist=["verify_provider_assignment"]
            ).verify_provider_assignment,
        ) as verify,
        patch("src.services.grant_reconciliation.get_config_value", side_effect=values.get) as config,
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())
    provider.assign_role.assert_not_called()
    provider.verify_role_assignment.assert_not_called()
    assert [call.args[0] for call in invoke.call_args_list] == [GRANT_ACTION] + (
        [VERIFY_ACTION] if expected_calls else []
    )
    assert verify.call_count == expected_calls
    assert "aws_gov_verify_assignments" in [call.args[0] for call in config.call_args_list]
