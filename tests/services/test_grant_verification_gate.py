"""The verification gate between "AWS said SUCCEEDED" and "user is told".

The creation-status API confirms AWS recorded the request. These tests pin
the extra hop: before the requester is DM'd, the assignment must actually be
listed on the account.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.models.request import AccessRequest


def pending_request(provider_name="aws"):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider=provider_name,
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.grant_started_at = "2026-07-13T08:01:00+00:00"
    request.granted_at = request.grant_started_at
    request.reconciliation_generation = 0
    request.provider_principal_id = "user-abc"
    request.provider_permission_id = "arn:aws:sso:::permissionSet/ssoins-1/ps-1"
    return request


def event(generation=0):
    return {"action": "reconcile_grant", "request_id": "req-1", "generation": generation}


def _succeeded_provider(verified):
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.verify_role_assignment.return_value = {"verified": verified}
    return provider


def _run(provider, request, *, flag=True, enqueue=None):
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    client = MagicMock()
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True),
        patch("src.services.grant_reconciliation.get_config_value", return_value=flag),
        patch("src.services.ops_notify.get_config_value", return_value=flag),
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            return_value=True,
        ) as transition,
        patch(
            "src.services.grant_reconciliation.enqueue_grant_reconciliation",
            side_effect=enqueue,
        ) as enqueued,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")
    return result, transition, finalize, enqueued, client


class TestVerificationGate:
    def test_verified_assignment_finalizes_and_notifies(self):
        request = pending_request()
        provider = _succeeded_provider(True)

        result, transition, finalize, _, _ = _run(provider, request)

        provider.verify_role_assignment.assert_called_once_with(
            account_id="100012345678",
            provider_principal_id="user-abc",
            provider_permission_id="arn:aws:sso:::permissionSet/ssoins-1/ps-1",
        )
        transition.assert_called_once()
        assert transition.call_args.kwargs["status"] == "granted"
        finalize.assert_called_once()
        assert result == {"statusCode": 200, "result": "granted"}

    def test_unlisted_assignment_does_not_notify_the_requester(self):
        """The whole point: never tell someone they have access we cannot see."""
        request = pending_request()
        provider = _succeeded_provider(False)

        result, transition, finalize, enqueued, _ = _run(provider, request)

        finalize.assert_not_called()
        transition.assert_not_called()
        enqueued.assert_called_once()
        assert result == {"statusCode": 202, "result": "pending"}

    def test_unverifiable_assignment_still_finalizes(self):
        """verified=None means we could not look -- it must not block a real
        grant, or a missing IAM permission would stall every request."""
        request = pending_request()
        provider = _succeeded_provider(None)

        result, _transition, finalize, _, _ = _run(provider, request)

        finalize.assert_called_once()
        assert result == {"statusCode": 200, "result": "granted"}

    def test_flag_off_skips_verification_entirely(self):
        request = pending_request()
        provider = _succeeded_provider(False)

        result, _transition, finalize, _, _ = _run(provider, request, flag=False)

        provider.verify_role_assignment.assert_not_called()
        finalize.assert_called_once()
        assert result == {"statusCode": 200, "result": "granted"}

    def test_provider_without_verification_support_finalizes(self):
        """Tencent and Alicloud have no verify_role_assignment -- they must
        keep working exactly as before."""
        request = pending_request(provider_name="alicloud")
        provider = MagicMock(spec=["check_role_assignment", "assign_role", "revoke_role"])
        provider.check_role_assignment.return_value = {
            "status": "success",
            "success": True,
            "operation_id": "task-1",
        }

        result, _, finalize, _, _ = _run(provider, request)

        finalize.assert_called_once()
        assert result == {"statusCode": 200, "result": "granted"}

    def test_verification_exception_does_not_block_the_grant(self):
        request = pending_request()
        provider = _succeeded_provider(True)
        provider.verify_role_assignment.side_effect = RuntimeError("boom")

        result, _, finalize, _, _ = _run(provider, request)

        finalize.assert_called_once()
        assert result == {"statusCode": 200, "result": "granted"}

    def test_definitive_failure_is_never_verified(self):
        """A failed creation is already conclusive -- no point listing."""
        from src.services.grant_reconciliation import handle_grant_reconciliation_event

        request = pending_request()
        provider = MagicMock()
        provider.check_role_assignment.return_value = {
            "status": "failure",
            "success": False,
            "error": "definitely no",
        }
        client = MagicMock()
        with (
            patch(
                "src.services.grant_reconciliation._utc_now",
                return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
            ),
            patch("src.services.grant_reconciliation.get_access_request", return_value=request),
            patch("src.services.grant_reconciliation.get_provider", return_value=provider),
            patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True),
            patch("src.services.grant_reconciliation.get_config_value", return_value=True),
            patch(
                "src.services.grant_reconciliation.transition_grant_pending_request",
                return_value=True,
            ),
            patch("src.services.grant_reconciliation._notify_ops", return_value=True),
        ):
            result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

        provider.verify_role_assignment.assert_not_called()
        assert result == {"statusCode": 200, "result": "failed"}


class TestExpiryTakesPrecedence:
    def test_expired_grant_is_revoked_without_verifying(self):
        """A grant whose expiry already elapsed must not be delayed by a
        verification requeue: nobody is told they have access, and the safety
        revoke is time-sensitive.
        """
        from src.services.grant_reconciliation import handle_grant_reconciliation_event

        request = pending_request()
        request.grant_expiry_due_at = "2026-07-13T09:00:00+00:00"
        request.scheduler_name = "revoke-req-1"
        request.expires_at = "2026-07-13T09:00:00+00:00"
        provider = _succeeded_provider(False)
        client = MagicMock()

        with (
            patch(
                "src.services.grant_reconciliation._utc_now",
                return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
            ),
            patch("src.services.grant_reconciliation.get_access_request", return_value=request),
            patch("src.services.grant_reconciliation.get_provider", return_value=provider),
            patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True),
            patch("src.services.grant_reconciliation.get_config_value", return_value=True),
            patch("src.services.grant_reconciliation._expire_reconciled_grant") as expire,
            patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        ):
            expire.return_value = {"statusCode": 200, "result": "expired"}
            result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

        provider.verify_role_assignment.assert_not_called()
        enqueue.assert_not_called()
        expire.assert_called_once()
        assert result == {"statusCode": 200, "result": "expired"}
