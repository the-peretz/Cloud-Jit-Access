"""Verification on the fast path.

When the provider confirms the assignment synchronously there is no
reconciliation cycle to hang the check on, so an unverified grant must be
demoted into the pending loop rather than notifying the requester.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.handlers.actions import handle_approve_lazy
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


def request():
    return AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="aws",
        permission="AdminAccess",
        justification="Need access",
        status="pending",
        created_at="2026-07-13T08:00:00+00:00",
    )


def account():
    return {
        "account_id": "100012345678",
        "account_name": "Production",
        "cloud_provider": "aws",
        "available_roles": [{"name": "AdminAccess", "time_limited": False}],
    }


def _approve(provider, *, flag=True):
    current = request()
    transitions = []

    def transition(request_id, attempt_id, target, **kwargs):
        transitions.append(target)
        return True, None

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=account()),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals._reconcile_provider_transition", side_effect=transition),
        patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue,
        patch("src.core.approvals.finalize_approval") as finalize,
        patch("src.core.approvals.verification_enabled", return_value=flag),
        # verify_provider_assignment consults the flag itself, so it must be
        # patched at the source, not only at the approvals import site.
        patch(
            "src.services.grant_reconciliation.verification_enabled",
            return_value=flag,
        ),
    ):
        handle_approve_lazy(BODY, MagicMock(), MagicMock())

    return transitions, finalize, enqueue


def _sync_success_provider(verified):
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.verify_role_assignment.return_value = {"verified": verified}
    return provider


class TestSynchronousVerification:
    def test_verified_grant_finalizes_immediately(self):
        transitions, finalize, _ = _approve(_sync_success_provider(True))

        assert transitions == ["granted"]
        finalize.assert_called_once()

    def test_unlisted_grant_is_demoted_to_pending_and_not_announced(self):
        provider = _sync_success_provider(False)

        transitions, finalize, enqueue = _approve(provider)

        assert transitions == ["grant_pending"]
        finalize.assert_not_called()
        enqueue.assert_called_once()

    def test_unverifiable_grant_still_finalizes(self):
        transitions, finalize, _ = _approve(_sync_success_provider(None))

        assert transitions == ["granted"]
        finalize.assert_called_once()

    def test_flag_off_skips_verification(self):
        provider = _sync_success_provider(False)

        transitions, finalize, _ = _approve(provider, flag=False)

        provider.verify_role_assignment.assert_not_called()
        assert transitions == ["granted"]
        finalize.assert_called_once()

    def test_demotion_requires_an_operation_id_to_reconcile(self):
        """Without an operation id the reconciliation loop has nothing to
        poll, so demoting would strand the request -- finalize instead."""
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {
            "status": "success",
            "success": True,
            "operation_id": None,
        }
        provider.verify_role_assignment.return_value = {"verified": False}

        transitions, finalize, _ = _approve(provider)

        assert transitions == ["granted"]
        finalize.assert_called_once()
