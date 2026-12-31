"""Task 8: the post-assign sandbox recheck against the REAL ``core.grants.revoke``.

Task 5's tests patch ``core.grants.revoke`` at its call site because the
``"sandbox"`` revoke source did not exist in its tree. Here nothing between
``approve`` and the provider is patched except the leaves: the catalog row is a
mutable dict the real gate reads, the provider is a fake whose ``assign_role``
closes the pool behind the grant, and the durable writes are a tiny in-memory
row. That proves the pieces fit: the recheck's revoke arguments are accepted
by ``core.grants.revoke``, the provider revoke runs, the row ends ``revoked``,
and the requester gets exactly one "access ended" DM.
"""

from contextlib import ExitStack
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.policies import RuleDecision
from src.models.request import AccessRequest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")

ACCOUNT = "111111111111"
ALLOW = RuleDecision(action="allow", rule_id="r_ok")
REASON = "the sandbox closed while access was being granted"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


class _Presenter:
    def __init__(self):
        self.notify_actor_calls = []
        self.resolved = []

    def notify_actor(self, actor_id, text):
        self.notify_actor_calls.append((actor_id, text))

    def render_status(self, request):
        pass

    def show_processing(self, *a, **k):
        pass

    def show_finalizing(self, *a, **k):
        pass

    def show_provider_failure(self, *a, **k):
        pass

    def show_granted_pending_finalization(self, *a, **k):
        pass

    def show_resolved(self, status, approver_id):
        self.resolved.append(status)

    def replace_source(self, *a, **k):
        pass


class _World:
    """The in-memory row, the catalog account and the fakes around the real code."""

    def __init__(self, *, provider_revoke_result=None):
        self.request = AccessRequest(
            request_id="req-1",
            user_email="user@example.com",
            slack_user_id="U123",
            account_id=ACCOUNT,
            cloud_provider="aws",
            permission="ReadOnly",
            justification="testing",
            status="pending",
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self.account = {
            "account_id": ACCOUNT,
            "account_name": "Pool-1",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": False}],
        }
        self.provider = MagicMock()
        without_existing_assignment(self.provider)
        # The sync marks the account as pool in the gap between assign and finalize.
        self.provider.assign_role.side_effect = self._assign_then_close_pool
        self.provider.revoke_role.return_value = provider_revoke_result or {"success": True}
        self.client = MagicMock()
        self.presenter = _Presenter()

    def _assign_then_close_pool(self, *args, **kwargs):
        self.account["sandbox_pool"] = True
        return {"success": True}

    def _transition(self, _request_id, *, expected_statuses, status, **_kwargs):
        if self.request.status not in expected_statuses:
            return False
        self.request.status = status
        return True

    def _revoke_write(self, _request_id, *, actor, expected_statuses, revoked_at):
        if self.request.status not in expected_statuses:
            return False
        self.request.status = "revoked"
        return True

    def run_approve(self, stack: ExitStack):
        """Patch the leaves, run ``approve``. Returns the patched-mock namespace."""
        from src.core.approvals import approve

        mocks = {}
        enter = stack.enter_context
        enter(patch("src.core.approvals.uuid4", return_value="attempt-1"))
        enter(patch("src.core.approvals.claim_request_processing", return_value=True))
        enter(patch("src.core.approvals.transition_processing_request", return_value=True))
        enter(patch("src.core.approvals.persist_processing_grant_safety", return_value=True))
        enter(patch("src.core.approvals.claim_request_finalization", return_value=True))
        enter(patch("src.core.approvals.get_access_request", return_value=self.request))
        enter(patch("src.core.approvals.evaluate_request", return_value=ALLOW))
        enter(patch("src.core.approvals.get_account", return_value=self.account))
        enter(patch("src.core.approvals.get_provider", return_value=self.provider))
        enter(patch("src.core.approvals.transition_request_status", side_effect=self._transition))
        mocks["requester_result"] = enter(patch("src.core.approvals.send_request_result"))
        mocks["ops_alert"] = enter(patch("src.core.approvals.notify_reconciliation_operators"))
        # The real gate reads the catalog row through the dynamo seam.
        enter(patch("src.services.dynamo.get_account", side_effect=lambda *a, **k: self.account))
        # The REAL core.grants.revoke, with only its leaves faked.
        enter(patch("src.core.grants.get_access_request", return_value=self.request))
        enter(patch("src.core.grants.get_account", return_value=self.account))
        enter(patch("src.core.grants.get_provider", return_value=self.provider))
        enter(patch("src.core.grants.revoke_request_for_actor", side_effect=self._revoke_write))
        enter(patch("src.core.grants.cancel_revocation_schedule"))
        mocks["audit"] = enter(patch("src.core.audit.emit"))
        approve(
            request_id="req-1",
            approver_id="U_ADMIN",
            client=self.client,
            presenter=self.presenter,
        )
        return mocks

    def audit_names(self, mocks):
        return [c.args[0] for c in mocks["audit"].call_args_list]


class TestRealRevokeThroughFinalizeRecheck:
    def test_a_grant_on_an_account_that_closed_mid_approval_is_really_revoked(self):
        world = _World()
        with ExitStack() as stack:
            mocks = world.run_approve(stack)

        # The grant was issued, then pulled back through the real revoke.
        world.provider.assign_role.assert_called_once()
        world.provider.revoke_role.assert_called_once()
        assert world.provider.revoke_role.call_args.args[:3] == ("user@example.com", ACCOUNT, "ReadOnly")
        assert world.request.status == "revoked"

        # Exactly one "access ended" DM, and it carries the human reason.
        world.client.chat_postMessage.assert_called_once()
        dm = world.client.chat_postMessage.call_args.kwargs
        assert dm["channel"] == "U123"
        assert "has ended" in dm["text"]
        assert REASON in dm["text"]
        assert REASON in dm["blocks"][0]["text"]["text"]

        # The requester is not told "approved" about access that was just pulled back.
        mocks["requester_result"].assert_not_called()
        mocks["ops_alert"].assert_not_called()
        # The approver learns why the request does not stay approved.
        assert any("joined the AWS sandbox pool" in text for _, text in world.presenter.notify_actor_calls)
        assert world.presenter.resolved == []

        # One audit trail: one approval, one grant creation, one revoke by the sweep actor.
        names = world.audit_names(mocks)
        assert names.count("request.approved") == 1
        assert names.count("grant.created") == 1
        assert names.count("grant.revoked") == 1
        revoked = next(c for c in mocks["audit"].call_args_list if c.args[0] == "grant.revoked")
        assert revoked.args[1] == "sandbox-sweep"
        assert revoked.args[2] == "system"
        assert revoked.kwargs["details"]["action_source"] == "sandbox"
        assert revoked.kwargs["details"]["reason"] == REASON
        assert revoked.kwargs["provider"] == "aws"
        assert revoked.kwargs["request_id"] == "req-1"

    def test_an_account_that_stays_open_is_granted_and_never_revoked(self):
        world = _World()
        world.provider.assign_role.side_effect = None
        world.provider.assign_role.return_value = {"success": True}
        with ExitStack() as stack:
            mocks = world.run_approve(stack)

        world.provider.revoke_role.assert_not_called()
        assert world.request.status == "approved"
        mocks["requester_result"].assert_called_once()
        assert "grant.revoked" not in world.audit_names(mocks)
        world.client.chat_postMessage.assert_not_called()

    def test_a_revoke_that_raises_still_lets_finalize_complete_and_alerts_ops(self):
        # The real revoke, with a provider that cannot confirm: the row must stay
        # active (revoke is provider-first) and ops must hear about it.
        # Plan 2 Task 2 (review M7): this account has no schedule and no lease to cap
        # it with, so the row goes back to `granted` (convergence retires it) rather than
        # staying `approved` with live access and no expiry, and ops get ONE
        # `sandbox_check_incomplete` alert instead of `sandbox_sweep_failed`.
        world = _World(provider_revoke_result={"success": False})
        with ExitStack() as stack:
            mocks = world.run_approve(stack)

        world.provider.revoke_role.assert_called_once()
        assert world.request.status == "granted"
        world.client.chat_postMessage.assert_not_called()
        mocks["requester_result"].assert_not_called()
        assert "grant.revoked" not in world.audit_names(mocks)

        mocks["ops_alert"].assert_called_once()
        assert mocks["ops_alert"].call_args.kwargs["reason"] == "sandbox_check_incomplete"
        detail = mocks["ops_alert"].call_args.kwargs["detail"]
        assert "req-1" in detail and ACCOUNT in detail and "Transient" in detail and "NO expiry schedule" in detail
        assert any("manual review" in text for _, text in world.presenter.notify_actor_calls)

    def test_a_provider_exception_from_the_real_revoke_also_alerts_ops(self):
        world = _World()
        world.provider.revoke_role.side_effect = RuntimeError("provider down")
        with ExitStack() as stack:
            mocks = world.run_approve(stack)

        assert world.request.status == "granted"
        mocks["ops_alert"].assert_called_once()
        assert "RuntimeError" in mocks["ops_alert"].call_args.kwargs["detail"]
        assert "provider down" not in mocks["ops_alert"].call_args.kwargs["detail"]
        assert any("manual review" in text for _, text in world.presenter.notify_actor_calls)


class TestSandboxIsRevokeOnly:
    """``"sandbox"`` is accepted by ``core.grants.revoke`` and nowhere that creates a request."""

    def test_create_request_refuses_the_sandbox_source(self):
        from src.core.requests import create_request

        with patch("src.core.requests.require_sandbox_access_allowed"):
            with pytest.raises(ValueError, match="sandbox"):
                create_request(
                    requester_email="user@example.com",
                    provider="aws",
                    account_id=ACCOUNT,
                    role="ReadOnly",
                    justification="testing",
                    source="sandbox",
                    idempotency_token="tok-1",
                    slack_user_id="U123",
                    client=MagicMock(),
                )

    def test_begin_submission_refuses_the_sandbox_source(self):
        from src.core.requests import begin_submission

        persist = MagicMock()
        with patch("src.core.requests.require_sandbox_access_allowed"):
            with pytest.raises(ValueError, match="sandbox"):
                begin_submission(
                    request_id="req-1",
                    submission_identity="slack:view-1",
                    slack_user_id="U123",
                    provider="aws",
                    account_id=ACCOUNT,
                    role="ReadOnly",
                    justification="testing",
                    source="sandbox",
                    _persist=persist,
                )
        persist.assert_not_called()

    def test_the_refusal_comes_from_the_source_check_not_from_the_gate(self):
        # With the real gate on a NON-pool account, "sandbox" is still refused.
        from src.core.requests import begin_submission

        persist = MagicMock()
        with patch("src.services.dynamo.get_account", return_value={"account_id": ACCOUNT}):
            with pytest.raises(ValueError, match="sandbox"):
                begin_submission(
                    request_id="req-1",
                    submission_identity="slack:view-1",
                    slack_user_id="U123",
                    provider="aws",
                    account_id=ACCOUNT,
                    role="ReadOnly",
                    justification="testing",
                    source="sandbox",
                    _persist=persist,
                )
        persist.assert_not_called()

    def test_the_real_revoke_accepts_the_sandbox_source_and_other_unknowns_still_fail(self):
        from src.core.grants import revoke

        with patch("src.core.grants.get_access_request") as get:
            get.return_value = None
            with pytest.raises(ValueError):
                revoke("req-1", "sandbox-sweep", "sandbox-ish", client=MagicMock())
