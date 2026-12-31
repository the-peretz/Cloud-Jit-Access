"""Task 5: the sandbox gate at approval, and the post-assign recheck.

The REAL gate runs here (the suite-wide ``_stub_sandbox_pool_read`` is
overridden) against a faked catalog row, so these prove the wiring end to end:
a pool account is refused at ``approve`` before any lease is claimed, on every
surface that reaches it (auto-approve included), and a grant that was issued
just before the pool closed is revoked at finalize.

``core.grants.revoke_now`` (the in-group executor the recheck calls while the queue is disabled) is patched at its call site in approvals. The
``"sandbox"`` revoke source is Task 6's; it is not accepted by the real revoke
in this tree, so these tests assert the exact arguments instead of calling it.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import InvalidState, NotFound, PolicyViolation, Transient
from src.core.policies import RuleDecision
from src.models.request import AccessRequest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")

POOL = "222222222222"
NORMAL = "111111111111"
SENTENCE = (
    "This account is in the AWS sandbox pool and is not leased to anyone right now. "
    "Request a sandbox from the console's Sandbox section."
)
ALLOW = RuleDecision(action="allow", rule_id="r_ok")


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


def _request(account_id=POOL, provider="aws", status="pending"):
    return AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id=account_id,
        cloud_provider=provider,
        permission="ReadOnly",
        justification="testing",
        status=status,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def _account(account_id=POOL, provider="aws", pool=True):
    row = {
        "account_id": account_id,
        "account_name": "acct",
        "cloud_provider": provider,
        "available_roles": [{"name": "ReadOnly", "time_limited": False}],
    }
    if pool:
        row["sandbox_pool"] = True
    return row


class _Presenter:
    def __init__(self):
        self.notify_actor_calls = []
        self.rendered = []
        self.resolved = []

    def notify_actor(self, actor_id, text):
        self.notify_actor_calls.append((actor_id, text))

    def render_status(self, request):
        self.rendered.append(request)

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


def _approve(request, presenter=None, **kwargs):
    from src.core.approvals import approve

    approve(
        request_id="req-1",
        approver_id="U_ADMIN",
        client=MagicMock(),
        presenter=presenter or _Presenter(),
        **kwargs,
    )


class TestApproveRefusesPoolAccounts:
    def test_approve_blocks_pool_account_before_claiming(self):
        request = _request()
        presenter = _Presenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account", return_value=_account()),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.get_provider") as get_provider,
            patch("src.core.approvals.send_request_result") as notify_requester,
            patch("src.core.approvals.audit.emit") as emit,
        ):
            _approve(request, presenter)

        claim.assert_not_called()
        get_provider.assert_not_called()
        notify_requester.assert_not_called()
        assert request.status == "pending"
        assert presenter.notify_actor_calls == [("U_ADMIN", SENTENCE)]
        call = next(c for c in emit.call_args_list if c.args[0] == "request.approve_blocked")
        assert call.kwargs["provider"] == "aws"
        assert call.kwargs["request_id"] == "req-1"
        assert call.kwargs["details"]["reason"] == "sandbox_not_leased"
        assert call.kwargs["details"]["account_id"] == POOL
        assert call.kwargs["details"]["role"] == "ReadOnly"

    def test_the_block_audits_the_overridden_actor_like_the_deny_block(self):
        request = _request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account", return_value=_account()),
            patch("src.core.approvals.claim_request_processing"),
            patch("src.core.approvals.audit.emit") as emit,
        ):
            _approve(request, actor="key123", actor_type="api_key")

        call = next(c for c in emit.call_args_list if c.args[0] == "request.approve_blocked")
        assert call.args[1] == "key123"
        assert call.args[2] == "api_key"

    def test_a_request_created_before_its_account_was_marked_pool_is_refused_at_approve_time(self):
        """The row says pool only NOW; the request was filed while it was not."""
        request = _request(account_id=NORMAL)
        rows = {NORMAL: _account(NORMAL, pool=False)}
        presenter = _Presenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account", side_effect=lambda account_id, **_: rows[account_id]),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.audit.emit"),
        ):
            # The sync marks the account between filing and the click.
            rows[NORMAL] = _account(NORMAL, pool=True)
            _approve(request, presenter)

        claim.assert_not_called()
        assert presenter.notify_actor_calls == [("U_ADMIN", SENTENCE)]
        assert request.status == "pending"

    def test_auto_approve_reaches_the_gate(self):
        from src.core.approvals import auto_approve

        request = _request()
        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account", return_value=_account()) as get_account,
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.get_provider") as get_provider,
            patch("src.core.approvals.audit.emit") as emit,
        ):
            assert auto_approve(MagicMock(), "req-1") is False

        get_account.assert_called_once()
        claim.assert_not_called()
        get_provider.assert_not_called()
        assert any(c.args[0] == "request.approve_blocked" for c in emit.call_args_list)

    def test_an_unreadable_catalog_refuses_with_the_retry_copy_and_claims_nothing(self):
        request = _request()
        presenter = _Presenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account", side_effect=RuntimeError("throttled")),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.audit.emit") as emit,
        ):
            _approve(request, presenter)

        claim.assert_not_called()
        assert presenter.notify_actor_calls == [("U_ADMIN", "Could not verify sandbox status. Try again in a minute.")]
        assert request.status == "pending"
        assert not any(c.args[0] == "request.approve_blocked" for c in emit.call_args_list)

    @pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws-gov"])
    def test_other_providers_are_not_gated_and_read_nothing(self, provider):
        request = _request(provider=provider)
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account") as gate_read,
            patch("src.core.approvals.is_provider_enabled", return_value=False),
        ):
            _approve(request)

        gate_read.assert_not_called()

    def test_a_normal_aws_account_passes_the_gate(self):
        request = _request(account_id=NORMAL)
        presenter = _Presenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=ALLOW),
            patch("src.services.dynamo.get_account", return_value=_account(NORMAL, pool=False)),
            patch("src.core.approvals.is_provider_enabled", return_value=False),
        ):
            _approve(request, presenter)

        # Got past the gate and stopped at the (patched-off) provider check.
        assert presenter.notify_actor_calls
        assert "currently unavailable" in presenter.notify_actor_calls[0][1]


def _drive_approve_to_finalize(gate_side_effect, revoke_side_effect=None, alert_side_effect=None):
    """Run approve end to end for an aws request with the gate scripted per call.

    The approve-time gate is the first call, the post-assign recheck the second.
    Returns (request, presenter, revoke mock, requester-notification mock); the
    ops-alert mock is left on ``_drive_approve_to_finalize.alert``.
    """
    request = _request(account_id=NORMAL)
    account = _account(NORMAL, pool=False)
    provider = MagicMock()
    without_existing_assignment(provider)
    provider.assign_role.return_value = {"success": True}
    presenter = _Presenter()

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.transition_processing_request", return_value=True),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.evaluate_request", return_value=ALLOW),
        patch("src.core.approvals.get_account", return_value=account),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request),
        patch("src.core.approvals.send_request_result") as notify_requester,
        patch("src.core.approvals.require_sandbox_access_allowed", side_effect=gate_side_effect),
        # execute_assign_role runs its own (real) gate between the two scripted ones.
        patch("src.services.dynamo.get_account", return_value=account),
        patch("src.core.approvals.core_grants.revoke_now", side_effect=revoke_side_effect) as revoke,
        patch("src.core.approvals.notify_reconciliation_operators", side_effect=alert_side_effect) as alert,
    ):
        _approve(request, presenter)
    _drive_approve_to_finalize.alert = alert
    return request, presenter, revoke, notify_requester


class TestPostAssignRecheck:
    def test_finalize_revokes_grant_when_gate_closed_after_assign(self):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize([None, violation])

        revoke.assert_called_once()
        assert revoke.call_args.args == ("req-1", "sandbox-sweep", "sandbox")
        assert revoke.call_args.kwargs["reason"] == "the sandbox closed while access was being granted"
        assert revoke.call_args.kwargs["actor_type"] == "system"
        assert "client" in revoke.call_args.kwargs
        # The requester is not told "approved" about access we just pulled back.
        notify_requester.assert_not_called()
        assert presenter.notify_actor_calls

    def test_finalize_does_not_revoke_when_the_gate_still_allows(self):
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize([None, None])

        revoke.assert_not_called()
        assert request.status == "approved"
        notify_requester.assert_called_once()

    def test_a_transient_recheck_leaves_the_grant_for_the_convergence_pass(self):
        transient = Transient("cannot read", reason_code="sandbox_gate_unavailable")
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize([None, transient])

        revoke.assert_not_called()
        assert request.status == "approved"
        notify_requester.assert_called_once()

    def test_a_failed_revoke_is_not_announced_as_an_approval(self):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize(
            [None, violation], revoke_side_effect=RuntimeError("provider down")
        )

        revoke.assert_called_once()
        notify_requester.assert_not_called()
        assert any("manual review" in text for _, text in presenter.notify_actor_calls)


class TestPostAssignRecheckAlertsOps:
    """The access is already granted, so a failed sweep must never be silent."""

    def test_a_revoke_that_raises_alerts_ops_once_and_finalize_still_completes(self):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize(
            [None, violation], revoke_side_effect=RuntimeError("provider down")
        )
        alert = _drive_approve_to_finalize.alert

        alert.assert_called_once()
        assert alert.call_args.kwargs["reason"] == "sandbox_sweep_failed"
        detail = alert.call_args.kwargs["detail"]
        assert "req-1" in detail and NORMAL in detail and "RuntimeError" in detail
        assert "provider down" not in detail
        assert request.status == "approved"

    def test_a_failing_alert_never_blocks_finalization(self):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize(
            [None, violation],
            revoke_side_effect=RuntimeError("provider down"),
            alert_side_effect=RuntimeError("slack down"),
        )

        assert request.status == "approved"
        assert any("manual review" in text for _, text in presenter.notify_actor_calls)

    @pytest.mark.parametrize("handled", [NotFound("gone"), InvalidState("already revoked", current_status="revoked")])
    def test_an_already_handled_grant_is_not_an_alert(self, handled):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize(
            [None, violation], revoke_side_effect=handled
        )

        _drive_approve_to_finalize.alert.assert_not_called()
        notify_requester.assert_not_called()

    def test_a_transient_recheck_alerts_ops_and_does_not_revoke(self):
        transient = Transient("cannot read", reason_code="sandbox_gate_unavailable")
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize([None, transient])
        alert = _drive_approve_to_finalize.alert

        revoke.assert_not_called()
        alert.assert_called_once()
        assert alert.call_args.kwargs["reason"] == "sandbox_check_incomplete"
        detail = alert.call_args.kwargs["detail"]
        assert "req-1" in detail and NORMAL in detail and "checked manually" in detail
        assert "backstop" not in detail
        assert request.status == "approved"
        notify_requester.assert_called_once()

    def test_a_clean_recheck_sends_no_alert(self):
        _drive_approve_to_finalize([None, None])

        _drive_approve_to_finalize.alert.assert_not_called()

    def test_a_successful_revoke_sends_no_alert(self):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        _drive_approve_to_finalize([None, violation])

        _drive_approve_to_finalize.alert.assert_not_called()


def _drive_create_refusal(*, via_worker: bool, reclaim: bool = False, gate_transient: bool = False):
    """Run approve to the provider-create step with the pool closing in between.

    The approve-time gate (read 1) sees a normal account. The create-time gate
    refuses: in ``execute_assign_role`` on the direct path (read 2), or in the
    worker, whose answer is faked, on the worker path.
    """
    status = "processing" if reclaim else "pending"
    request = _request(account_id=NORMAL, status=status)
    if reclaim:
        request.processing_attempt_id = "old-attempt"
        request.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/default/revoke-req-1"
        request.scheduler_name = "revoke-req-1"
        request.expires_at = "2030-01-01T00:00:00+00:00"
    account = _account(NORMAL, pool=False)
    account["available_roles"] = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
    presenter = _Presenter()
    reads = [_account(NORMAL, pool=False)]
    # Plan 2: every attempt, a reclaim too, reads the catalog once more to cap its schedule at the lease end.
    reads.append(_account(NORMAL, pool=False))
    if via_worker:
        reads.append(_account(NORMAL, pool=False))
    elif gate_transient:
        reads.append(RuntimeError("throttled"))
    else:
        reads.append(_account(NORMAL, pool=True))

    def get_account(_account_id, **_kwargs):
        value = reads.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    def schedule(req, *_args):
        req.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/default/revoke-req-1"
        req.scheduler_name = "revoke-req-1"
        req.expires_at = "2030-01-01T00:00:00+00:00"

    worker_result = {"status": "failure", "success": False, "error": "sandbox_not_leased"}
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.evaluate_request", return_value=ALLOW),
        patch("src.core.approvals.get_account", return_value=account),
        patch(
            "src.core.approvals.get_provider",
            return_value=without_existing_assignment(MagicMock()),
        ),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
        patch("src.core.approvals._reclaimed_processing_safety_state", return_value=True),
        patch("src.core.approvals._provider_snapshot_kwargs", return_value={"region": None}),
        patch("src.core.approvals.cancel_revocation_schedule", return_value=True) as cancel,
        patch("src.core.approvals.transition_processing_request", return_value=True) as transition,
        patch("src.core.approvals.notify_reconciliation_operators") as alert,
        patch("src.core.approvals.audit.emit"),
        patch("src.services.dynamo.get_account", side_effect=get_account),
        patch("src.services.grant_execution.grant_worker_enabled", return_value=via_worker),
        patch("src.services.grant_execution.invoke_grant_worker", return_value=worker_result) as invoke,
        patch("src.core.approvals.send_request_result"),
    ):
        _approve(request, presenter)
    return request, presenter, cancel, transition, alert, invoke


class TestCreateTimeRefusalIsADefiniteNoGrant:
    """A sandbox refusal at the create step granted nothing: it must not be
    treated as an ambiguous outcome and left ``processing``."""

    @pytest.mark.parametrize("via_worker", [False, True], ids=["direct", "worker"])
    def test_a_first_attempt_is_recorded_failed_with_the_refusal_text_and_the_schedule_cancelled(self, via_worker):
        request, presenter, cancel, transition, alert, invoke = _drive_create_refusal(via_worker=via_worker)

        transition.assert_called_once()
        assert transition.call_args.kwargs["status"] == "failed"
        assert transition.call_args.kwargs.get("clear_schedule") is True
        cancel.assert_called_once()
        assert ("U_ADMIN", SENTENCE) in presenter.notify_actor_calls
        assert not any("sandbox_not_leased:" in text for _, text in presenter.notify_actor_calls)
        alert.assert_not_called()
        assert invoke.called is via_worker

    @pytest.mark.parametrize("via_worker", [False, True], ids=["direct", "worker"])
    def test_a_reclaim_whose_earlier_attempt_may_have_granted_keeps_the_schedule_and_alerts_ops(self, via_worker):
        request, presenter, cancel, transition, alert, invoke = _drive_create_refusal(
            via_worker=via_worker, reclaim=True
        )

        cancel.assert_not_called()
        transition.assert_not_called()
        alert.assert_called_once()
        assert alert.call_args.kwargs["reason"] == "sandbox_check_incomplete"
        detail = alert.call_args.kwargs["detail"]
        assert "req-1" in detail and "checked manually" in detail
        assert "convergence" not in detail  # the pass skips a `processing` row, so it must not be promised
        assert any(actor == "U_ADMIN" and "sandbox pool" in text for actor, text in presenter.notify_actor_calls)
        assert presenter.rendered

    def test_a_transient_gate_read_stays_retryable_and_is_not_recorded_failed(self):
        request, presenter, cancel, transition, alert, invoke = _drive_create_refusal(
            via_worker=False, gate_transient=True
        )

        transition.assert_not_called()
        cancel.assert_not_called()
        assert request.status == "processing"


class TestPostAssignRecheckMinors:
    def test_the_alert_reason_has_a_message_so_a_removed_key_cannot_hide_behind_a_patched_notifier(self):
        from src.services.ops_notify import OPERATOR_MESSAGES

        assert "sandbox_sweep_failed" in OPERATOR_MESSAGES
        assert "sandbox_check_incomplete" in OPERATOR_MESSAGES

    @pytest.mark.parametrize("handled", [NotFound("gone"), InvalidState("already revoked", current_status="revoked")])
    def test_the_stale_slack_copy_is_redrawn_when_the_grant_was_already_handled(self, handled):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize(
            [None, violation], revoke_side_effect=handled
        )

        assert presenter.rendered

    def test_the_stale_slack_copy_is_redrawn_when_the_revoke_failed(self):
        violation = PolicyViolation("sandbox_not_leased: " + SENTENCE)
        request, presenter, revoke, notify_requester = _drive_approve_to_finalize(
            [None, violation], revoke_side_effect=RuntimeError("provider down")
        )

        assert presenter.rendered

    def test_a_non_aws_finalize_pays_no_recheck_read(self):
        from src.core.approvals import _revoke_if_sandbox_closed

        request = _request(provider="tencent")
        with patch("src.services.dynamo.get_account") as read:
            assert _revoke_if_sandbox_closed(request, "U_ADMIN", MagicMock(), _Presenter()) is False

        read.assert_not_called()
