from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.policies import RuleDecision
from src.models.request import AccessRequest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")


def _deny(rule_id="r_blk"):
    return RuleDecision(action="deny", rule_id=rule_id)


def _allow(rule_id="r_ok"):
    return RuleDecision(action="allow", rule_id=rule_id)


def _make_request(status="pending", permission="Billing", **overrides):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission=permission,
        justification="testing",
        status=status,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    for key, value in overrides.items():
        setattr(request, key, value)
    return request


def _make_account():
    return {
        "account_id": "900000001000",
        "account_name": "test-account",
        "cloud_provider": "tencent",
        "approval_required": True,
        "available_roles": [
            {"name": "AdminPermissions", "time_limited": True, "duration_hours": 12},
            {"name": "Billing", "time_limited": False},
        ],
    }


class _RecordingPresenter:
    """Presenter that records calls instead of touching Slack."""

    def __init__(self):
        self.notify_actor_calls = []
        self.replace_source_calls = []
        self.render_status_calls = []
        # Shared ordered log across every method, so tests can assert relative
        # call order (e.g. render_status before notify_actor) -- the
        # per-method lists above can't observe that on their own.
        self.call_log = []

    def notify_actor(self, actor_id, text):
        self.notify_actor_calls.append((actor_id, text))
        self.call_log.append(("notify_actor", actor_id, text))

    def replace_source(self, text, blocks):
        self.replace_source_calls.append((text, blocks))
        self.call_log.append(("replace_source", text, blocks))

    def render_status(self, request):
        self.render_status_calls.append(request)
        self.call_log.append(("render_status", request))

    def show_processing(self, request_id, approver_id):
        self.replace_source_calls.append(("processing", request_id))

    def show_finalizing(self, request_id, approver_id):
        self.replace_source_calls.append(("finalizing", request_id))

    def show_provider_failure(self, request_id):
        self.replace_source_calls.append(("provider_failure", request_id))

    def show_granted_pending_finalization(self, request_id):
        self.replace_source_calls.append(("granted_pending", request_id))

    def show_resolved(self, status, approver_id):
        self.replace_source_calls.append(("resolved", status))


class TestApproveIsBodyless:
    """The core engine drives the lifecycle without any Slack payload."""

    def test_approve_reaches_approved_with_no_slack_calls_but_the_result_dm(self):
        from src.core.approvals import approve

        request = _make_request()
        account = _make_account()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}
        client = MagicMock()

        def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
            if request.status not in expected_statuses:
                return False
            request.status = status
            return True

        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.approvals.claim_request_processing", return_value=True),
            patch("src.core.approvals.transition_processing_request", return_value=True),
            patch("src.core.approvals.claim_request_finalization", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_account", return_value=account),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch(
                "src.core.approvals.transition_request_status",
                side_effect=transition_request,
            ),
            patch("src.core.approvals.send_request_result") as notify_requester,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=client,
                presenter=presenter,
            )

        assert request.status == "approved"
        notify_requester.assert_called_once()
        # The engine never speaks Slack directly: every message goes through the
        # presenter, and the only client use is the requester result DM helper.
        assert client.chat_update.call_count == 0
        assert client.chat_postMessage.call_count == 0
        assert client.views_open.call_count == 0
        assert notify_requester.call_args.args[0] is client

    def test_approve_on_missing_request_notifies_actor_and_writes_nothing(self):
        from src.core.approvals import approve

        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=None),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.transition_request_status") as transition,
            patch("src.core.approvals.send_request_result") as notify_requester,
        ):
            approve(
                request_id="req-missing",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=presenter,
            )

        assert [actor for actor, _ in presenter.notify_actor_calls] == ["U_ADMIN"]
        claim.assert_not_called()
        transition.assert_not_called()
        notify_requester.assert_not_called()


class TestAutoApprove:
    def test_auto_approve_is_true_for_async_grant_pending_so_no_manual_fallback_double_posts(self):
        """Regression for the live double-post bug (2026-08-13): an async
        provider leaves the reload in grant_pending; auto_approve must still
        return True so route_approval skips the manual fallback.
        """
        from src.core.approvals import auto_approve

        grant_pending = _make_request(status="grant_pending")
        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as engine,
            patch("src.core.approvals.get_access_request", return_value=grant_pending),
        ):
            assert auto_approve(MagicMock(), "req-1") is True
        engine.assert_called_once()

    def test_auto_approve_is_false_and_reads_nothing_when_toggle_is_off(self):
        """auto_approve now always loads the request to read its persisted
        approval_mode (the two-gate fix): a toggle-off case no longer means
        "no load happens", it means "an absent mode falls back to the toggle,
        and the toggle is off, so the grant engine is never driven". Assert
        on the engine directly rather than the old load-count proxy.
        """
        from src.core.approvals import auto_approve

        request = _make_request()
        assert request.approval_mode is None

        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=False),
            patch("src.core.approvals.approve") as engine,
            patch("src.core.approvals.get_access_request", return_value=request),
        ):
            assert auto_approve(MagicMock(), "req-1") is False
        engine.assert_not_called()

    @pytest.mark.parametrize(
        "status, expected",
        [
            ("approved", True),  # terminal success
            ("granted", True),  # sync grant awaiting finalization
            ("finalizing", True),  # sync grant awaiting finalization
            ("grant_pending", True),  # async provider; reconciliation owns it (the live-bug state)
            ("processing", False),  # aborted attempt, no owner -- manual fallback
            ("pending", False),  # aborted attempt, no owner -- manual fallback
            ("failed", False),  # aborted attempt, no owner -- manual fallback
            ("denied", False),  # concurrent human denial
        ],
    )
    def test_auto_approve_decision_table_by_reloaded_status(self, status, expected):
        """Pins the full status vocabulary auto_approve's reload can observe."""
        from src.core.approvals import auto_approve

        request = _make_request(status=status)
        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as engine,
            patch("src.core.approvals.get_access_request", return_value=request),
        ):
            assert auto_approve(MagicMock(), "req-1") is expected
        engine.assert_called_once()

    def test_auto_approve_is_false_when_reload_returns_none(self):
        from src.core.approvals import auto_approve

        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve"),
            patch("src.core.approvals.get_access_request", return_value=None),
        ):
            assert auto_approve(MagicMock(), "req-1") is False

    def test_system_actor_persists_the_sentinel_approver_id(self):
        from src.core.approvals import SYSTEM_APPROVER_ID, auto_approve

        assert SYSTEM_APPROVER_ID == "auto-approve"

        request = _make_request()
        account = _make_account()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}

        def transition_request(_request_id, *, expected_statuses, status, **kwargs):
            if request.status not in expected_statuses:
                return False
            request.status = status
            request.approver_id = kwargs.get("approver_id")
            return True

        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=True),
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.approvals.claim_request_processing", return_value=True),
            patch("src.core.approvals.transition_processing_request", return_value=True),
            patch("src.core.approvals.claim_request_finalization", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_account", return_value=account),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch(
                "src.core.approvals.transition_request_status",
                side_effect=transition_request,
            ),
            patch("src.core.approvals.send_request_result"),
        ):
            assert auto_approve(MagicMock(), "req-1") is True

        assert request.status == "approved"
        assert request.approver_id == SYSTEM_APPROVER_ID


class TestProcessGrantPending:
    """A "Check grant status" click on a still-pending grant re-renders the
    source message with byte-identical blocks, so the click looks dead unless
    the actor also gets a private ephemeral acknowledgment.
    """

    def _make_fenced_request(self, **overrides):
        return _make_request(
            status="grant_pending",
            processing_attempt_id="attempt-1",
            provider_operation_id="op-1",
            reconciliation_generation=0,
            **overrides,
        )

    def test_incomplete_fencing_metadata_notifies_actor_after_rendering(self):
        from src.core.approvals import process_grant_pending

        request = _make_request(status="grant_pending")  # no fencing metadata at all
        presenter = _RecordingPresenter()
        client = MagicMock()

        process_grant_pending(request, "U_ADMIN", client, presenter)

        assert presenter.render_status_calls == [request]
        assert presenter.notify_actor_calls == [
            (
                "U_ADMIN",
                "This grant's status could not be re-checked automatically. Please contact an operator.",
            )
        ]
        # Ordering is load-bearing: notify_actor must not be able to run
        # before render_status, so a presenter failure in the ephemeral
        # notice can never prevent the re-render.
        assert [entry[0] for entry in presenter.call_log] == ["render_status", "notify_actor"]

    def test_manual_review_restart_failed_notifies_actor_after_rendering(self):
        from src.core.approvals import process_grant_pending

        request = self._make_fenced_request(reconciliation_manual_review_at="2026-08-25T00:00:00+00:00")
        presenter = _RecordingPresenter()
        client = MagicMock()

        with (
            patch(
                "src.core.approvals.restart_grant_reconciliation_after_manual_review",
                return_value=False,
            ),
            patch("src.core.approvals.get_access_request", return_value=None),
            patch("src.core.approvals.notify_reconciliation_operators") as notify_ops,
        ):
            process_grant_pending(request, "U_ADMIN", client, presenter)

        notify_ops.assert_called_once_with(client, reason="enqueue_failed")
        assert presenter.render_status_calls == [request]
        assert presenter.notify_actor_calls == [
            (
                "U_ADMIN",
                "Could not re-queue the grant status check. Operators have been notified.",
            )
        ]
        assert [entry[0] for entry in presenter.call_log] == ["render_status", "notify_actor"]

    def test_normal_path_enqueue_success_notifies_actor_after_rendering(self):
        from src.core.approvals import process_grant_pending

        request = self._make_fenced_request()
        presenter = _RecordingPresenter()
        client = MagicMock()

        with patch("src.core.approvals.enqueue_grant_reconciliation") as enqueue:
            process_grant_pending(request, "U_ADMIN", client, presenter)

        enqueue.assert_called_once_with(request.request_id, expected_generation=0)
        assert presenter.render_status_calls == [request]
        assert presenter.notify_actor_calls == [
            (
                "U_ADMIN",
                (
                    "Cloud grant is still in progress at the provider — the status check was re-queued. "
                    "This message will update when it completes."
                ),
            )
        ]
        assert [entry[0] for entry in presenter.call_log] == ["render_status", "notify_actor"]

    def test_normal_path_enqueue_exception_notifies_actor_after_rendering(self):
        from src.core.approvals import process_grant_pending

        request = self._make_fenced_request()
        presenter = _RecordingPresenter()
        client = MagicMock()

        with (
            patch(
                "src.core.approvals.enqueue_grant_reconciliation",
                side_effect=RuntimeError("boom"),
            ),
            patch("src.core.approvals.notify_reconciliation_operators") as notify_ops,
        ):
            process_grant_pending(request, "U_ADMIN", client, presenter)

        notify_ops.assert_called_once_with(client, reason="enqueue_failed")
        assert presenter.render_status_calls == [request]
        assert presenter.notify_actor_calls == [
            (
                "U_ADMIN",
                "Could not re-queue the grant status check. Operators have been notified.",
            )
        ]
        assert [entry[0] for entry in presenter.call_log] == ["render_status", "notify_actor"]


class TestDeny:
    def test_deny_rejects_an_empty_reason_without_writing(self):
        from src.core.approvals import deny

        with (
            patch("src.core.approvals.deny_access_request") as write,
            patch("src.core.approvals.get_access_request") as load,
        ):
            with pytest.raises(ValueError):
                deny(
                    request_id="req-1",
                    approver_id="U_ADMIN",
                    reason="   ",
                    client=MagicMock(),
                    presenter=_RecordingPresenter(),
                )
        write.assert_not_called()
        load.assert_not_called()

    def test_deny_rejects_an_overlong_reason_without_writing(self):
        from src.core.approvals import DENIAL_REASON_MAX_LENGTH, deny

        with (
            patch("src.core.approvals.deny_access_request") as write,
            patch("src.core.approvals.get_access_request") as load,
        ):
            with pytest.raises(ValueError):
                deny(
                    request_id="req-1",
                    approver_id="U_ADMIN",
                    reason="x" * (DENIAL_REASON_MAX_LENGTH + 1),
                    client=MagicMock(),
                    presenter=_RecordingPresenter(),
                )
        write.assert_not_called()
        load.assert_not_called()

    def test_deny_on_missing_request_notifies_actor_and_writes_nothing(self):
        from src.core.approvals import deny

        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=None),
            patch("src.core.approvals.deny_access_request") as write,
            patch("src.core.approvals.send_request_result") as notify_requester,
        ):
            deny(
                request_id="req-missing",
                approver_id="U_ADMIN",
                reason="not allowed",
                client=MagicMock(),
                presenter=presenter,
            )

        assert [actor for actor, _ in presenter.notify_actor_calls] == ["U_ADMIN"]
        write.assert_not_called()
        notify_requester.assert_not_called()


class TestProviderResultStatus:
    def test_status_success_with_success_true_is_success(self):
        from src.core.approvals import _provider_result_status

        result = {"status": "success", "success": True, "operation_id": "op-1"}
        assert _provider_result_status(result) == ("success", "op-1")

    def test_status_success_with_success_not_true_is_pending(self):
        from src.core.approvals import _provider_result_status

        result = {"status": "success", "success": False}
        assert _provider_result_status(result) == ("pending", None)

    def test_status_failure_with_success_false_is_failure(self):
        from src.core.approvals import _provider_result_status

        result = {"status": "failure", "success": False, "operation_id": "op-2"}
        assert _provider_result_status(result) == ("failure", "op-2")

    def test_status_failure_with_success_not_false_is_pending(self):
        from src.core.approvals import _provider_result_status

        result = {"status": "failure", "success": True}
        assert _provider_result_status(result) == ("pending", None)

    def test_status_pending_is_pending_regardless_of_success(self):
        from src.core.approvals import _provider_result_status

        result = {"status": "pending", "success": True, "operation_id": "op-3"}
        assert _provider_result_status(result) == ("pending", "op-3")

    def test_no_status_falls_back_to_success_flag_true(self):
        from src.core.approvals import _provider_result_status

        result = {"success": True, "operation_id": "op-4"}
        assert _provider_result_status(result) == ("success", "op-4")

    def test_no_status_falls_back_to_success_flag_false(self):
        from src.core.approvals import _provider_result_status

        result = {"success": False}
        assert _provider_result_status(result) == ("failure", None)

    def test_no_status_and_no_success_flag_is_pending(self):
        from src.core.approvals import _provider_result_status

        result = {}
        assert _provider_result_status(result) == ("pending", None)

    def test_non_dict_result_is_pending_with_no_operation_id(self):
        from src.core.approvals import _provider_result_status

        assert _provider_result_status(None) == ("pending", None)
        assert _provider_result_status("not-a-dict") == ("pending", None)

    def test_operation_id_must_be_non_empty_string(self):
        from src.core.approvals import _provider_result_status

        assert _provider_result_status({"status": "pending", "operation_id": ""}) == (
            "pending",
            None,
        )
        assert _provider_result_status({"status": "pending", "operation_id": 123}) == (
            "pending",
            None,
        )


class TestModeAuthorizesGrant:
    """Direct pins for _mode_authorizes_grant -- the named safety property of
    Phase 1's two-gate fix. The refusal direction matters most: an unknown or
    malformed approval_mode must never accidentally authorize a grant."""

    def test_workflow_prefix_with_no_id_is_refused(self):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant("workflow:") is False

    def test_workflow_prefix_with_an_id_authorizes(self):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant("workflow:wf_x") is True

    def test_policy_authorizes(self):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant("policy") is True

    def test_global_authorizes(self):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant("global") is True

    def test_manual_is_refused(self):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant("manual") is False

    def test_an_unrecognized_string_is_refused(self):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant("something_else") is False

    @pytest.mark.parametrize("value", [True, None, 123])
    def test_a_non_str_value_is_refused(self, value):
        from src.core.approvals import _mode_authorizes_grant

        assert _mode_authorizes_grant(value) is False


class TestApprovalTimeRulesRecheck:
    """A request whose rules would now DENY it must not be granted.

    Both eligibility gates (``core.requests.create_request`` and
    ``submission_delivery._resolve_submission_snapshot``) run when a request is
    FILED. Without a re-check here, a request already ``pending`` when the
    rules turn against it -- an account-wide deny rule (the old block's
    successor), a narrower deny, or a requester whose group drifted onto a
    deny path while pending -- would still be granted.

    Generalizes the 2026-08-20 block-only re-check (spec Sec.4): every deny
    outcome refuses approval now, not just an account-wide block. ``allow``
    and ``require_approval`` both proceed -- ``require_approval`` means "a
    human must click", and this IS the human clicking.
    """

    def test_a_denied_request_refuses_approval_and_grants_nothing(self):
        from src.core.approvals import approve

        request = _make_request()
        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=_deny()),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.transition_request_status") as transition,
            patch("src.core.approvals.get_provider") as get_provider,
            patch("src.core.approvals.send_request_result") as notify_requester,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=presenter,
            )

        # No lease claimed, no status transition, no provider call, no DM.
        claim.assert_not_called()
        transition.assert_not_called()
        get_provider.assert_not_called()
        notify_requester.assert_not_called()
        # The approver is TOLD, and the copy names the access rules.
        assert [actor for actor, _ in presenter.notify_actor_calls] == ["U_ADMIN"]
        message = presenter.notify_actor_calls[0][1]
        assert "access rules" in message
        assert "cannot be approved" in message

    def test_the_request_stays_pending_so_an_admin_can_still_deny_it(self):
        from src.core.approvals import approve

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=_deny()),
            patch("src.core.approvals.claim_request_processing"),
            patch("src.core.approvals.transition_request_status"),
            patch("src.core.approvals.send_request_result"),
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=_RecordingPresenter(),
            )

        # Not wedged mid-transition: still answerable by a human.
        assert request.status == "pending"

    def test_the_refusal_is_audited(self):
        from src.core.approvals import approve

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=_deny()),
            patch("src.core.approvals.claim_request_processing"),
            patch("src.core.approvals.transition_request_status"),
            patch("src.core.approvals.send_request_result"),
            patch("src.core.approvals.audit.emit") as emit,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=_RecordingPresenter(),
            )

        actions = [call.args[0] for call in emit.call_args_list]
        assert "request.approve_blocked" in actions

    def test_approve_blocked_is_a_registered_audit_action(self):
        # ACTIONS is a CLOSED allow-list and emit() logs-and-returns rather than
        # raising, so an unregistered action is audited NOWHERE in production
        # while a mocked-emit test still passes. Name kept for audit-vocabulary
        # continuity even though the trigger has generalized past account blocks.
        from src.core import audit

        assert "request.approve_blocked" in audit.ACTIONS

    def test_an_allowed_request_still_approves_normally(self):
        """The byte-identical happy path -- the regression guard that matters."""
        from src.core.approvals import approve

        request = _make_request()
        account = _make_account()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}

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
            patch("src.core.approvals.evaluate_request", return_value=_allow()),
            patch("src.core.approvals.get_account", return_value=account),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch(
                "src.core.approvals.transition_request_status",
                side_effect=transition_request,
            ),
            patch("src.core.approvals.send_request_result"),
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=_RecordingPresenter(),
            )

        assert request.status == "approved"

    def test_a_require_approval_request_still_approves_normally(self):
        """``require_approval`` means "a human must click" -- this IS that click.

        A typo that narrows the refusal condition to ``!= "allow"`` (instead of
        ``== "deny"``) would refuse every require_approval request; this pins
        the distinction as an explicit case, not a parametrize tail.
        """
        from src.core.approvals import approve

        request = _make_request()
        account = _make_account()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}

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
            patch(
                "src.core.approvals.evaluate_request",
                return_value=RuleDecision(action="require_approval", rule_id="r_ra"),
            ),
            patch("src.core.approvals.get_account", return_value=account),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch(
                "src.core.approvals.transition_request_status",
                side_effect=transition_request,
            ),
            patch("src.core.approvals.send_request_result"),
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=_RecordingPresenter(),
            )

        assert request.status == "approved"

    def test_a_failed_recheck_read_refuses_rather_than_escaping(self):
        """The re-check reads the ruleset document (and possibly SCIM/group
        rows); an uncaught error here would be an unhandled 500 on the web
        route (it catches only CoreError) and NOTHING on the Slack click path
        (no try/except there). Fails closed."""
        from src.core.approvals import approve

        request = _make_request()
        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch(
                "src.core.approvals.evaluate_request",
                side_effect=RuntimeError("dynamo unavailable"),
            ),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.get_provider") as get_provider,
            patch("src.core.approvals.send_request_result") as notify_requester,
        ):
            # Must NOT raise: the engine's contract is to notify and return.
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=presenter,
            )

        claim.assert_not_called()
        get_provider.assert_not_called()
        notify_requester.assert_not_called()
        assert request.status == "pending"
        assert [actor for actor, _ in presenter.notify_actor_calls] == ["U_ADMIN"]
        assert "Could not verify" in presenter.notify_actor_calls[0][1]

    def test_the_audit_row_keys_the_permission_as_role_and_carries_the_rule_id(self):
        """Every other emitter on the platform keys request.permission as
        details["role"]; an audit query on that key must not miss these rows.
        ``rule_id`` is new: it identifies which rule (or None, for the
        pre-walk unresolvable-requester deny) produced the refusal."""
        from src.core.approvals import approve

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=_deny(rule_id="r_blk")),
            patch("src.core.approvals.claim_request_processing"),
            patch("src.core.approvals.send_request_result"),
            patch("src.core.approvals.audit.emit") as emit,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=_RecordingPresenter(),
            )

        call = next(c for c in emit.call_args_list if c.args[0] == "request.approve_blocked")
        assert call.kwargs["details"]["role"] == "Billing"
        assert call.kwargs["details"]["rule_id"] == "r_blk"
        assert "permission" not in call.kwargs["details"]

    def test_a_requester_who_drifted_onto_a_deny_path_while_pending_is_refused(self):
        """NEW hardening vs. the 2026-08-20 block-only decision: a narrower
        deny -- e.g. the requester's group moved under a deny rule between
        submission and approval -- refuses too, not just an account-wide
        block. Pinned explicitly so this semantic change is asserted, not
        incidental to the deny-refusal tests above."""
        from src.core.approvals import approve

        request = _make_request()
        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch(
                "src.core.approvals.evaluate_request",
                return_value=RuleDecision(action="deny", rule_id="r_group_drift"),
            ),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.send_request_result") as notify_requester,
            patch("src.core.approvals.audit.emit") as emit,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=presenter,
            )

        claim.assert_not_called()
        notify_requester.assert_not_called()
        assert request.status == "pending"
        call = next(c for c in emit.call_args_list if c.args[0] == "request.approve_blocked")
        assert call.kwargs["details"]["rule_id"] == "r_group_drift"

    def test_a_deprovisioned_requester_is_refused(self):
        """A requester deprovisioned while their request sat pending re-checks
        as DENY (``evaluate_request`` returns ``RuleDecision(action="deny",
        rule_id=None)`` pre-walk for an unresolvable requester) -- accepted
        hardening, same refusal class as a drifted group, distinct in that
        ``rule_id`` is None rather than naming a rule."""
        from src.core.approvals import approve

        request = _make_request()
        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch(
                "src.core.approvals.evaluate_request",
                return_value=RuleDecision(action="deny", rule_id=None),
            ),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.send_request_result") as notify_requester,
            patch("src.core.approvals.audit.emit") as emit,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=presenter,
            )

        claim.assert_not_called()
        notify_requester.assert_not_called()
        assert request.status == "pending"
        call = next(c for c in emit.call_args_list if c.args[0] == "request.approve_blocked")
        assert call.kwargs["details"]["rule_id"] is None

    def test_a_none_rule_id_survives_the_real_audit_emit_into_the_written_item(self):
        """The test above patches ``audit.emit`` itself, so ``emit``'s own
        validation/coercion (``_coerce``, the ``if details:`` truthy gate)
        never actually ran against a ``details`` dict containing a ``None``
        value -- a dropped-or-rejected key there would audit the
        deprovisioned-requester case with no ``rule_id`` in production while
        that mocked-emit test still passed. This patches only the durable
        write (``put_audit_event``, same seam ``conftest._stub_audit_put``
        uses suite-wide) so ``emit``'s real logic runs, and asserts the key
        survives into the item DynamoDB would actually receive."""
        from src.core.approvals import approve

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch(
                "src.core.approvals.evaluate_request",
                return_value=RuleDecision(action="deny", rule_id=None),
            ),
            patch("src.core.approvals.claim_request_processing"),
            patch("src.core.approvals.send_request_result"),
            patch("src.core.audit.put_audit_event") as put_audit_event,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=_RecordingPresenter(),
            )

        item = next(
            c.args[0] for c in put_audit_event.call_args_list if c.args[0]["action"] == "request.approve_blocked"
        )
        assert "rule_id" in item["details"]
        assert item["details"]["rule_id"] is None

    def test_a_blank_user_email_is_refused_through_the_real_evaluate_request(self):
        """New dependency introduced by this task: the re-check now reads
        ``request.user_email``, where the old block-only check read only
        ``cloud_provider``/``account_id``. ``build_provisional`` (both the
        Slack and api/web/mcp submission paths) durably persists
        ``status="pending"`` with ``user_email=""`` BEFORE the lazy resolver
        (``_resolve_submission_snapshot``) proves the email non-empty and
        writes the resolved value -- ``AccessRequest.create`` hardcodes
        ``status="pending"`` independent of ``submission_delivery_status``,
        which is a separate field ``approve()`` never gates on. So a request
        genuinely CAN reach ``approve()`` with a blank ``user_email`` (e.g. a
        headless caller racing the initializing window with a request_id it
        derived itself).

        This does not run through the mocked seam: it exercises the REAL
        ``evaluate_request`` (only its collaborators -- the ruleset/SCIM
        reads -- are stubbed, via the autouse conftest fixtures), to prove
        the fail-closed behavior empirically rather than asserting it by
        construction. ``_normalize_email("")`` -> ``None`` ->
        ``group_ids_for`` -> ``None`` -> the same pre-walk
        ``RuleDecision(action="deny", rule_id=None)`` as an unresolvable
        requester -- refusing is strictly safer than the old block-only
        check, which had no email dependency at all and would have let this
        request proceed to ``claim_request_processing``.
        """
        from src.core.approvals import approve

        request = _make_request()
        request.user_email = ""
        presenter = _RecordingPresenter()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.claim_request_processing") as claim,
            patch("src.core.approvals.send_request_result") as notify_requester,
            patch("src.core.approvals.audit.emit") as emit,
        ):
            approve(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
                presenter=presenter,
            )

        claim.assert_not_called()
        notify_requester.assert_not_called()
        assert request.status == "pending"
        # Discriminates the DENY branch from the READ-FAILURE branch, which
        # satisfies all three assertions above too (it also never claims, never
        # notifies the requester, and never advances status) but takes a
        # completely different code path: it neither audits nor names the
        # access rules in its copy. Without this, a signature mismatch or a
        # conftest shape change that made the real evaluate_request raise
        # would pass this test while proving nothing about the pre-walk deny.
        message = presenter.notify_actor_calls[0][1]
        assert "denied by the current access rules" in message
        call = next(c for c in emit.call_args_list if c.args[0] == "request.approve_blocked")
        assert call.kwargs["details"]["rule_id"] is None


class TestApproveForActorRejectsADeniedRequest:
    """``approve_for_actor`` promises "raises instead of going silent".

    ``approve`` notifies-and-returns for a rules-denied request, which is
    right for the Slack click path. But a headless caller (web route, MCP
    tool) would read HTTP 200 / status "pending" as SUCCESS -- an agent could
    retry forever. So the wrapper pre-checks the re-check and raises, as it
    does for a bad status.
    """

    def test_it_raises_instead_of_returning_a_pending_record(self):
        from src.core.approvals import approve_for_actor
        from src.core.errors import InvalidState

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=_deny()),
            patch("src.core.approvals.approve") as inner,
            pytest.raises(InvalidState) as caught,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
            )

        assert caught.value.current_status == "pending"
        # "access rules" discriminates this from the earlier status-routing
        # InvalidState raised above (before ``request.status not in
        # APPROVE_PERMITTED_STATUSES``), which also carries
        # ``current_status == "pending"`` for a permitted-but-wrong-shape
        # status and would otherwise satisfy the assertion above for the
        # wrong reason.
        assert "access rules" in str(caught.value)
        # It must refuse BEFORE delegating, so no lease is taken.
        inner.assert_not_called()

    def test_an_unreadable_ruleset_raises_a_core_error_not_a_client_error(self):
        """FAIL CLOSED, as a CoreError the API layer already handles.

        The identical read inside ``approve`` is wrapped for this reason: an
        uncaught botocore ClientError surfaces as an unhandled 500 on the web
        route, which catches only CoreError. Wrapping it there was not enough --
        this pre-check runs BEFORE delegating, so a DynamoDB blip escaped HERE
        and never reached the wrapped call one frame down.

        ``Transient`` (code "transient" -> HTTP 503) rather than InvalidState
        (409): we did not determine the request IS denied, only that we could
        not tell, so the honest answer is "retry". Raising (not
        notify-and-return, which is what ``approve`` correctly does for the
        Slack click path) is this wrapper's whole contract.
        """
        from src.core.approvals import approve_for_actor
        from src.core.errors import CoreError, Transient

        request = _make_request()
        blip = Exception("ProvisionedThroughputExceededException")
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", side_effect=blip),
            patch("src.core.approvals.approve") as inner,
            pytest.raises(Transient) as caught,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
            )

        # A CoreError subclass -- NOT the bare botocore-shaped error, which the
        # web route's CoreError handler would miss entirely.
        assert isinstance(caught.value, CoreError)
        assert caught.value.code == "transient"
        assert caught.value.reason_code == "rules_recheck_failed"
        # Never proceed on an unreadable ruleset.
        inner.assert_not_called()

    def test_an_allowed_request_still_delegates(self):
        from src.core.approvals import approve_for_actor

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=_allow()),
            patch("src.core.approvals.approve") as inner,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
            )

        inner.assert_called_once()

    def test_a_require_approval_request_still_delegates(self):
        """Same distinction as the Slack path: require_approval proceeds --
        this IS the human clicking."""
        from src.core.approvals import approve_for_actor

        request = _make_request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch(
                "src.core.approvals.evaluate_request",
                return_value=RuleDecision(action="require_approval", rule_id="r_ra"),
            ),
            patch("src.core.approvals.approve") as inner,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="U_ADMIN",
                client=MagicMock(),
            )

        inner.assert_called_once()
