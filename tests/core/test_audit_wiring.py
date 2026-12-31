"""Audit emission is wired into every confirmed lifecycle transition.

These tests pin the action -> call-site contract that the read API later reads
back. Two properties are load-bearing and easy to regress:

* ``grant.revoked`` and ``grant.expired`` must stay distinct. ``core.grants
  .emit_access_ended`` is shared by manual revoke AND both expiry paths, so
  hanging the audit emit off that shared emitter would relabel every revoke as
  an expiry. The emits therefore live at the transition sites, not the emitter.
* Nothing may be emitted from an ambiguous-write / stale / provider-failure
  branch. An audit row asserting a grant that never happened is worse than a
  missing one.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.models.request import AccessRequest

import pytest

from tests.support.provider_stubs import without_existing_assignment

pytestmark = pytest.mark.usefixtures("stored_assignment_marks")


def _request(**overrides):
    request = AccessRequest(
        request_id="req-1",
        user_email="alice@acme.example",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="ReadOnly",
        justification="debugging",
        status="pending",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    for key, value in overrides.items():
        setattr(request, key, value)
    return request


def _account():
    return {
        "account_id": "900000001000",
        "account_name": "test-account",
        "cloud_provider": "tencent",
        "approval_required": True,
        "available_roles": [{"name": "ReadOnly", "time_limited": False}],
    }


def _actions(mock_emit):
    return [call.args[0] for call in mock_emit.call_args_list]


def _only(mock_emit, action):
    return next(c for c in mock_emit.call_args_list if c.args[0] == action)


class TestRequestCreatedEmission:
    """``request.created`` is emitted from resume_submission, never begin_submission."""

    @patch("src.core.requests.audit.emit")
    def test_resume_submission_emits_request_created(self, mock_emit):
        from src.core.requests import resume_submission

        stored = _request(source="web")
        resume_submission(MagicMock(), "req-1", _process=lambda *a, **k: stored)

        mock_emit.assert_called_once()
        call = mock_emit.call_args
        assert call.args[0] == "request.created"
        assert call.args[1] == "alice@acme.example"
        assert call.args[2] == "user"
        assert call.kwargs["request_id"] == "req-1"
        assert call.kwargs["provider"] == "tencent"
        assert call.kwargs["details"]["account_id"] == "900000001000"
        assert call.kwargs["details"]["role"] == "ReadOnly"
        assert call.kwargs["details"]["source"] == "web"

    @patch("src.core.requests.audit.emit")
    def test_actor_falls_back_to_slack_id_when_email_is_not_yet_known(self, mock_emit):
        from src.core.requests import resume_submission

        stored = _request(user_email="")
        resume_submission(MagicMock(), "req-1", _process=lambda *a, **k: stored)

        assert mock_emit.call_args.args[1] == "U123"

    @patch("src.core.requests.audit.emit")
    def test_legacy_absent_source_is_recorded_as_slack(self, mock_emit):
        from src.core.requests import resume_submission

        stored = _request(source=None)
        resume_submission(MagicMock(), "req-1", _process=lambda *a, **k: stored)

        assert mock_emit.call_args.kwargs["details"]["source"] == "slack"

    @patch("src.core.requests.audit.emit")
    def test_resume_submission_does_not_emit_for_missing_row(self, mock_emit):
        from src.core.requests import resume_submission

        assert resume_submission(MagicMock(), "req-1", _process=lambda *a, **k: None) is None
        mock_emit.assert_not_called()

    @patch("src.core.requests.audit.emit")
    def test_audit_failure_does_not_break_resume(self, mock_emit):
        from src.core.requests import resume_submission

        mock_emit.side_effect = RuntimeError("boom")
        stored = _request()

        result = resume_submission(MagicMock(), "req-1", _process=lambda *a, **k: stored)
        assert result is stored

    @patch("src.core.requests.audit.emit")
    def test_slack_path_default_actor_type_is_user(self, mock_emit):
        """Pins the Slack path's default: omitting actor/actor_type (as every
        Slack call site does) MUST still resolve actor_type to "user". This is
        the regression test for mutation (b) in the phase-4 duplicate-audit
        defect fix -- if the default were ever changed to something other
        than "user" (e.g. the principal's type), this must fail.
        """
        from src.core.requests import resume_submission

        stored = _request(source="slack")
        resume_submission(MagicMock(), "req-1", _process=lambda *a, **k: stored)

        assert mock_emit.call_args.args[1] == "alice@acme.example"
        assert mock_emit.call_args.args[2] == "user"

    @patch("src.core.requests.audit.emit")
    def test_explicit_actor_and_actor_type_override_the_default(self, mock_emit):
        """The write-API router passes its principal's real identity through
        create_request -> resume_submission; that value must win over the
        Slack-path default, not be silently discarded."""
        from src.core.requests import resume_submission

        stored = _request(source="api")
        resume_submission(
            MagicMock(),
            "req-1",
            actor="bot@acme.example",
            actor_type="api_key",
            _process=lambda *a, **k: stored,
        )

        assert mock_emit.call_args.args[1] == "bot@acme.example"
        assert mock_emit.call_args.args[2] == "api_key"

    @patch("src.core.requests.audit.emit")
    def test_begin_submission_never_emits(self, mock_emit):
        """Phase-2 R8: begin_submission does exactly ONE Dynamo call (3s ack budget)."""
        from src.core.requests import begin_submission

        stored = _request()
        begin_submission(
            request_id="req-1",
            submission_identity="ident",
            slack_user_id="U123",
            provider="tencent",
            account_id="900000001000",
            role="ReadOnly",
            justification="debugging",
            _persist=lambda provisional: (stored, True),
        )
        mock_emit.assert_not_called()


def _finalize(request, approver_id, *, approved=True, client=None, actor=None, actor_type=None):
    """Drive ``finalize_approval`` to (or past) the confirmed approved write.

    ``approved=False`` makes the terminal ``approved`` write return False, which
    is the branch that raises "approval finalization state changed" and lands in
    ``_recover_finalization_failure`` -- i.e. the manual-review path that must
    stay audit-free.

    ``scheduler_arn``/``expires_at`` are pre-set on the request so
    ``maybe_schedule_revocation`` is skipped; ``get_access_request`` returns the
    same object, whose ``finalization_attempt_id`` the engine itself sets to the
    claimed attempt id before the reload gate reads it back.

    ``actor``/``actor_type`` are optional and default to ``None`` so every
    pre-existing caller (which passes neither) is unaffected -- they exist
    only so Task 5's audit-actor tests can drive the new keyword through.
    """
    from src.core.approvals import finalize_approval

    request.status = "finalizing"
    request.scheduler_arn = "arn:aws:scheduler:::schedule/g/revoke-req-1"
    request.scheduler_name = "revoke-req-1"
    request.expires_at = "2026-08-09T21:00:00+00:00"

    def transition(_request_id, *, expected_statuses, status, **_kwargs):
        if status == "approved" and not approved:
            return False
        request.status = status
        return True

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.get_account", return_value=_account()),
        patch("src.core.approvals.update_request_schedule_metadata", return_value=True),
        patch("src.core.approvals.transition_request_status", side_effect=transition),
        patch("src.core.approvals.send_request_result"),
    ):
        request.finalization_attempt_id = "attempt-1"
        finalize_approval(request, approver_id, client or MagicMock(), actor_type=actor_type, actor=actor)
    return request


class TestApprovalEmission:
    @patch("src.core.approvals.audit.emit")
    def test_human_approval_emits_request_approved_and_grant_created(self, mock_emit):
        request = _finalize(_request(), "U_ADMIN")

        assert request.status == "approved"
        actions = _actions(mock_emit)
        assert "request.approved" in actions
        assert "request.auto_approved" not in actions
        assert "grant.created" in actions

        approved = _only(mock_emit, "request.approved")
        assert approved.args[1] == "U_ADMIN"
        assert approved.args[2] == "user"
        assert approved.kwargs["request_id"] == "req-1"
        assert approved.kwargs["provider"] == "tencent"
        assert approved.kwargs["details"]["requester"] == "alice@acme.example"
        # Request origin, consistent with request.denied / grant.revoked.
        assert approved.kwargs["details"]["source"] == "slack"

        created = _only(mock_emit, "grant.created")
        assert created.args[1] == "U_ADMIN"
        assert created.args[2] == "user"
        assert created.kwargs["details"]["role"] == "ReadOnly"
        assert created.kwargs["details"]["account_id"] == "900000001000"
        assert created.kwargs["details"]["expires_at"] == "2026-08-09T21:00:00+00:00"
        # Every action carries the request origin, so a `source=` filter over
        # the audit log cannot silently drop grant.created rows.
        assert created.kwargs["details"]["source"] == "slack"

    @patch("src.core.approvals.audit.emit")
    def test_grant_created_carries_the_request_origin_not_a_default(self, mock_emit):
        """A non-slack origin must survive onto grant.created, not fall back."""
        _finalize(_request(source="api"), "U_ADMIN")

        assert _only(mock_emit, "grant.created").kwargs["details"]["source"] == "api"
        assert _only(mock_emit, "request.approved").kwargs["details"]["source"] == "api"

    @patch("src.core.approvals.audit.emit")
    def test_system_approval_emits_auto_approved_with_system_actor(self, mock_emit):
        from src.core.approvals import SYSTEM_APPROVER_ID

        _finalize(_request(), SYSTEM_APPROVER_ID)

        actions = _actions(mock_emit)
        assert "request.auto_approved" in actions
        assert "request.approved" not in actions

        auto = _only(mock_emit, "request.auto_approved")
        assert auto.args[1] == "system"
        assert auto.args[2] == "system"
        # The grant is provisioned by the same system actor.
        created = _only(mock_emit, "grant.created")
        assert created.args[1] == "system"
        assert created.args[2] == "system"

    @patch("src.core.approvals.audit.emit")
    def test_explicit_actor_overrides_approver_id_in_the_audit_row(self, mock_emit):
        """Task 5: an api_key caller's ``approver_id`` (stored/displayed on the
        request record) stays the owner email, but the AUDIT actor must be the
        key_id so two keys owned by the same person are distinguishable in the
        audit trail. This is the discriminator for dropping the
        ``actor or approver_id`` fallback: approver_id and actor differ here,
        and neither is the sentinel, so a mutant that returned approver_id
        unconditionally would still pass every OTHER test in this file but
        fails this one.
        """
        request = _finalize(_request(), "bot-owner@acme.example", actor="key-abc123", actor_type="api_key")

        approved = _only(mock_emit, "request.approved")
        assert approved.args[1] == "key-abc123"
        assert approved.args[2] == "api_key"

        created = _only(mock_emit, "grant.created")
        assert created.args[1] == "key-abc123"
        assert created.args[2] == "api_key"
        # approver_id itself (stored/displayed identity) is untouched.
        assert request.approver_id == "bot-owner@acme.example"

    @patch("src.core.approvals.audit.emit")
    def test_actor_defaults_to_approver_id_when_omitted(self, mock_emit):
        """Every existing caller (Slack, and any headless caller that predates
        Task 5) omits ``actor`` entirely -- the audit row must keep recording
        ``approver_id`` exactly as before, unchanged.
        """
        _finalize(_request(), "U_ADMIN")

        approved = _only(mock_emit, "request.approved")
        assert approved.args[1] == "U_ADMIN"

    @patch("src.core.approvals.audit.emit")
    def test_system_sentinel_wins_over_an_explicit_actor(self, mock_emit):
        """The system sentinel must win UNCONDITIONALLY, even when a caller
        supplies an explicit ``actor`` -- nothing may relabel an
        auto-approval as a human or machine action. This is the
        discriminator for dropping sentinel precedence: a mutant that
        evaluated ``actor or approver_id`` BEFORE checking the sentinel would
        return "someone@else.com" here instead of "system", so it fails this
        test specifically (the existing sentinel test passes no actor, so it
        alone would not catch this mutation).
        """
        from src.core.approvals import SYSTEM_APPROVER_ID

        _finalize(_request(), SYSTEM_APPROVER_ID, actor="someone@else.com", actor_type="api_key")

        auto = _only(mock_emit, "request.auto_approved")
        assert auto.args[1] == "system"
        assert auto.args[2] == "system"

    @patch("src.core.approvals.audit.emit")
    def test_auto_approve_does_not_double_emit(self, mock_emit):
        """auto_approve delegates to approve -> finalize_approval: one approval event."""
        from src.core.approvals import auto_approve

        request = _request()
        account = _account()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}

        def transition(_request_id, *, expected_statuses, status, **_kwargs):
            if request.status not in expected_statuses:
                return False
            request.status = status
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
            patch("src.core.approvals.transition_request_status", side_effect=transition),
            patch("src.core.approvals.send_request_result"),
        ):
            assert auto_approve(MagicMock(), "req-1") is True

        approval_events = [
            action for action in _actions(mock_emit) if action in ("request.approved", "request.auto_approved")
        ]
        assert approval_events == ["request.auto_approved"]
        assert _actions(mock_emit).count("grant.created") == 1

    @patch("src.core.approvals.audit.emit")
    def test_approve_forwards_actor_through_the_terminal_grant_branch(self, mock_emit):
        """Task 5's real production path: an API/MCP caller invokes ``approve``
        (not ``finalize_approval`` directly, which every OTHER test in this
        class drives) on a ``pending`` request, which reaches the TERMINAL
        ``finalize_approval`` call at the bottom of ``approve`` after a fresh
        provider grant. This is the first of three sites that must forward
        ``actor`` -- see
        ``test_approve_forwards_actor_through_the_finalizing_resume_branch``
        and ``test_approve_forwards_actor_through_the_grant_pending_resume_branch``
        for the other two (the ``granted``/``finalizing`` resume branch and
        the ``grant_pending`` resume branch), which this test does NOT reach:
        a request that starts ``pending`` never enters either ``if`` branch
        near the top of ``approve``. Without all three tests, deleting
        ``actor=actor`` from any one of the three call sites leaves the full
        suite green, because every other caller either mocks ``approve``
        itself (``test_approvals_for_actor.py``, ``test_admin_actions.py``)
        or calls ``finalize_approval``/``process_grant_pending`` directly
        (this file's ``_finalize`` helper).
        """
        from src.core.approvals import approve

        request = _request()
        account = _account()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}

        def transition(_request_id, *, expected_statuses, status, **_kwargs):
            if request.status not in expected_statuses:
                return False
            request.status = status
            return True

        with (
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.approvals.claim_request_processing", return_value=True),
            patch("src.core.approvals.claim_request_finalization", return_value=True),
            patch("src.core.approvals.transition_processing_request", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_account", return_value=account),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch("src.core.approvals.persist_processing_grant_safety", return_value=True),
            patch("src.core.approvals.transition_request_status", side_effect=transition),
            patch("src.core.approvals.update_request_schedule_metadata", return_value=True),
            patch("src.core.approvals.send_request_result"),
        ):
            approve(
                request_id="req-1",
                approver_id="bot-owner@acme.example",
                client=MagicMock(),
                source="api",
                actor_type="api_key",
                actor="key-abc123",
            )

        approved = _only(mock_emit, "request.approved")
        assert approved.args[1] == "key-abc123"
        assert approved.args[2] == "api_key"
        created = _only(mock_emit, "grant.created")
        assert created.args[1] == "key-abc123"
        # approver_id (stored/displayed identity) is untouched.
        assert request.approver_id == "bot-owner@acme.example"

    @patch("src.core.approvals.audit.emit")
    def test_approve_forwards_actor_through_the_finalizing_resume_branch(self, mock_emit):
        """The second of the three forwarding sites: a request whose status
        is ALREADY ``finalizing`` (a lease was claimed by an earlier attempt
        that crashed before finishing) makes ``approve`` take the
        ``if request.status in ("granted", "finalizing")`` branch near the
        top and delegate directly to ``finalize_approval`` -- a completely
        different code path from the terminal-branch test above, which never
        reaches this ``if``. This test proves ``actor`` survives THAT
        delegation specifically.
        """
        from src.core.approvals import approve

        request = _request(status="finalizing")
        request.scheduler_arn = "arn:aws:scheduler:::schedule/g/revoke-req-1"
        request.scheduler_name = "revoke-req-1"
        request.expires_at = "2026-08-09T21:00:00+00:00"
        request.finalization_attempt_id = "attempt-1"

        def transition(_request_id, *, expected_statuses, status, **_kwargs):
            request.status = status
            return True

        with (
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.approvals.claim_request_finalization", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_account", return_value=_account()),
            patch("src.core.approvals.update_request_schedule_metadata", return_value=True),
            patch("src.core.approvals.transition_request_status", side_effect=transition),
            patch("src.core.approvals.send_request_result"),
        ):
            approve(
                request_id="req-1",
                approver_id="bot-owner@acme.example",
                client=MagicMock(),
                source="api",
                actor_type="api_key",
                actor="key-abc123",
            )

        approved = _only(mock_emit, "request.approved")
        assert approved.args[1] == "key-abc123"
        assert approved.args[2] == "api_key"
        created = _only(mock_emit, "grant.created")
        assert created.args[1] == "key-abc123"
        assert request.approver_id == "bot-owner@acme.example"

    def test_approve_forwards_actor_through_the_grant_pending_resume_branch(self):
        """The third forwarding site: a request whose status is already
        ``grant_pending`` makes ``approve`` delegate to
        ``process_grant_pending``, which -- unlike ``finalize_approval`` --
        emits NO audit row of its own (verified by grep: no ``_emit_*`` call
        anywhere in its body). There is therefore nothing observable on the
        audit trail to assert here; per the accepted convention for a
        pass-through with no observable side effect, this test asserts the
        one real, checkable fact instead: ``approve`` forwards the exact
        ``actor`` value into ``process_grant_pending``'s call, not that some
        audit row appears (there is none to appear).
        """
        from src.core.approvals import approve

        request = _request(
            status="grant_pending",
            processing_attempt_id="attempt-1",
            provider_operation_id="op-1",
            reconciliation_generation=0,
        )

        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.process_grant_pending") as mock_process,
        ):
            approve(
                request_id="req-1",
                approver_id="bot-owner@acme.example",
                client=MagicMock(),
                source="api",
                actor_type="api_key",
                actor="key-abc123",
            )

        mock_process.assert_called_once()
        assert mock_process.call_args.kwargs["actor"] == "key-abc123"
        assert mock_process.call_args.kwargs["actor_type"] == "api_key"
        assert mock_process.call_args.args[1] == "bot-owner@acme.example"

    @patch("src.core.approvals.audit.emit")
    def test_no_approval_or_grant_audit_when_the_terminal_write_fails(self, mock_emit):
        """The manual-review recovery branch must leave no audit trail."""
        request = _finalize(_request(), "U_ADMIN", approved=False)

        assert request.status != "approved"
        assert _actions(mock_emit) == []

    @patch("src.core.approvals.audit.emit")
    def test_no_audit_when_finalization_claim_is_lost(self, mock_emit):
        from src.core.approvals import finalize_approval

        request = _request(status="granted")
        with (
            patch("src.core.approvals.claim_request_finalization", return_value=False),
            patch("src.core.approvals.get_access_request", return_value=request),
        ):
            finalize_approval(request, "U_ADMIN", MagicMock())

        assert _actions(mock_emit) == []

    @patch("src.core.approvals.audit.emit")
    def test_approve_alone_emits_nothing_before_finalization(self, mock_emit):
        """approve()'s own confirmed transition is to `granted`, not `approved`."""
        from src.core.approvals import approve

        request = _request()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": True}

        with (
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.approvals.claim_request_processing", return_value=True),
            patch("src.core.approvals.transition_processing_request", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_account", return_value=_account()),
            patch("src.core.approvals.get_provider", return_value=provider),
            patch("src.core.approvals.finalize_approval") as finalize,
        ):
            approve(request_id="req-1", approver_id="U_ADMIN", client=MagicMock())

        finalize.assert_called_once()
        assert _actions(mock_emit) == []

    @patch("src.core.approvals.audit.emit")
    def test_no_grant_created_when_the_provider_declines(self, mock_emit):
        from src.core.approvals import approve

        request = _request()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.assign_role.return_value = {"success": False, "status": "failure"}

        with (
            patch("src.core.approvals.uuid4", return_value="attempt-1"),
            patch("src.core.approvals.claim_request_processing", return_value=True),
            patch("src.core.approvals.transition_processing_request", return_value=True),
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.get_account", return_value=_account()),
            patch("src.core.approvals.get_provider", return_value=provider),
        ):
            approve(request_id="req-1", approver_id="U_ADMIN", client=MagicMock())

        assert _actions(mock_emit) == []

    @patch("src.core.approvals.audit.emit")
    def test_denial_emits_request_denied(self, mock_emit):
        from src.core.approvals import deny

        # Distinct request-origin and action-surface so the two keys cannot be
        # confused for one another.
        request = _request(source="api")
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.deny_access_request", return_value=True),
            patch("src.core.approvals.get_account", return_value=_account()),
            patch("src.core.approvals.send_request_result"),
        ):
            deny(
                request_id="req-1",
                approver_id="U_ADMIN",
                reason="not needed",
                client=MagicMock(),
                source="web",
            )

        denied = _only(mock_emit, "request.denied")
        assert denied.args[1] == "U_ADMIN"
        assert denied.args[2] == "user"
        assert denied.kwargs["request_id"] == "req-1"
        assert denied.kwargs["provider"] == "tencent"
        assert denied.kwargs["details"]["reason"] == "not needed"
        assert denied.kwargs["details"]["requester"] == "alice@acme.example"
        # `source` is the request's origin on EVERY action; the surface that
        # drove this action is a separate key. Task 10 filters on these.
        assert denied.kwargs["details"]["source"] == "api"
        assert denied.kwargs["details"]["action_source"] == "web"
        assert "grant.created" not in _actions(mock_emit)

    @patch("src.core.approvals.audit.emit")
    def test_deny_forwards_actor_through_to_the_audit_row(self, mock_emit):
        """Task 5's real production path, mirroring
        ``test_approve_forwards_actor_through_to_the_audit_row``: calls the
        public ``deny`` entry point (not ``_emit_denial_audit`` directly), so
        this is the only test that exercises the ``actor`` positional
        forwarded from ``deny`` into ``_emit_denial_audit``'s 6th argument.
        """
        from src.core.approvals import deny

        request = _request(source="api")
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.deny_access_request", return_value=True),
            patch("src.core.approvals.get_account", return_value=_account()),
            patch("src.core.approvals.send_request_result"),
        ):
            deny(
                request_id="req-1",
                approver_id="bot-owner@acme.example",
                reason="not needed",
                client=MagicMock(),
                source="web",
                actor_type="api_key",
                actor="key-abc123",
            )

        denied = _only(mock_emit, "request.denied")
        assert denied.args[1] == "key-abc123"
        assert denied.args[2] == "api_key"
        # approver_id (stored/displayed identity) is untouched.
        assert request.approver_id == "bot-owner@acme.example"

    @patch("src.core.approvals.audit.emit")
    def test_no_denial_audit_when_the_claim_is_lost(self, mock_emit):
        from src.core.approvals import deny

        request = _request()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.deny_access_request", return_value=False),
            patch("src.core.approvals.send_request_result"),
        ):
            deny(
                request_id="req-1",
                approver_id="U_ADMIN",
                reason="not needed",
                client=MagicMock(),
            )

        assert _actions(mock_emit) == []


class TestRevokeEmission:
    def _revoke(self, mock_emit, **kwargs):
        from src.core.grants import revoke

        request = _request(status="granted", scheduler_arn=None, source="api")
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.revoke_role.return_value = {"success": True}

        with (
            patch("src.core.grants.get_access_request", return_value=request),
            patch("src.core.grants.get_provider", return_value=provider),
            patch("src.core.grants.revoke_request_for_actor", return_value=True),
            patch("src.core.grants.emit_access_ended"),
        ):
            return revoke("req-1", "U_ADMIN", "web", client=MagicMock(), **kwargs)

    @patch("src.core.grants.audit.emit")
    def test_revoke_emits_grant_revoked(self, mock_emit):
        self._revoke(mock_emit, reason="no longer needed")

        revoked = _only(mock_emit, "grant.revoked")
        assert revoked.args[1] == "U_ADMIN"
        assert revoked.args[2] == "user"
        assert revoked.kwargs["request_id"] == "req-1"
        assert revoked.kwargs["provider"] == "tencent"
        assert revoked.kwargs["details"]["account_id"] == "900000001000"
        assert revoked.kwargs["details"]["role"] == "ReadOnly"
        # Same two-key contract as request.denied: `source` is the request's
        # origin, `action_source` is the surface that drove the revoke.
        assert revoked.kwargs["details"]["source"] == "api"
        assert revoked.kwargs["details"]["action_source"] == "web"
        assert revoked.kwargs["details"]["reason"] == "no longer needed"

    @patch("src.core.grants.audit.emit")
    def test_revoke_records_a_machine_principals_actor_type(self, mock_emit):
        """An api_key admin revoking through the API must not be recorded as a
        human. core owns this emission, so the caller threads actor_type in as
        an argument rather than writing a second row -- and the FAILED
        counterpart (grant.revoke_failed, emitted by the route) already used
        the real actor_type, so without this the two halves of the same
        action family would disagree on actor vocabulary."""
        self._revoke(mock_emit, reason="incident over", actor_type="api_key")

        assert _only(mock_emit, "grant.revoked").args[2] == "api_key"

    @patch("src.core.grants.audit.emit")
    def test_revoke_defaults_to_user_for_every_pre_phase_4_caller(self, mock_emit):
        """actor_type is default-valued, so no existing caller changes."""
        self._revoke(mock_emit, reason="no longer needed")

        assert _only(mock_emit, "grant.revoked").args[2] == "user"

    @patch("src.core.grants.audit.emit")
    def test_revoke_never_emits_grant_expired(self, mock_emit):
        """emit_access_ended is shared with expiry -- mislabeling here is the trap."""
        self._revoke(mock_emit)

        assert _actions(mock_emit) == ["grant.revoked"]

    @patch("src.core.grants.audit.emit")
    def test_no_audit_when_the_provider_declines_the_revoke(self, mock_emit):
        from src.core.errors import Transient
        from src.core.grants import revoke

        request = _request(status="granted")
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.revoke_role.return_value = {"success": False}

        with (
            patch("src.core.grants.get_access_request", return_value=request),
            patch("src.core.grants.get_provider", return_value=provider),
            patch("src.core.grants.revoke_request_for_actor") as write,
            patch("src.core.grants.emit_access_ended"),
        ):
            try:
                revoke("req-1", "U_ADMIN", "web", client=MagicMock())
            except Transient:
                pass
            else:  # pragma: no cover - defensive
                raise AssertionError("expected Transient")

        write.assert_not_called()
        assert _actions(mock_emit) == []

    @patch("src.core.grants.audit.emit")
    def test_no_audit_when_the_conditional_write_loses_the_race(self, mock_emit):
        from src.core.errors import InvalidState
        from src.core.grants import revoke

        request = _request(status="granted")
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.revoke_role.return_value = {"success": True}

        with (
            patch("src.core.grants.get_access_request", return_value=request),
            patch("src.core.grants.get_provider", return_value=provider),
            patch("src.core.grants.revoke_request_for_actor", return_value=False),
            patch("src.core.grants.emit_access_ended"),
        ):
            try:
                revoke("req-1", "U_ADMIN", "web", client=MagicMock())
            except InvalidState:
                pass
            else:  # pragma: no cover - defensive
                raise AssertionError("expected InvalidState")

        assert _actions(mock_emit) == []


def _expiry_event():
    return {
        "request_id": "req-123",
        "account_id": "900000001000",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "cloud_provider": "tencent",
        "duration_hours": 12,
        "schedule_name": "revoke-req-123",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }


def _scheduled_request():
    return AccessRequest(
        request_id="req-123",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
        status="approved",
        created_at=datetime.now(timezone.utc).isoformat(),
        scheduler_arn="arn:aws:scheduler:::schedule/g/revoke-req-123",
        scheduler_name="revoke-req-123",
        expires_at="2026-07-14T08:00:00+00:00",
    )


class TestScheduledExpiryEmission:
    def _run(self, *, expired):
        """_get_slack_client is a re-export of
        src.services.slack_client.get_slack_client -- patch its globals
        (slack_sdk and the SSM token read), not app_revoke's (now-unused)
        slack_sdk import. Patching the stale target let this test's
        WebClient construction fall through to a real slack_sdk.WebClient
        and attempt a live outbound call to slack.com, silently swallowed
        by lambda_handler's notification try/except.

        Returns (result, slack_sdk_mock) so callers that reach the
        notification path (expired=True) can assert the mock was actually
        used, keeping this patch load-bearing."""
        import src.app_revoke as revoke_module

        provider = MagicMock()
        without_existing_assignment(provider)
        provider.revoke_role.return_value = {"success": True}
        slack_sdk = MagicMock()
        slack_sdk.WebClient.return_value = MagicMock()

        with (
            patch("src.app_revoke.get_config", return_value={"SLACK_BOT_TOKEN": "xoxb-test"}),
            patch("src.app_revoke.get_access_request", return_value=_scheduled_request()),
            patch("src.app_revoke.expire_request_for_matching_schedule", return_value=expired),
            patch("src.app_revoke.get_provider", return_value=provider),
            patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test"),
            patch("src.services.slack_client.slack_sdk", slack_sdk),
            patch("src.core.grants.get_account", return_value=_account()),
        ):
            result = revoke_module.lambda_handler(_expiry_event(), {})
        return result, slack_sdk

    @patch("src.core.audit.emit")
    def test_scheduled_expiry_emits_grant_expired(self, mock_emit):
        _, slack_sdk_mock = self._run(expired=True)
        slack_sdk_mock.WebClient.assert_called_once()

        expired = _only(mock_emit, "grant.expired")
        assert expired.args[1] == "system"
        assert expired.args[2] == "system"
        assert expired.kwargs["request_id"] == "req-123"
        assert expired.kwargs["provider"] == "tencent"
        assert expired.kwargs["details"]["account_id"] == "900000001000"
        assert expired.kwargs["details"]["role"] == "AdminPermissions"
        assert expired.kwargs["details"]["trigger"] == "scheduled_expiry"
        assert expired.kwargs["details"]["duration_hours"] == 12

    @patch("src.core.audit.emit")
    def test_stale_scheduled_expiry_does_not_emit(self, mock_emit):
        result, _ = self._run(expired=False)

        assert result["body"] == "stale"
        assert "grant.expired" not in _actions(mock_emit)


class TestReconciliationExpiryEmission:
    def _run(self, *, expired, source=None):
        from src.services.grant_reconciliation import _expire_reconciled_grant

        request = _scheduled_request()
        request.source = source
        request.status = "grant_pending"
        request.processing_attempt_id = "attempt-1"
        request.provider_operation_id = "op-1"
        request.reconciliation_generation = 0
        request.reconciliation_owner = "owner-1"

        provider = MagicMock()
        without_existing_assignment(provider)
        provider.revoke_role.return_value = {"success": True}

        with (
            patch(
                "src.services.grant_reconciliation.expire_grant_pending_after_reconciliation",
                return_value=expired,
            ),
            patch("src.core.grants.get_account", return_value=_account()),
        ):
            return _expire_reconciled_grant(request, provider, MagicMock())

    @patch("src.core.audit.emit")
    def test_reconciliation_expiry_emits_grant_expired(self, mock_emit):
        result = self._run(expired=True)

        assert result["result"] == "expired"
        expired = _only(mock_emit, "grant.expired")
        assert expired.args[1] == "system"
        assert expired.args[2] == "system"
        assert expired.kwargs["request_id"] == "req-123"
        assert expired.kwargs["provider"] == "tencent"
        assert expired.kwargs["details"]["account_id"] == "900000001000"
        assert expired.kwargs["details"]["role"] == "AdminPermissions"
        assert expired.kwargs["details"]["trigger"] == "reconciliation_expiry"
        # Present here (the full record is in scope) so a `source=` filter does
        # not drop reconciliation expiries.
        assert expired.kwargs["details"]["source"] == "slack"

    @patch("src.core.audit.emit")
    def test_reconciliation_expiry_carries_the_request_origin_not_a_default(self, mock_emit):
        self._run(expired=True, source="api")

        assert _only(mock_emit, "grant.expired").kwargs["details"]["source"] == "api"

    @patch("src.core.audit.emit")
    def test_stale_reconciliation_expiry_does_not_emit(self, mock_emit):
        result = self._run(expired=False)

        assert result["result"] == "stale"
        assert "grant.expired" not in _actions(mock_emit)

    @patch("src.core.audit.emit")
    def test_manual_review_branch_does_not_emit(self, mock_emit):
        """The manual-review guard bails out before any expiry is confirmed."""
        from src.services.grant_reconciliation import _expire_reconciled_grant

        request = _scheduled_request()
        request.scheduler_name = None  # forces the manual-review guard
        with patch(
            "src.services.grant_reconciliation._manual_review",
            return_value={"statusCode": 200, "result": "manual_review"},
        ) as manual_review:
            result = _expire_reconciled_grant(request, MagicMock(), MagicMock())

        manual_review.assert_called_once()
        assert result["result"] != "expired"
        assert _actions(mock_emit) == []

    @patch("src.core.audit.emit")
    def test_declined_provider_revoke_does_not_emit(self, mock_emit):
        """A provider that will not confirm the revoke leaves no expiry record."""
        from src.services.grant_reconciliation import _expire_reconciled_grant

        request = _scheduled_request()
        provider = MagicMock()
        without_existing_assignment(provider)
        provider.revoke_role.return_value = {"success": False}
        with (
            patch(
                "src.services.grant_reconciliation._manual_review",
                return_value={"statusCode": 200, "result": "manual_review"},
            ),
            patch("src.services.grant_reconciliation.expire_grant_pending_after_reconciliation") as write,
        ):
            result = _expire_reconciled_grant(request, provider, MagicMock())

        write.assert_not_called()
        assert result["result"] != "expired"
        assert _actions(mock_emit) == []
