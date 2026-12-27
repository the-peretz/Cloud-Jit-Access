from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.core.errors import ProviderDisabled
from src.models.request import AccessRequest


class Presenter:
    def __init__(self):
        self.messages = []

    def notify_actor(self, actor, text):
        self.messages.append((actor, text))

    def show_processing(self, *_args):
        pass

    def show_provider_failure(self, *_args):
        pass

    def render_status(self, *_args):
        pass


@pytest.mark.parametrize(
    "reclaiming,reuse,expected_reason",
    [(False, False, "provider_disabled_grant_refused"), (True, False, "provider_disabled_grant_refused")],
)
def test_legacy_reclaim_without_safety_is_treated_as_fresh(reclaiming, reuse, expected_reason):
    request = MagicMock(cloud_provider="aws-gov", expires_at="soon")
    client, presenter = MagicMock(), MagicMock()
    with (
        patch.object(approvals, "_record_provider_failure") as fail,
        patch.object(approvals, "notify_reconciliation_operators") as notify,
    ):
        approvals._handle_provider_disabled_create(
            request,
            approver_id="U1",
            attempt_id="a1",
            client=client,
            presenter=presenter,
            reclaiming_processing=reclaiming,
            reuse_safety=reuse,
        )
    fail.assert_called_once()
    notify.assert_called_once_with(client, reason=expected_reason)


def test_reclaim_with_reused_safety_stays_processing_and_cancels_nothing():
    request = MagicMock(cloud_provider="aws-gov", expires_at="soon")
    client, presenter = MagicMock(), MagicMock()
    with (
        patch.object(approvals, "_record_provider_failure") as fail,
        patch.object(approvals, "notify_reconciliation_operators") as notify,
    ):
        approvals._handle_provider_disabled_create(
            request,
            approver_id="U1",
            attempt_id="a1",
            client=client,
            presenter=presenter,
            reclaiming_processing=True,
            reuse_safety=True,
        )
    fail.assert_not_called()
    notify.assert_called_once_with(client, reason="provider_disabled_uncertain_grant")
    presenter.render_status.assert_called_once_with(request)


def test_2b_copy_without_expiry_omits_the_expiry_clause():
    request = MagicMock(cloud_provider="aws-gov", expires_at=None)
    client, presenter = MagicMock(), MagicMock()
    with patch.object(approvals, "notify_reconciliation_operators"):
        approvals._handle_provider_disabled_create(
            request,
            approver_id="U1",
            attempt_id="a1",
            client=client,
            presenter=presenter,
            reclaiming_processing=True,
            reuse_safety=True,
        )
    message = presenter.notify_actor.call_args.args[1]
    assert message == (
        "AWS GovCloud is currently disabled. An earlier attempt for this request may already have granted access. "
        "Approve again after re-enable to finish."
    )
    assert "Nothing was granted" not in message


def test_2b_copy_includes_expiry_clause():
    request = MagicMock(cloud_provider="aws-gov", expires_at="2030-01-01T00:00:00+00:00")
    client, presenter = MagicMock(), MagicMock()
    with patch.object(approvals, "notify_reconciliation_operators"):
        approvals._handle_provider_disabled_create(
            request,
            approver_id="U1",
            attempt_id="a1",
            client=client,
            presenter=presenter,
            reclaiming_processing=True,
            reuse_safety=True,
        )
    assert presenter.notify_actor.call_args.args[1] == (
        "AWS GovCloud is currently disabled. An earlier attempt for this request may already have granted access; "
        "it stays scheduled to expire at 2030-01-01T00:00:00+00:00. Approve again after re-enable to finish."
    )


def test_default_failure_copy_is_unchanged():
    import inspect

    assert inspect.signature(approvals._record_provider_failure).parameters["actor_message"].default == (
        "Access could not be granted. Retry approval or deny the request."
    )


def test_new_ops_reasons_have_their_exact_messages():
    from src.services import ops_notify

    assert ops_notify.OPERATOR_MESSAGES["provider_disabled_uncertain_grant"] == (
        "A disabled cloud provider refused a retried grant whose earlier attempt may have granted access. "
        "Its safety schedule is kept; operator review is required."
    )
    assert ops_notify.OPERATOR_MESSAGES["provider_disabled_grant_refused"] == (
        "A cloud grant was refused because its provider is disabled. Nothing was granted."
    )
    client = MagicMock()
    with patch.object(ops_notify, "get_config_value", side_effect=["#ops", []]):
        assert ops_notify.notify_operators(client, reason="provider_disabled_grant_refused") is True
    client.chat_postMessage.assert_called_once_with(
        channel="#ops",
        text="A cloud grant was refused because its provider is disabled. Nothing was granted.",
    )


@pytest.mark.parametrize("refusal_shape", ["caller", "worker"])
@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_approve_fresh_provider_refusal_fails_cancels_and_never_grant_pending(refusal_shape, aws_gov_flag_state):
    from src.app_grant_worker import PROVIDER_DISABLED_RESULT_ERROR

    assert aws_gov_flag_state == "on"
    request = AccessRequest(
        request_id="req-fresh-refusal",
        user_email="user@example.com",
        slack_user_id="U1",
        account_id="123456789012",
        cloud_provider="aws-gov",
        permission="ReadOnly",
        justification="test",
        status="pending",
        created_at="2026-09-28T10:00:00+00:00",
    )
    schedule_arn = "arn:aws:scheduler:us-east-1:123456789012:schedule/default/revoke-req-fresh-refusal"
    presenter = Presenter()
    client = MagicMock()
    with (
        patch.object(approvals, "get_access_request", return_value=request),
        patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
        patch.object(approvals, "claim_request_processing", return_value=True),
        patch.object(
            approvals,
            "get_account",
            return_value={
                "account_id": "123456789012",
                "account_name": "Gov account",
                "cloud_provider": "aws-gov",
                "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
            },
        ),
        patch.object(approvals, "get_provider", return_value=MagicMock()),
        patch.object(approvals, "maybe_schedule_revocation") as schedule,
        patch.object(approvals, "persist_processing_grant_safety", return_value=True),
        patch.object(approvals, "cancel_revocation_schedule", return_value=True) as cancel,
        patch.object(approvals, "transition_processing_request") as transition,
        patch.object(approvals, "notify_reconciliation_operators"),
        patch.object(approvals, "send_request_result"),
        patch.object(
            approvals,
            "execute_assign_role",
            side_effect=(
                ProviderDisabled("aws-gov", "grant_create", "AWS GovCloud") if refusal_shape == "caller" else None
            ),
            **({} if refusal_shape == "caller" else {}),
        ) as execute,
    ):
        schedule.side_effect = lambda req, *_args: (
            setattr(req, "scheduler_arn", schedule_arn),
            setattr(req, "scheduler_name", "revoke-req-fresh-refusal"),
            setattr(req, "expires_at", "2026-09-29T22:00:00+00:00"),
        )

        def fail_transition(_request_id, *, status, clear_schedule=False, **_kwargs):
            request.status = status
            if clear_schedule:
                request.scheduler_arn = None
                request.scheduler_name = None
                request.expires_at = None
            return True

        transition.side_effect = fail_transition
        if refusal_shape == "worker":
            execute.return_value = {"status": "failure", "success": False, "error": PROVIDER_DISABLED_RESULT_ERROR}
        approvals.approve(
            request_id=request.request_id,
            approver_id="U_ADMIN",
            client=client,
            presenter=presenter,
        )

    assert execute.call_count == 1
    cancel.assert_called_once_with(schedule_arn)
    transition.assert_called_once()
    assert transition.call_args.kwargs["status"] == "failed"
    assert transition.call_args.kwargs["clear_schedule"] is True
    assert request.status != "grant_pending"
    assert request.status == "failed"
    assert (request.scheduler_arn, request.scheduler_name, request.expires_at) == (None, None, None)
    assert presenter.messages == [
        (
            "U_ADMIN",
            "AWS GovCloud is currently disabled. Nothing was granted; approve again after it is re-enabled.",
        )
    ]
