from unittest.mock import MagicMock, patch

import pytest

from tests.core.test_approvals_failure_copy_sync import _row, _click_presenter, engine_seams
from src.core import approvals


def _scheduled_row():
    row = _row()
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-r-1"
    row.expires_at = "2026-10-08T00:00:00+00:00"
    row.grant_expiry_due_at = "2026-10-08T00:00:00+00:00"
    return row


@pytest.mark.parametrize("flag", ["true", None])
@pytest.mark.parametrize("kind", ["click", "stored"])
def test_scheduled_decline_flag_states_preserve_or_clear_schedule(monkeypatch, flag, kind):
    from src.services.approval_presenter import stored_copies_presenter

    if flag is None:
        monkeypatch.delenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", raising=False)
    else:
        monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", flag)
    row, client = _scheduled_row(), MagicMock()
    if kind == "click":
        presenter, respond = _click_presenter(client)
    else:
        presenter, respond = stored_copies_presenter(client), None
    durable = {}
    with engine_seams(row, durable), patch.object(approvals, "cancel_revocation_schedule", return_value=True) as cancel:
        approvals.approve(request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack")

    if flag:
        cancel.assert_not_called()
        assert "clear_schedule" not in durable
        assert (row.scheduler_arn, row.scheduler_name, row.expires_at, row.grant_expiry_due_at) == (
            "arn:schedule",
            "revoke-r-1",
            "2026-10-08T00:00:00+00:00",
            "2026-10-08T00:00:00+00:00",
        )
        views = [str(call.kwargs["blocks"]) for call in client.chat_update.call_args_list]
        if respond is not None:
            views.append(
                str(
                    next(
                        call.kwargs["blocks"]
                        for call in reversed(respond.call_args_list)
                        if call.kwargs.get("replace_original") is True
                    )
                )
            )
        assert views and all("approve_request" not in view for view in views)
    else:
        cancel.assert_called_once_with("arn:schedule")
        assert durable.get("clear_schedule") is True, repr(durable)
        assert (row.scheduler_arn, row.scheduler_name, row.expires_at, row.grant_expiry_due_at) == (
            None,
            None,
            None,
            None,
        )
        views = [str(call.kwargs["blocks"]) for call in client.chat_update.call_args_list]
        if respond is not None:
            views.append(
                str(
                    next(
                        call.kwargs["blocks"]
                        for call in reversed(respond.call_args_list)
                        if call.kwargs.get("replace_original") is True
                    )
                )
            )
        assert views and all("approve_request" in view for view in views)


def test_killed_keep_schedule_flag_clears_on_approve(monkeypatch):
    from src.core import flags, kill_switches

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == "grants.keep_schedule_on_decline")
    row, client = _scheduled_row(), MagicMock()
    presenter, _respond = _click_presenter(client)
    durable = {}
    with engine_seams(row, durable), patch.object(approvals, "cancel_revocation_schedule", return_value=True) as cancel:
        approvals.approve(request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack")
    kill_switches.reset_cache()
    cancel.assert_called_once_with("arn:schedule")
    assert durable.get("clear_schedule") is True, repr(durable)
    assert row.scheduler_arn is None


def test_ambiguous_kept_schedule_failure_write_is_recognized(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    request = _scheduled_row()
    request.processing_attempt_id = "attempt-1"
    durable = _scheduled_row()
    durable.status = "failed"
    durable.processing_attempt_id = "attempt-1"
    presenter = MagicMock()
    with (
        patch.object(approvals, "transition_processing_request", side_effect=RuntimeError("timeout")),
        patch.object(approvals, "get_access_request", return_value=durable),
        patch.object(approvals, "_sync_copies"),
    ):
        assert approvals._record_provider_failure(
            request.request_id,
            "U_ADMIN",
            "attempt-1",
            MagicMock(),
            presenter,
            scheduler_arn=request.scheduler_arn,
            request=request,
            schedule_kept=True,
        )
    presenter.render_status.assert_called_once_with(request)


def test_decline_after_create_keeps_schedule_and_renders_nonretryable_failure(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    row, client = _row(), MagicMock()
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-r-1"
    row.expires_at = "2026-10-08T00:00:00+00:00"
    presenter, respond = _click_presenter(client)
    durable = {}
    with engine_seams(row, durable), patch.object(approvals, "cancel_revocation_schedule") as cancel:
        # The normal seam's transition records status while preserving schedule fields.
        approvals.approve(
            request_id="r-1",
            approver_id="U_ADMIN",
            client=client,
            presenter=presenter,
            source="slack",
        )
    cancel.assert_not_called()
    assert durable["status"] == "failed"
    assert row.scheduler_arn and row.scheduler_name and row.expires_at
    actor_call = next(call for call in respond.call_args_list if call.kwargs.get("replace_original") is False)
    assert actor_call.kwargs["text"] == approvals.DECLINED_AFTER_CREATE_MESSAGE
    assert "cannot be retried" in str(respond.call_args_list[-1].kwargs["blocks"])


def test_decline_message_is_defined():
    assert approvals.DECLINED_AFTER_CREATE_MESSAGE == (
        "Access could not be granted. This request cannot be retried; "
        "deny it and ask the requester to submit a new one."
    )


def test_provider_disabled_still_cancels_kept_schedule_when_flag_is_on(monkeypatch):
    from src.core.errors import ProviderDisabled

    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    row, client = _row(), MagicMock()
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-r-1"
    row.expires_at = "2026-10-08T00:00:00+00:00"
    presenter, _respond = _click_presenter(client)
    durable = {}
    with (
        engine_seams(row, durable, "provider_disabled"),
        patch.object(
            approvals, "execute_assign_role", side_effect=ProviderDisabled("tencent", "approve", "Tencent Cloud")
        ),
        patch.object(approvals, "cancel_revocation_schedule") as cancel,
    ):
        approvals.approve(request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack")
    cancel.assert_called_once_with("arn:schedule")


def test_supersede_still_cancels_schedule_when_flag_is_on(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    row, client = _row(), MagicMock()
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-r-1"
    row.expires_at = "2026-10-08T00:00:00+00:00"
    presenter, _respond = _click_presenter(client)
    durable = {}
    with (
        engine_seams(row, durable, "superseded"),
        patch.object(approvals, "cancel_revocation_schedule") as cancel,
    ):
        approvals.approve(request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack")
    cancel.assert_called_once_with("arn:schedule")


@pytest.mark.parametrize("site", ["policy_validation", "snapshot_prepare"])
def test_pre_create_failures_do_not_use_decline_copy_or_disable_retry(monkeypatch, site):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    row, client = _row(), MagicMock()
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-r-1"
    row.expires_at = "2026-10-08T00:00:00+00:00"
    presenter, respond = _click_presenter(client)
    durable = {}
    with (
        engine_seams(row, durable, site),
        patch.object(approvals, "cancel_revocation_schedule") as cancel,
    ):
        approvals.approve(request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack")
    cancel.assert_not_called()
    assert approvals.DECLINED_AFTER_CREATE_MESSAGE not in str(respond.call_args_list)
    assert "approve_request" in str(respond.call_args_list[-1].kwargs["blocks"])


@pytest.mark.parametrize("state", ["off", "killed"])
@pytest.mark.parametrize("site", ["policy_validation", "snapshot_prepare"])
def test_reclaimed_processing_schedule_pre_create_failure_keeps_base_retry(monkeypatch, state, site):
    from src.core import flags, kill_switches

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "false" if state == "off" else "true")
    monkeypatch.setattr(flags, "_killed", lambda name: state == "killed" and name == "grants.keep_schedule_on_decline")
    row, client = _scheduled_row(), MagicMock()
    row.status = "processing"
    presenter, respond = _click_presenter(client)
    durable = {}
    try:
        with (
            engine_seams(row, durable, site),
            patch.object(approvals, "_reclaimed_processing_safety_state", return_value=True),
            patch.object(approvals, "validate_role_policy", return_value={"time_limited": False}),
            patch.object(approvals, "cancel_revocation_schedule") as cancel,
        ):
            approvals.approve(
                request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack"
            )
        cancel.assert_not_called()
        rendered = str(respond.call_args_list) + str(client.chat_update.call_args_list)
        assert "cannot be retried" not in rendered
        assert "approve_request" in rendered
        assert "Retry approval or deny the request." in rendered
    finally:
        kill_switches.reset_cache()


def test_decline_without_schedule_keeps_retry_copy_when_flag_is_on(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    row, client = _row(), MagicMock()
    presenter, respond = _click_presenter(client)
    durable = {}
    with engine_seams(row, durable), patch.object(approvals, "cancel_revocation_schedule") as cancel:
        approvals.approve(request_id="r-1", approver_id="U_ADMIN", client=client, presenter=presenter, source="slack")
    cancel.assert_not_called()
    actor_call = next(call for call in respond.call_args_list if call.kwargs.get("replace_original") is False)
    assert "cannot be retried" not in actor_call.kwargs["text"]
    assert "Retry approval or deny the request." in actor_call.kwargs["text"]
    rendered = str(respond.call_args_list)
    assert "approve_request" in rendered
    assert "cannot be retried" not in rendered
