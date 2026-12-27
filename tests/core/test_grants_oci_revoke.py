"""Explicit revoke of an Oracle Cloud grant (spec 5.1a): the end-intent mark is written FIRST, the follow-up is
decided from the mark's returned image, and ``processing`` rows are revocable.

Tests marked REGRESSION PIN pass before Task 9: they pin behaviour the revoke relies on.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.core import grants
from src.core.errors import InvalidState, Transient
from src.models.request import AccessRequest

MARK_AT = datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)
TARGET = "arn:aws:lambda:us-east-1:1:function:revoke:live"


def _row(status="granted", provider="oci", **extra) -> AccessRequest:
    item = {
        "request_id": "r1",
        "user_email": "alice@example.com",
        "slack_user_id": "U1",
        "account_id": "DEFAULT" if provider == "oci" else "acct",
        "cloud_provider": provider,
        "permission": "Admin",
        "justification": "j",
        "status": status,
        "created_at": "2026-11-19T09:00:00+00:00",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "scheduler_arn": "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-r1",
        "scheduler_name": "revoke-r1",
        "expires_at": "2026-11-19T12:00:00+00:00",
    }
    item.update(extra)
    return AccessRequest.from_item({k: v for k, v in item.items() if v is not None})


def _marked(row: AccessRequest, *, add_until_after: float | None, mark_at=MARK_AT) -> AccessRequest:
    extra = {"lane_end_requested_at": mark_at.isoformat()}
    if add_until_after is not None:
        extra["lane_add_until"] = (mark_at + timedelta(seconds=add_until_after)).isoformat()
    return _row(status=row.status, **extra)


def _recording(record, value):
    def call(*args, **kwargs):
        record(*args, **kwargs)
        return value()

    return call


@pytest.fixture
def seams():
    """Everything below the revoke engine is stubbed; ``order`` records the call order."""
    order = MagicMock()
    with (
        patch.object(grants, "get_access_request") as get,
        patch.object(grants.lane_request_store, "mark_lane_end_requested") as mark,
        patch.object(grants.lane_cleanup, "schedule_followup_remove") as schedule,
        patch.object(grants, "execute_revoke_role", return_value={"success": True}) as remove,
        patch.object(grants, "revoke_request_for_actor", return_value=True) as commit,
        patch.object(grants, "cancel_revocation_schedule"),
        patch.object(grants, "emit_access_ended"),
        patch.object(grants, "notify_reconciliation_operators", return_value=True) as notify,
        patch.object(grants.audit, "emit"),
    ):
        get.return_value = _row()
        mark.side_effect = _recording(order.mark, lambda: _marked(_row(), add_until_after=None))
        remove.side_effect = _recording(order.remove, lambda: {"success": True})
        commit.side_effect = _recording(order.commit, lambda: True)
        yield MagicMock(get=get, mark=mark, schedule=schedule, remove=remove, commit=commit, notify=notify, order=order)


def _revoke(**extra):
    return grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock(), **extra)


# --- statuses ----------------------------------------------------------------------------------------------------


def test_console_listing_statuses_unchanged():
    """REGRESSION PIN: ``ACTIVE_GRANT_STATUSES`` also feeds the console listing, so it must not gain ``processing``."""
    assert grants.ACTIVE_GRANT_STATUSES == ("approved", "granted", "finalizing", "grant_pending")


def test_revocable_statuses_add_processing_for_lane_providers_only():
    assert grants.revocable_statuses(_row()) == grants.ACTIVE_GRANT_STATUSES + ("processing",)
    assert grants.revocable_statuses(_row(provider="tencent")) == grants.ACTIVE_GRANT_STATUSES


def test_explicit_revoke_reaches_oci_processing(seams):
    seams.get.return_value = _row("processing")

    result = _revoke()

    assert result.status == "revoked"
    seams.remove.assert_called_once()
    assert seams.mark.call_args.kwargs["expected_statuses"] == grants.revocable_statuses(_row())
    assert seams.commit.call_args.kwargs["expected_statuses"] == grants.revocable_statuses(_row())


def test_tencent_processing_row_is_still_not_revocable(seams):
    seams.get.return_value = _row("processing", provider="tencent")

    with pytest.raises(InvalidState):
        _revoke()
    seams.mark.assert_not_called()
    seams.remove.assert_not_called()


def test_surface_entry_gates_on_revocable_statuses_too(seams):
    seams.get.return_value = _row("processing")
    assert grants.revoke("r1", "U-ADMIN", "slack", client=MagicMock()).status == "revoked"

    seams.get.return_value = _row("processing", provider="tencent")
    with pytest.raises(InvalidState):
        grants.revoke("r1", "U-ADMIN", "slack", client=MagicMock())


# --- the mark ----------------------------------------------------------------------------------------------------


def test_mark_written_before_remove(seams):
    _revoke()

    names = [c[0] for c in seams.order.mock_calls]
    assert names == ["mark", "remove", "commit"]


def test_returned_request_carries_the_mark_the_row_keeps(seams):
    """``lane_end_requested_at`` is not cleared on revocation, so the returned object (read before the mark) has it."""
    result = _revoke()

    assert result.lane_end_requested_at == MARK_AT.isoformat()
    assert result.lane_add_until is None


def test_refused_mark_is_invalid_state_and_nothing_else_runs(seams):
    seams.mark.side_effect = None
    seams.mark.return_value = None

    with pytest.raises(InvalidState):
        _revoke()
    seams.remove.assert_not_called()
    seams.commit.assert_not_called()


def _conflict():
    return ClientError({"Error": {"Code": "TransactionConflictException", "Message": "x"}}, "UpdateItem")


def test_mark_conflict_is_retried_then_succeeds(seams):
    seams.mark.side_effect = [_conflict(), _marked(_row(), add_until_after=None)]

    assert _revoke().status == "revoked"
    assert seams.mark.call_count == 2


def test_persistent_mark_conflict_is_transient_never_swallowed(seams):
    seams.mark.side_effect = _conflict()

    with pytest.raises(Transient):
        _revoke()
    seams.remove.assert_not_called()
    seams.commit.assert_not_called()


def test_other_mark_errors_propagate(seams):
    seams.mark.side_effect = RuntimeError("boom")

    with pytest.raises(RuntimeError):
        _revoke()
    seams.remove.assert_not_called()


def test_non_lane_revoke_never_marks(seams):
    seams.get.return_value = _row(provider="tencent")

    _revoke()

    seams.mark.assert_not_called()
    seams.schedule.assert_not_called()


# --- the follow-up -----------------------------------------------------------------------------------------------


def test_followup_decided_from_mark_image(seams, monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_ARN", TARGET)
    seams.mark.side_effect = None
    seams.mark.return_value = _marked(_row(), add_until_after=120)

    _revoke()

    seams.schedule.assert_called_once()
    assert seams.schedule.call_args.args[0].lane_add_until == (MARK_AT + timedelta(seconds=120)).isoformat()
    assert seams.schedule.call_args.kwargs["target_arn"] == TARGET


@pytest.mark.parametrize("after", [None, 0, -30])
def test_no_followup_when_the_image_window_is_not_after_the_mark(seams, after):
    seams.mark.side_effect = None
    seams.mark.return_value = _marked(_row(), add_until_after=after)

    _revoke()

    seams.schedule.assert_not_called()


def test_explicit_followup_target_beats_the_environment(seams, monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_ARN", "from-env")
    seams.mark.side_effect = None
    seams.mark.return_value = _marked(_row(), add_until_after=120)

    _revoke(followup_target_arn="explicit")

    assert seams.schedule.call_args.kwargs["target_arn"] == "explicit"


def test_surface_entry_passes_the_target_through(seams):
    seams.mark.side_effect = None
    seams.mark.return_value = _marked(_row(), add_until_after=120)

    grants.revoke("r1", "U-ADMIN", "slack", client=MagicMock(), followup_target_arn="explicit")

    assert seams.schedule.call_args.kwargs["target_arn"] == "explicit"


def test_followup_uses_the_image_and_never_the_committed_row(seams):
    """The commit clears ``lane_add_until``; the schedule must already have been created from the mark image."""
    seams.mark.side_effect = None
    seams.mark.return_value = _marked(_row(), add_until_after=120)
    seams.schedule.side_effect = _recording(seams.order.schedule, lambda: None)

    _revoke()

    assert [c[0] for c in seams.order.mock_calls] == ["schedule", "remove", "commit"]


@pytest.mark.parametrize("failure", ["raises", "no_target"])
def test_failed_followup_schedule_alerts_and_the_revoke_continues(seams, monkeypatch, failure):
    monkeypatch.delenv("REVOKE_LAMBDA_ARN", raising=False)
    seams.mark.side_effect = None
    seams.mark.return_value = _marked(_row(), add_until_after=120)
    if failure == "raises":
        monkeypatch.setenv("REVOKE_LAMBDA_ARN", TARGET)
        seams.schedule.side_effect = RuntimeError("scheduler down")
    else:
        seams.schedule.side_effect = ValueError("target_arn must be non-empty")

    result = _revoke()

    assert result.status == "revoked"
    seams.remove.assert_called_once()
    assert seams.notify.call_args.kwargs["reason"] == "lane_followup_failed"


# --- identity (carried forward from the Task 4 review) ---------------------------------------------------------


def test_unresolved_identity_is_a_distinct_alerting_outcome_not_endless_retry(seams):
    seams.remove.side_effect = None
    seams.remove.return_value = {"success": False, "error_code": "identity_unresolved"}

    with pytest.raises(Transient) as raised:
        _revoke()

    assert raised.value.reason_code == "lane_identity_unresolved"
    assert seams.notify.call_args.kwargs["reason"] == "lane_revoke_identity_unresolved"
    seams.commit.assert_not_called()


def test_lane_unavailable_stays_a_plain_transient_without_that_alert(seams):
    seams.remove.side_effect = None
    seams.remove.return_value = {"success": False, "error_code": "lane_unavailable"}

    with pytest.raises(Transient) as raised:
        _revoke()

    assert raised.value.reason_code == "provider_revoke_failed"
    seams.notify.assert_not_called()


def test_explicit_revoke_runs_under_every_flag_state_without_patching(seams):
    """Nothing in the revoke engine reads ``provider.oci``; the behavioural check is in ``test_oci_revoke_races``."""
    import inspect

    assert "is_enabled" not in inspect.getsource(grants)
