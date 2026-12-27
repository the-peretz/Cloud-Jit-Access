"""ConflictException on an IDENTICAL assignment settles the duplicate; any
other ConflictException keeps today's behaviour byte for byte."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.models.request import AccessRequest

CONFLICT = {"status": "pending", "success": False, "error": None, "error_code": "ConflictException"}
ACCOUNT = {
    "account_id": "900000001003",
    "account_name": "dev",
    "cloud_provider": "aws",
    "available_roles": [{"name": "DevAdministratorAccess", "time_limited": True, "duration_hours": 12}],
}
SCHEDULE_ARN = "arn:aws:scheduler:us-east-1:1:schedule/default/revoke-req-b"


def _row(request_id, status, **extra):
    # A is filed 3 s before B, as in the incident; the processing-sibling rule
    # is strictly-older, so the timestamps are load-bearing.
    created_at = "2026-09-30T08:00:00+00:00" if request_id == "req-a" else "2026-09-30T08:00:03+00:00"
    row = AccessRequest(
        request_id=request_id,
        user_email="joel@acme.example",
        slack_user_id="U_JOEL",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="User Work",
        status=status,
        created_at=created_at,
    )
    for key, value in extra.items():
        setattr(row, key, value)
    return row


def _query_serving(rows_by_status):
    def query(status, *, limit=25, start_key=None):
        return list(rows_by_status.get(status, [])), None

    return query


def _mark_kwargs(mark):
    """True/False -> a return value; an exception instance -> raised."""
    return {"side_effect": mark} if isinstance(mark, Exception) else {"return_value": mark}


def _approve_b(*, siblings, result=CONFLICT, cancel_result=True, order=None, query=None, mark=True, refs=None):
    b = _row("req-b", "pending")
    if refs is not None:
        b.approval_message_refs = refs
    presenter, client = MagicMock(), MagicMock()
    with (
        patch.object(approvals, "get_access_request", return_value=b),
        patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
        patch.object(approvals, "claim_request_processing", return_value=True),
        patch.object(approvals, "get_account", return_value=ACCOUNT),
        patch.object(approvals, "get_provider", return_value=MagicMock()),
        patch.object(approvals, "maybe_schedule_revocation") as schedule,
        patch.object(approvals, "persist_processing_grant_safety", return_value=True),
        patch.object(approvals, "cancel_revocation_schedule", return_value=cancel_result) as cancel,
        patch.object(approvals, "transition_processing_request", return_value=True) as transition,
        patch.object(approvals, "enqueue_grant_reconciliation") as enqueue,
        patch.object(approvals, "notify_reconciliation_operators"),
        patch.object(approvals, "execute_assign_role", return_value=result),
        patch.object(approvals, "query_requests_by_status", query or _query_serving(siblings)),
        patch.object(approvals, "mark_request_superseded", **_mark_kwargs(mark)) as mark_mock,
        patch.object(approvals, "send_request_superseded") as dm,
        patch.object(approvals, "render_superseded_notice") as notice,
    ):
        if order is not None:
            cancel.side_effect = lambda arn: order.append(("cancel", arn)) or True
            transition.side_effect = lambda *_a, **kw: order.append(("fail", kw["status"])) or True
        schedule.side_effect = lambda req, *_a: (
            setattr(req, "scheduler_arn", SCHEDULE_ARN),
            setattr(req, "scheduler_name", "revoke-req-b"),
            setattr(req, "expires_at", "2026-09-30T20:00:03+00:00"),
        )
        approvals.approve(
            request_id="req-b",
            approver_id=approvals.SYSTEM_APPROVER_ID,
            client=client,
            presenter=presenter,
            source="auto_approve",
        )
    return {
        "cancel": cancel,
        "transition": transition,
        "enqueue": enqueue,
        "mark": mark_mock,
        "dm": dm,
        "notice": notice,
        "presenter": presenter,
    }


class TestIncidentRegression20260930:
    def test_conflict_with_a_grant_pending_sibling_supersedes_b(self):
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        calls = _approve_b(siblings={"grant_pending": [a]})
        calls["mark"].assert_called_once()
        assert calls["mark"].call_args.kwargs["superseded_by_request_id"] == "req-a"
        calls["cancel"].assert_called_once_with(SCHEDULE_ARN)  # B's OWN schedule, never A's
        assert calls["transition"].call_args.kwargs["status"] == "failed"
        assert calls["transition"].call_args.kwargs["clear_schedule"] is True
        calls["enqueue"].assert_not_called()  # A's reconciliation owns the assignment
        calls["dm"].assert_called_once()

    @pytest.mark.parametrize("status", ["granted", "finalizing"])
    def test_a_just_succeeded_sibling_also_supersedes(self, status):
        calls = _approve_b(siblings={status: [_row("req-a", status)]})
        assert calls["mark"].call_args.kwargs["superseded_by_request_id"] == "req-a"

    def test_a_live_processing_sibling_supersedes(self):
        a = _row("req-a", "processing", processing_started_at=datetime.now(timezone.utc).isoformat())
        calls = _approve_b(siblings={"processing": [a]})
        calls["mark"].assert_called_once()


NOTICE_REF = {"channel": "C_APPROVALS", "ts": "1.1", "kind": "auto_approved"}
OTHER_REF = {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"}


class TestNoSplitState:
    """The marker is what makes auto_approve skip the manual fallback, so a
    failed/unmarked row would be told 'closed' and then asked of a human."""

    @pytest.mark.parametrize("mark", [RuntimeError("ProvisionedThroughputExceeded"), False])
    def test_an_unwritten_marker_supersedes_nothing(self, mark):
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        calls = _approve_b(siblings={"grant_pending": [a]}, mark=mark, refs=[NOTICE_REF])
        calls["cancel"].assert_not_called()
        calls["transition"].assert_not_called()
        calls["dm"].assert_not_called()
        calls["notice"].assert_not_called()
        calls["presenter"].render_status.assert_called()


class TestSupersededNoticeRerender:
    def test_only_the_auto_approved_ref_is_rerendered_once(self):
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        calls = _approve_b(siblings={"grant_pending": [a]}, refs=[NOTICE_REF, OTHER_REF])
        calls["notice"].assert_called_once()
        assert calls["notice"].call_args.kwargs == {
            "channel_id": "C_APPROVALS",
            "message_ts": "1.1",
            "blocking_request_id": "req-a",
        }

    def test_a_redriven_delivery_that_double_appended_the_ref_updates_once(self):
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        calls = _approve_b(siblings={"grant_pending": [a]}, refs=[NOTICE_REF, dict(NOTICE_REF)])
        calls["notice"].assert_called_once()

    def test_a_failed_cancel_rerenders_no_notice_even_with_refs(self):
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        calls = _approve_b(siblings={"grant_pending": [a]}, cancel_result=False, refs=[NOTICE_REF])
        calls["notice"].assert_not_called()


class TestSupersedeOrdering:
    def test_own_schedule_is_cancelled_before_the_row_is_marked_failed(self):
        order = []
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        _approve_b(siblings={"grant_pending": [a]}, order=order)
        assert order == [("cancel", SCHEDULE_ARN), ("fail", "failed")]

    def test_a_failed_cancel_leaves_the_row_unfailed_and_unsettled(self):
        """If the schedule cannot be cancelled the row must NOT become failed."""
        a = _row("req-a", "grant_pending", provider_operation_id="op-a")
        calls = _approve_b(siblings={"grant_pending": [a]}, cancel_result=False)
        calls["transition"].assert_not_called()
        calls["dm"].assert_not_called()  # the row is not closed, so nobody is told it is
        calls["notice"].assert_not_called()


class TestEveryOtherConflictIsUnchanged:
    def _assert_todays_behaviour(self, calls):
        calls["mark"].assert_not_called()
        calls["cancel"].assert_not_called()
        calls["transition"].assert_not_called()
        calls["presenter"].render_status.assert_called()

    def test_no_sibling(self):
        self._assert_todays_behaviour(_approve_b(siblings={}))

    def test_an_approved_sibling_is_not_identical_in_flight(self):
        """A conflict against a live grant is most likely its expiry revoke."""
        self._assert_todays_behaviour(_approve_b(siblings={"approved": [_row("req-a", "approved")]}))

    def test_a_stale_processing_sibling_does_not_count(self):
        a = _row("req-a", "processing", processing_started_at="2026-01-01T00:00:00+00:00")
        self._assert_todays_behaviour(_approve_b(siblings={"processing": [a]}))

    def test_a_newer_processing_sibling_does_not_count(self):
        """No mutual supersession: B may only lose to an OLDER processing row."""
        newer = _row(
            "req-c",
            "processing",
            processing_started_at=datetime.now(timezone.utc).isoformat(),
            created_at="2026-09-30T08:00:09+00:00",
        )
        self._assert_todays_behaviour(_approve_b(siblings={"processing": [newer]}))

    def test_two_conflicting_processing_requests_supersede_only_the_newer(self):
        """Both creates hit an OUTSIDE conflict and each sees the other live in
        processing. Only the newer one is superseded; the older keeps today's
        path, so the manual fallback still reaches a human."""
        now = datetime.now(timezone.utc).isoformat()
        older = _row("req-a", "processing", processing_started_at=now)
        newer = _row("req-b", "processing", processing_started_at=now)
        with patch.object(approvals, "query_requests_by_status", _query_serving({"processing": [older, newer]})):
            assert approvals._identical_assignment_sibling(newer).request_id == "req-a"
            assert approvals._identical_assignment_sibling(older) is None

    def test_a_different_permission_is_not_identical(self):
        a = _row("req-a", "grant_pending", permission="ReadOnly")
        self._assert_todays_behaviour(_approve_b(siblings={"grant_pending": [a]}))

    def test_a_failing_sibling_lookup_falls_through_to_todays_render(self):
        """A throttled by_status query must not escape approve()."""

        def boom(status, *, limit=25, start_key=None):
            raise RuntimeError("ProvisionedThroughputExceededException")

        calls = _approve_b(siblings={}, query=boom)
        self._assert_todays_behaviour(calls)

    def test_an_untagged_pending_result_never_looks_for_a_sibling(self):
        untagged = {"status": "pending", "success": False, "error": None}
        a = _row("req-a", "grant_pending")
        self._assert_todays_behaviour(_approve_b(siblings={"grant_pending": [a]}, result=untagged))


class TestAutoApproveTreatsSupersededAsSettled:
    def _auto(self, current):
        first = _row("req-b", "pending", approval_mode="global")
        with (
            patch.object(approvals, "get_access_request", side_effect=[first, current]),
            patch.object(approvals, "approve"),
        ):
            return approvals.auto_approve(MagicMock(), "req-b")

    def test_superseded_failed_is_settled_so_no_manual_fallback(self):
        assert self._auto(_row("req-b", "failed", superseded_by_request_id="req-a")) is True

    def test_plain_failed_still_falls_back(self):
        assert self._auto(_row("req-b", "failed")) is False

    def _route(self, reloaded):
        from src.core import requests as core_requests

        processed = _row("req-b", "pending")
        processed.submission_message_kind = "auto_approved"
        fallback = MagicMock()
        with (
            patch.object(
                approvals,
                "get_access_request",
                side_effect=[_row("req-b", "pending", approval_mode="global"), reloaded],
            ),
            patch.object(approvals, "approve"),
        ):
            core_requests.route_approval(MagicMock(), processed, _post_fallback=fallback)
        return fallback

    def test_route_approval_posts_no_fallback_for_a_superseded_duplicate(self):
        self._route(_row("req-b", "failed", superseded_by_request_id="req-a")).assert_not_called()

    def test_route_approval_still_posts_the_fallback_for_a_plain_failure(self):
        self._route(_row("req-b", "failed")).assert_called_once()
