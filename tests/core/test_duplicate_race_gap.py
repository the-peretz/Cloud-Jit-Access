"""KNOWN-GAP PINS for the sub-second concurrent-submission race.

The duplicate-request guard cannot see a sibling that is not yet visible:

(a) ``build_provisional`` writes ``user_email=""`` until
    ``initialize_submission_request`` stores the resolved email, and both the
    submission guard (``core.requests._first_blocking_row``) and the conflict
    sibling lookup (``core.approvals._identical_assignment_sibling``) skip or
    never match a blank-email row;
(b) the ``by_status`` GSI is eventually consistent, so a freshly written row may
    simply not be returned yet.

If B's AWS create then conflicts and A is still invisible, B falls through to the
pre-branch ambiguous path: the row stays ``processing``, ``render_status`` runs
and the manual fallback asks a human (an in-place edit of the Auto-Approved
notice). Once A becomes visible, the same conflict supersedes B.

These tests DOCUMENT an accepted limitation (Troubleshooting.md, 2026-09-30
entry, residual 1; plan "Race analysis"). Fixing it fully needs a
conditional-write lock or a deterministic idempotency key, both rejected in the
plan because a leaked lock would block a user forever. If a "pin" test fails
because the guard became stronger, update the Troubleshooting residual and the
plan, then delete the pin.

Concurrency is modelled DETERMINISTICALLY: no threads, no sleeps. What the
stubbed ``by_status`` index returns at each step IS the interleaving.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.core import requests as core_requests
from src.core.errors import PolicyViolation
from src.models.request import AccessRequest

EMAIL = "joel@acme.example"
ACCOUNT = "900000001003"
PERMISSION = "DevAdministratorAccess"


def _now():
    return datetime.now(timezone.utc).isoformat()


def _row(request_id, status, *, user_email=EMAIL, created_at="2026-09-30T08:00:00+00:00", **extra):
    row = AccessRequest(
        request_id=request_id,
        user_email=user_email,
        slack_user_id="U_JOEL",
        account_id=ACCOUNT,
        cloud_provider="aws",
        permission=PERMISSION,
        justification="User Work",
        status=status,
        created_at=created_at,
    )
    for key, value in extra.items():
        setattr(row, key, value)
    return row


class _Gsi:
    """A ``by_status`` index double. ``visible`` is what the index returns
    RIGHT NOW; a test mutates it between steps to model lag catching up."""

    def __init__(self, **visible):
        self.visible = {status: list(rows) for status, rows in visible.items()}

    def __call__(self, status, *, limit=25, start_key=None):
        return list(self.visible.get(status, [])), None


# ---------------------------------------------------------------------------
# 1. Two simultaneous submissions: the guard permits both
# ---------------------------------------------------------------------------


def _create(index, token):
    """One create_request over the REAL guard and the stubbed index.

    Returns ``(outcome, begin_submission_mock)``: the outcome is the processed
    request when the submission got past the guard, else the PolicyViolation.
    """
    processed = MagicMock()
    with (
        patch("src.core.requests.query_requests_by_status", index),
        patch("src.core.requests.begin_submission") as begin,
        patch("src.core.requests.resume_submission", return_value=processed),
        patch("src.core.requests.route_approval", return_value=processed),
        patch("src.core.requests.audit.emit"),
    ):
        try:
            outcome = core_requests.create_request(
                requester_email=EMAIL,
                provider="aws",
                account_id=ACCOUNT,
                role=PERMISSION,
                justification="User Work",
                source="web",
                idempotency_token=token,
                client=MagicMock(),
                slack_user_id="U_JOEL",
            )
        except PolicyViolation as refusal:
            outcome = refusal
    return outcome, begin


class TestSimultaneousSubmissionsKnownGap:
    def test_known_gap_pin_both_pass_when_the_first_is_not_visible(self):
        """KNOWN-GAP PIN (cause b, GSI lag, and the empty-index half of cause a).

        A is submitted and durably written, but the index returns nothing for
        any status -- A's row is not yet visible. B's guard therefore finds no
        blocker and B is accepted: two requests for one (requester, account).

        Documents the accepted limitation; if this ever fails because the guard
        became stronger, update docs/Troubleshooting residual 1 and delete this
        pin.
        """
        index = _Gsi()

        a_outcome, a_begin = _create(index, "tok-a")
        # A's row exists in DynamoDB but the eventually-consistent GSI has not
        # propagated it, so `index.visible` stays empty.
        b_outcome, b_begin = _create(index, "tok-b")

        assert not isinstance(a_outcome, PolicyViolation)
        assert not isinstance(b_outcome, PolicyViolation)
        a_begin.assert_called_once()
        b_begin.assert_called_once()

    def test_known_gap_pin_the_guard_itself_returns_none_twice(self):
        """The same pin at the lookup level: two successive calls for one
        requester+account both report no blocker while the index is empty."""
        index = _Gsi()
        with patch("src.core.requests.query_requests_by_status", index):
            first = core_requests.pending_request_for_account(EMAIL, ACCOUNT)
            second = core_requests.pending_request_for_account(EMAIL, ACCOUNT)
        assert first is None
        assert second is None

    @pytest.mark.parametrize("status", ["pending", "processing", "grant_pending"])
    def test_known_gap_pin_a_visible_row_with_a_blank_email_does_not_block(self, status):
        """KNOWN-GAP PIN (cause a, the blank-email window).

        A is visible in the index in a blocking status -- with a live lease
        where that matters -- but ``build_provisional``'s ``user_email=""`` has
        not yet been replaced by ``initialize_submission_request``. The guard
        skips blank-email rows, so B passes.
        """
        a = _row("req-a", status, user_email="", processing_started_at=_now())
        index = _Gsi(**{status: [a]})

        outcome, begin = _create(index, "tok-b")

        assert not isinstance(outcome, PolicyViolation)
        begin.assert_called_once()

    def test_the_window_closes_when_the_email_is_written(self):
        """Control, step by step: the SAME visible row stops being invisible to
        the guard the moment ``initialize_submission_request`` writes the email.
        Proves the pin above is about the blank email, not the guard being off."""
        a = _row("req-a", "pending", user_email="")
        index = _Gsi(pending=[a])

        before, begin_before = _create(index, "tok-b1")
        a.user_email = EMAIL  # initialize_submission_request lands
        after, begin_after = _create(index, "tok-b2")

        assert not isinstance(before, PolicyViolation)
        begin_before.assert_called_once()
        assert isinstance(after, PolicyViolation)
        assert "req-a" in str(after)
        begin_after.assert_not_called()

    def test_control_a_visible_live_processing_first_row_refuses_the_second(self):
        """Control: once A is visible in ``processing`` with a live lease and
        its email, B IS refused. The pins are about visibility, not the guard
        being switched off."""
        a = _row("req-a", "processing", processing_started_at=_now())
        index = _Gsi(processing=[a])

        outcome, begin = _create(index, "tok-b")

        assert isinstance(outcome, PolicyViolation)
        assert "req-a" in str(outcome)
        assert "being granted right now" in str(outcome)
        begin.assert_not_called()

    def test_control_index_lag_ending_refuses_the_second(self):
        """Control: the same stub that let B through while empty refuses B once
        the index catches up with A (email already written)."""
        index = _Gsi()
        a_outcome, _ = _create(index, "tok-a")
        index.visible["processing"] = [_row("req-a", "processing", processing_started_at=_now())]  # lag ends

        b_outcome, b_begin = _create(index, "tok-b")

        assert not isinstance(a_outcome, PolicyViolation)
        assert isinstance(b_outcome, PolicyViolation)
        b_begin.assert_not_called()


# ---------------------------------------------------------------------------
# 2. B's create conflicts while A is not yet visible, then A becomes visible
# ---------------------------------------------------------------------------

CONFLICT = {"status": "pending", "success": False, "error": None, "error_code": "ConflictException"}
SCHEDULE_ARN = "arn:aws:scheduler:us-east-1:1:schedule/default/revoke-req-b"
ACCOUNT_ENTRY = {
    "account_id": ACCOUNT,
    "account_name": "dev",
    "cloud_provider": "aws",
    "available_roles": [{"name": PERMISSION, "time_limited": True, "duration_hours": 12}],
}


def _b_row(**extra):
    # B is filed 3 s after A (the incident's shape); the processing-sibling rule
    # is strictly-older, so the timestamps are load-bearing.
    return _row("req-b", "pending", created_at="2026-09-30T08:00:03+00:00", approval_mode="global", **extra)


def _evaluate_conflict(index):
    """One full auto-approval of B whose AWS create conflicts: route_approval ->
    auto_approve -> the REAL approve(), against whatever ``index`` returns now.

    Returns every collaborator mock. ``get_access_request`` serves B pending to
    the first two loads (auto_approve's gate, approve's own) and, for
    auto_approve's reload, the row the engine actually left behind: the failed
    superseded row when the marker was written, otherwise still ``processing``.
    """
    client = MagicMock()
    null_presenter = MagicMock()
    fallback = MagicMock()
    processed = _b_row()
    processed.submission_message_kind = "auto_approved"
    loads = {"n": 0}

    with (
        patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
        patch.object(approvals, "claim_request_processing", return_value=True),
        patch.object(approvals, "get_account", return_value=ACCOUNT_ENTRY),
        patch.object(approvals, "get_provider", return_value=MagicMock()),
        patch.object(approvals, "maybe_schedule_revocation") as schedule,
        patch.object(approvals, "persist_processing_grant_safety", return_value=True),
        patch.object(approvals, "cancel_revocation_schedule", return_value=True) as cancel,
        patch.object(approvals, "transition_processing_request", return_value=True) as transition,
        patch.object(approvals, "enqueue_grant_reconciliation") as enqueue,
        patch.object(approvals, "notify_reconciliation_operators"),
        patch.object(approvals, "execute_assign_role", return_value=CONFLICT),
        patch.object(approvals, "query_requests_by_status", index),
        patch.object(approvals, "mark_request_superseded", return_value=True) as mark,
        patch.object(approvals, "send_request_superseded") as dm,
        patch.object(approvals, "render_superseded_notice"),
        patch.object(approvals, "NULL_PRESENTER", null_presenter),
        patch.object(approvals, "get_access_request") as load,
    ):
        order = []
        cancel.side_effect = lambda arn: order.append("cancel") or True
        transition.side_effect = lambda *_a, **kw: order.append(f"transition:{kw['status']}") or True
        dm.side_effect = lambda *_a, **_kw: order.append("dm")
        schedule.side_effect = lambda req, *_a: (
            setattr(req, "scheduler_arn", SCHEDULE_ARN),
            setattr(req, "scheduler_name", "revoke-req-b"),
            setattr(req, "expires_at", "2026-09-30T20:00:03+00:00"),
        )

        def serve(_request_id, **_kw):
            loads["n"] += 1
            if loads["n"] <= 2:
                return _b_row()
            if mark.called:
                return _row("req-b", "failed", superseded_by_request_id="req-a")
            return _row("req-b", "processing", processing_started_at=_now())

        load.side_effect = serve
        core_requests.route_approval(client, processed, _post_fallback=fallback)

    return {
        "mark": mark,
        "cancel": cancel,
        "transition": transition,
        "enqueue": enqueue,
        "dm": dm,
        "presenter": null_presenter,
        "fallback": fallback,
        "order": order,
        "client": client,
        "processed": processed,
    }


def _assert_ambiguous_path(calls):
    """Today's pre-branch handling of an unexplained ConflictException."""
    calls["mark"].assert_not_called()
    calls["cancel"].assert_not_called()
    calls["transition"].assert_not_called()  # B is not failed: it stays `processing`
    calls["enqueue"].assert_not_called()
    calls["dm"].assert_not_called()  # the requester is not told B was superseded
    calls["presenter"].render_status.assert_called_once()
    assert calls["order"] == []
    # auto_approve returned False (B reloads as `processing`), so the manual
    # fallback is what asks a human. The engine ran and could not finish, so the
    # fallback is told to say so (engine_incomplete); nothing else changed.
    calls["fallback"].assert_called_once_with(calls["client"], calls["processed"], engine_incomplete="processing")


class TestConflictBeforeTheSiblingIsVisibleKnownGap:
    def test_known_gap_pin_an_invisible_sibling_leaves_the_manual_fallback(self):
        """KNOWN-GAP PIN: the conflict is classified while A is not in the
        index, so B is NOT superseded and a human is asked. Then the index
        catches up with A (``processing``, strictly older, live lease) and the
        same conflict supersedes B: marker -> cancel -> failed -> DM, and
        auto_approve returns True so the fallback is NOT posted.

        Documents the accepted limitation; if the first half fails because the
        conflict is now resolved without a visible sibling, update
        docs/Troubleshooting residual 1 and delete this pin.
        """
        index = _Gsi()  # A exists in DynamoDB but is not visible yet

        first = _evaluate_conflict(index)
        _assert_ambiguous_path(first)

        index.visible["processing"] = [_row("req-a", "processing", processing_started_at=_now())]  # lag ends
        second = _evaluate_conflict(index)

        second["mark"].assert_called_once()
        assert second["mark"].call_args.kwargs["superseded_by_request_id"] == "req-a"
        assert second["order"] == ["cancel", "transition:failed", "dm"]  # B's own schedule, then failed, then the DM
        second["cancel"].assert_called_once_with(SCHEDULE_ARN)
        second["dm"].assert_called_once()
        second["enqueue"].assert_not_called()
        second["presenter"].render_status.assert_not_called()
        second["fallback"].assert_not_called()  # auto_approve returned True

    @pytest.mark.parametrize(
        "visible",
        [
            pytest.param(
                lambda: {"pending": [_row("req-a", "pending")]},
                id="index-still-shows-a-as-pending",
            ),
            pytest.param(
                lambda: {"processing": [_row("req-a", "processing", user_email="", processing_started_at=_now())]},
                id="a-visible-but-email-still-blank",
            ),
        ],
    )
    def test_known_gap_pin_a_visible_but_unmatchable_sibling_is_not_superseded(self, visible):
        """KNOWN-GAP PIN for the two ways A can be in the index yet unusable to
        the sibling lookup: a stale status partition (``pending`` is not a
        sibling status) and the blank email of cause (a)."""
        _assert_ambiguous_path(_evaluate_conflict(_Gsi(**visible())))

    def test_a_visible_processing_sibling_that_is_not_strictly_older_is_not_superseded(self):
        """Mutual-supersession guard: an equal created_at is not 'strictly
        older', so two racing requests cannot supersede each other; B keeps
        today's path and a human is asked."""
        same_age = _row(
            "req-a",
            "processing",
            created_at="2026-09-30T08:00:03+00:00",  # == B's created_at
            processing_started_at=_now(),
        )
        _assert_ambiguous_path(_evaluate_conflict(_Gsi(processing=[same_age])))
