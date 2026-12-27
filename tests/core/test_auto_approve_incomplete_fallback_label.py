"""The manual Approve/Deny fallback says so when auto-approve WAS authorized and
the engine ran but could not complete the grant (incident 2026-11-02: the admin
saw a plain approval request for a grant the bot had already tried)."""

from unittest.mock import MagicMock, patch

from src.core import approvals
from src.core import requests as core_requests
from src.models.request import AccessRequest
from src.services import notifications

LABEL_MARK = "Auto-approve could not complete this grant"


def _request(status="processing", mode="global"):
    r = AccessRequest(
        request_id="req-b",
        user_email="yana@acme.example",
        slack_user_id="U_Y",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="work",
        status=status,
        created_at="2026-11-02T20:26:58+00:00",
    )
    r.approval_mode = mode
    r.submission_message_kind = "auto_approved"
    r.submission_account_name = "dev"
    r.submission_approval_channel = "C_APPROVALS"
    r.submission_admin_user_ids = ["U_ADMIN1"]
    return r


def _auto_approve(initial, reloaded_status):
    """Run the REAL auto_approve with approve() stubbed to leave the row as given."""
    reloaded = _request(status=reloaded_status, mode=initial.approval_mode)
    with (
        patch.object(approvals, "get_access_request", side_effect=[initial, reloaded]),
        patch.object(approvals, "approve"),
        patch.object(approvals, "_auto_approve_enabled", return_value=True),
    ):
        return approvals.auto_approve(MagicMock(), "req-b")


def test_engine_ran_and_left_processing_marks_incomplete_and_keeps_bool_contract():
    assert _auto_approve(_request(status="pending"), "processing") is False
    assert approvals.take_engine_incomplete("req-b") == "processing"
    assert approvals.take_engine_incomplete("req-b") is None  # consumed


def test_plain_failed_after_engine_run_is_also_incomplete():
    assert _auto_approve(_request(status="pending"), "failed") is False
    assert approvals.take_engine_incomplete("req-b") == "failed_retry_now"


def test_failed_with_a_kept_schedule_is_its_own_state():
    reloaded = _request(status="failed")
    reloaded.scheduler_arn = "arn:schedule"
    with (
        patch.object(approvals, "get_access_request", side_effect=[_request(status="pending"), reloaded]),
        patch.object(approvals, "approve"),
        patch.object(approvals, "_auto_approve_enabled", return_value=True),
    ):
        assert approvals.auto_approve(MagicMock(), "req-b") is False
    assert approvals.take_engine_incomplete("req-b") == "failed_schedule_kept"


def test_never_authorized_request_is_not_marked():
    manual = _request(status="pending", mode="manual")
    with (
        patch.object(approvals, "get_access_request", return_value=manual),
        patch.object(approvals, "approve") as approve,
    ):
        assert approvals.auto_approve(MagicMock(), "req-b") is False
    approve.assert_not_called()
    assert approvals.take_engine_incomplete("req-b") is None


def test_engine_that_did_not_claim_the_row_is_not_marked():
    assert _auto_approve(_request(status="pending"), "pending") is False
    assert approvals.take_engine_incomplete("req-b") is None


def test_successful_auto_approve_is_not_marked():
    assert _auto_approve(_request(status="pending"), "grant_pending") is True
    assert approvals.take_engine_incomplete("req-b") is None


def _stub_engine(state):
    """auto_approve that marks like the real one, then returns False."""

    def auto(*_a):
        approvals._mark_engine_incomplete("req-b", state)
        return False

    return auto


def test_slack_re_request_wiring_reaches_the_fallback_with_the_state():
    """The incident path: re_request injects maybe_auto_approve and the modals wrapper."""
    from src.handlers import actions, modals

    request = _request()
    seen = []
    with (
        patch("src.handlers.actions.auto_approve", side_effect=_stub_engine("processing")),
        patch.object(core_requests, "post_manual_approval_fallback", side_effect=lambda c, r, **kw: seen.append(kw)),
    ):
        core_requests.route_approval(
            MagicMock(),
            request,
            _auto_approve=actions.maybe_auto_approve,
            _post_fallback=modals._post_manual_approval_fallback,
        )
    assert seen == [{"engine_incomplete": "processing", "_send_approval_request": modals.send_approval_request}]


def test_slack_modal_and_re_request_pass_the_modals_wrapper():
    import inspect

    from src.handlers import modals, re_request

    assert "engine_incomplete" in inspect.signature(modals._post_manual_approval_fallback).parameters
    assert re_request._post_manual_approval_fallback is modals._post_manual_approval_fallback


def test_unmarked_slack_wiring_posts_the_plain_fallback():
    from src.handlers import actions, modals

    seen = []
    with (
        patch("src.handlers.actions.auto_approve", return_value=False),
        patch.object(core_requests, "post_manual_approval_fallback", side_effect=lambda c, r, **kw: seen.append(kw)),
    ):
        core_requests.route_approval(
            MagicMock(),
            _request(),
            _auto_approve=actions.maybe_auto_approve,
            _post_fallback=modals._post_manual_approval_fallback,
        )
    assert "engine_incomplete" not in seen[0]


def test_marker_is_cleared_after_route_approval_whatever_was_injected():
    request = _request()
    with patch.object(approvals, "auto_approve", side_effect=_stub_engine("processing")):
        core_requests.route_approval(
            MagicMock(), request, _auto_approve=approvals.auto_approve, _post_fallback=MagicMock()
        )
    assert approvals.take_engine_incomplete("req-b") is None


def test_stale_marker_is_not_read_by_a_later_unrelated_run():
    approvals._mark_engine_incomplete("req-b", "processing")  # leaked from an earlier run
    fallback = MagicMock()
    with patch.object(approvals, "auto_approve", return_value=False):
        core_requests.route_approval(MagicMock(), _request(), _post_fallback=fallback)
    fallback.assert_called_once_with(fallback.call_args.args[0], fallback.call_args.args[1])


def test_marker_cleared_even_when_the_injected_auto_approve_raises():
    def boom(*_a):
        approvals._mark_engine_incomplete("req-b", "processing")
        raise RuntimeError("x")

    import pytest

    with pytest.raises(RuntimeError):
        core_requests.route_approval(MagicMock(), _request(), _auto_approve=boom, _post_fallback=MagicMock())
    assert approvals.take_engine_incomplete("req-b") is None


def test_fallback_forwards_the_marker_to_send_only_when_set():
    send = MagicMock(return_value=None)
    request = _request()
    core_requests.post_manual_approval_fallback(MagicMock(), request, _send_approval_request=send)
    assert "engine_incomplete" not in send.call_args.kwargs
    core_requests.post_manual_approval_fallback(
        MagicMock(), request, engine_incomplete="processing", _send_approval_request=send
    )
    assert send.call_args.kwargs["engine_incomplete"] == "processing"


def _blocks(state):
    return str(
        notifications._build_approval_message(_request(), "dev", "900000001003", engine_incomplete=state)["blocks"]
    )


def test_processing_text_says_approve_waits_for_the_hold():
    text = _blocks("processing")
    assert LABEL_MARK in text and "10 minute processing hold" in text
    assert "approve_request" in text and "deny_request" in text


def test_failed_without_schedule_text_says_approve_retries_now():
    text = _blocks("failed_retry_now")
    assert LABEL_MARK in text and "Approve retries the grant now" in text
    assert "10 minute" not in text


def test_failed_with_kept_schedule_text_says_approve_cannot_retry():
    text = _blocks("failed_schedule_kept")
    assert LABEL_MARK in text and "cannot retry" in text
    assert "10 minute" not in text and "retries the grant now" not in text


def test_message_text_prefix_and_unmarked_is_plain():
    marked = notifications._build_approval_message(_request(), "dev", "900000001003", engine_incomplete="processing")
    assert marked["text"].startswith("Access request (auto-approve incomplete)")
    plain = notifications._build_approval_message(_request(), "dev", "900000001003")
    assert LABEL_MARK not in str(plain) and "incomplete" not in plain["text"]
    assert plain["text"].startswith("Access request | Requester: ")
    # exactly the pre-change block layout: header, two sections, actions
    assert [b["type"] for b in plain["blocks"]] == ["header", "section", "section", "actions"]
