"""Hook 3: a lane's definite add refusal fails the request on the create path and on the re-ensure path, and the
requester/admins/operators are told by controller-side code only."""

from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.core import lane_contract as lc
from src.services import grant_reconciliation as gr
from src.services import lane_notices
from tests.core.test_oci_create_path import _run
from tests.services.test_reconciliation_oci import (  # noqa: F401 -- shared fixture and row builders
    _reconcile,
    _request,
    seams,
)

pytestmark = [
    pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("oci_flag_state"),
]


def failure(code):
    return {"status": "failure", "success": False, "error": code, "error_code": code}


# --- create path ------------------------------------------------------------------------------------------------


def test_create_path_fails_the_request_and_notifies():
    with (
        patch.object(approvals, "_record_provider_failure", return_value=True) as record,
        patch.object(approvals.lane_notices, "notify_add_refusal") as notice,
    ):
        out = _run(lambda *a, **k: failure("lane_user_not_found"))
    record.assert_called_once()
    notice.assert_called_once()
    assert notice.call_args.args[1] == "lane_user_not_found"
    assert notice.call_args.kwargs["client"] is out.client
    out.finalize.assert_not_called()
    out.enqueue.assert_not_called()


def test_create_path_does_not_notify_when_this_call_did_not_fail_the_row():
    with (
        patch.object(approvals, "_record_provider_failure", return_value=False),
        patch.object(approvals.lane_notices, "notify_add_refusal") as notice,
    ):
        _run(lambda *a, **k: failure("lane_user_not_found"))
    notice.assert_not_called()


def test_create_path_does_not_notify_for_an_unlisted_failure():
    with (
        patch.object(approvals, "_record_provider_failure", return_value=True),
        patch.object(approvals.lane_notices, "notify_add_refusal") as notice,
    ):
        _run(lambda *a, **k: failure("something_else"))
    notice.assert_not_called()


def test_the_refusal_codes_collide_with_neither_create_path_sentinel():
    from src.app_grant_worker import PROVIDER_DISABLED_RESULT_ERROR
    from src.core.sandbox_gate import SANDBOX_NOT_LEASED  # noqa: F401

    assert not lc.LANE_DEFINITE_FAILURES & {PROVIDER_DISABLED_RESULT_ERROR, SANDBOX_NOT_LEASED}


# --- re-ensure path ---------------------------------------------------------------------------------------------


def test_reensure_path_fails_the_request_instead_of_requeueing(seams):  # noqa: F811
    seams.cancel.return_value = True
    with (
        patch.object(gr, "_transition_reconciled", return_value=True) as transition,
        patch.object(gr, "_notify_ops") as ops,
        patch.object(gr, "_render_terminal") as render,
        patch.object(gr.lane_notices, "notify_add_refusal") as notice,
    ):
        request = _request()
        out = _reconcile(seams, request, failure("lane_binding_edited"))
    assert out == {"statusCode": 200, "result": "failed"}
    transition.assert_called_once_with(request, "failed", clear_schedule=False)
    seams.cancel.assert_not_called()
    ops.assert_called_once()
    render.assert_called_once()
    notice.assert_called_once_with(request, "lane_binding_edited", client=notice.call_args.kwargs["client"])
    seams.enqueue.assert_not_called()
    assert request.status == "failed"


@pytest.mark.parametrize("code", sorted(lc.LANE_DEFINITE_FAILURES))
def test_every_listed_code_takes_the_definitive_path(seams, code):  # noqa: F811
    seams.cancel.return_value = True
    with (
        patch.object(gr, "_transition_reconciled", return_value=True),
        patch.object(gr, "_notify_ops"),
        patch.object(gr, "_render_terminal"),
        patch.object(gr.lane_notices, "notify_add_refusal"),
    ):
        assert _reconcile(seams, _request(), failure(code))["result"] == "failed"
    seams.enqueue.assert_not_called()


def test_an_unlisted_failure_code_still_requeues(seams):  # noqa: F811
    with patch.object(gr, "_transition_reconciled") as transition:
        out = _reconcile(seams, _request(), failure("lane_something_else"))
    assert out == {"statusCode": 202, "result": "pending"}
    transition.assert_not_called()
    seams.enqueue.assert_called_once()


def test_a_stale_failed_write_is_stale_and_sends_no_notice(seams):  # noqa: F811
    seams.cancel.return_value = True
    with (
        patch.object(gr, "_transition_reconciled", return_value=False),
        patch.object(gr.lane_notices, "notify_add_refusal") as notice,
    ):
        assert _reconcile(seams, _request(), failure("lane_user_not_found"))["result"] == "stale"
    notice.assert_not_called()


def test_an_ambiguous_schedule_cancel_goes_to_manual_review_for_a_non_lane_provider(seams, keep_flag_off):  # noqa: F811
    seams.cancel.return_value = False
    with patch.object(gr, "_manual_review", return_value={"statusCode": 200, "result": "manual"}) as review:
        out = gr._fail_definitively(
            _request(cloud_provider="aws"), failure("boom"), MagicMock(), presenter_factory=None
        )
    assert out["result"] == "manual"
    review.assert_called_once()


def test_the_lane_granted_path_passes_the_stored_member(seams):  # noqa: F811
    with patch.object(gr, "_transition_reconciled", return_value=False) as transition:
        with patch.object(gr, "_requeue_late_expiry_tombstone", return_value=None):
            _reconcile(
                seams,
                _request(),
                {"status": "success", "success": True, "error": None, "lane_member": "user:a@acme.example"},
            )
    assert transition.call_args.kwargs["lane_member"] == "user:a@acme.example"


# --- notices ----------------------------------------------------------------------------------------------------


def _req():
    return _request()


def test_user_not_found_dms_the_admins():
    with patch("src.services.providers.base._notify_user_not_found") as dm:
        lane_notices.notify_add_refusal(_req(), "lane_user_not_found", client=MagicMock())
    dm.assert_called_once_with("alice@example.com", "Oracle Cloud")


@pytest.mark.parametrize("code", ["lane_binding_edited", "lane_baseline_too_large"])
def test_the_two_binding_refusals_send_one_ops_alert(code):
    with patch("src.services.ops_notify.notify_operators") as alert:
        lane_notices.notify_add_refusal(_req(), code, client="c")
    alert.assert_called_once()
    assert alert.call_args.kwargs["reason"] == code.replace("lane_", "add_refused_")
    assert "alice@example.com" not in str(alert.call_args)


@pytest.mark.parametrize(
    "code", ["lane_member_refused", "lane_role_refused", "lane_expiry_refused", "lane_binding_limit"]
)
def test_the_other_refusals_send_nothing(code):
    with (
        patch("src.services.ops_notify.notify_operators") as alert,
        patch("src.services.providers.base._notify_user_not_found") as dm,
    ):
        lane_notices.notify_add_refusal(_req(), code, client="c")
    alert.assert_not_called()
    dm.assert_not_called()


def test_the_notice_never_raises():
    with patch("src.services.providers.base._notify_user_not_found", side_effect=RuntimeError("x")):
        lane_notices.notify_add_refusal(_req(), "lane_user_not_found", client="c")
    with patch("src.services.ops_notify.notify_operators", side_effect=RuntimeError("x")):
        lane_notices.notify_add_refusal(_req(), "lane_binding_edited", client="c")


def test_the_ops_reasons_have_canned_messages():
    from src.services.ops_notify import OPERATOR_MESSAGES

    assert {"add_refused_binding_edited", "add_refused_baseline_too_large"} <= set(OPERATOR_MESSAGES)


# --- the expiry schedule is kept for a lane's definite failure ---------------------------------------------------


@pytest.fixture
def scheduled_row(monkeypatch):
    from tests.core import test_oci_create_path as create

    original = create._row

    def with_schedule():
        row = original()
        row.scheduler_arn = "arn:scheduler"
        row.scheduler_name = "revoke-req-o"
        return row

    monkeypatch.setattr(create, "_row", with_schedule)


@pytest.fixture
def keep_flag_off(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "false")


def test_create_path_keeps_the_schedule_for_a_lane_refusal(scheduled_row, keep_flag_off):
    assert not gr.keep_schedule_on_decline()
    with (
        patch.object(approvals, "_record_provider_failure", return_value=True) as record,
        patch.object(approvals.lane_notices, "notify_add_refusal"),
    ):
        _run(lambda *a, **k: failure("lane_user_not_found"))
    assert record.call_args.kwargs["schedule_kept"] is True


def test_create_path_drops_the_schedule_when_the_account_is_someone_elses(scheduled_row, keep_flag_off):
    with (
        patch.object(approvals, "_record_provider_failure", return_value=True) as record,
        patch.object(approvals.lane_notices, "notify_add_refusal"),
    ):
        _run(lambda *a, **k: failure("lane_user_email_mismatch"))
    assert record.call_args.kwargs["schedule_kept"] is False


def test_create_path_still_cancels_for_a_non_lane_failure(scheduled_row, keep_flag_off):
    with (
        patch.object(approvals, "_record_provider_failure", return_value=True) as record,
        patch.object(approvals, "is_lane_provider", return_value=False),
        patch.object(gr, "is_lane_provider", return_value=False),
    ):
        _run(lambda *a, **k: failure("lane_user_not_found"))
    assert record.call_args.kwargs["schedule_kept"] is False


def test_reensure_path_keeps_the_schedule_for_a_lane_refusal(seams, keep_flag_off):  # noqa: F811
    assert not gr.keep_schedule_on_decline()
    with (
        patch.object(gr, "_transition_reconciled", return_value=True) as transition,
        patch.object(gr, "_notify_ops"),
        patch.object(gr, "_render_terminal"),
        patch.object(gr.lane_notices, "notify_add_refusal"),
    ):
        request = _request()
        assert _reconcile(seams, request, failure("lane_binding_edited"))["result"] == "failed"
    seams.cancel.assert_not_called()
    transition.assert_called_once_with(request, "failed", clear_schedule=False)
    assert request.scheduler_arn == "arn:scheduler"


def test_generic_branch_still_cancels_for_a_non_lane_provider(seams, keep_flag_off):  # noqa: F811
    seams.cancel.return_value = True
    with (
        patch.object(gr, "_transition_reconciled", return_value=True) as transition,
        patch.object(gr, "_notify_ops"),
        patch.object(gr, "_render_terminal"),
    ):
        request = _request(cloud_provider="aws")
        out = gr._fail_definitively(request, failure("boom"), MagicMock(), presenter_factory=None)
    assert out["result"] == "failed"
    seams.cancel.assert_called_once_with("arn:scheduler")
    transition.assert_called_once_with(request, "failed", clear_schedule=True)
    assert request.scheduler_arn is None
