"""Spec 5.3 Add: when the member the lane stored is not the one the bot sent, ops hear once, on both paths."""

from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.services import grant_reconciliation as gr
from src.services import lane_notices
from tests.core.test_oci_create_path import PENDING_OP, SUCCESS, _run
from tests.services.test_reconciliation_oci import _request, seams  # noqa: F401 -- shared fixture and row builder

pytestmark = [
    pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("oci_flag_state"),
]

SENT = "user:a@acme.example"
OTHER = "user:b@acme.example"


# --- the notice -------------------------------------------------------------------------------------------------


def _row(principal=SENT, provider="gcp"):
    return MagicMock(request_id="r1", account_id="proj-a", cloud_provider=provider, provider_principal_id=principal)


def test_a_different_member_sends_one_claimed_alert_with_both_members_in_the_dm_only():
    with (
        patch.object(lane_notices, "claim_row_alert", return_value=True) as claim,
        patch("src.services.ops_notify.notify_operators") as alert,
    ):
        lane_notices.notify_member_differs(_row(), OTHER, client="c")
    claim.assert_called_once()
    assert claim.call_args.kwargs["kind"] == "lane_member_differs"
    alert.assert_called_once()
    assert alert.call_args.kwargs["reason"] == "member_differs"
    detail = alert.call_args.kwargs["detail"]
    for must in ("r1", "proj-a", SENT, OTHER):
        assert must in detail
    assert alert.call_args.kwargs["lane_names"]["provider"] == "Google Cloud"


def test_a_second_claim_sends_nothing():
    with (
        patch.object(lane_notices, "claim_row_alert", return_value=False),
        patch("src.services.ops_notify.notify_operators") as alert,
    ):
        lane_notices.notify_member_differs(_row(), OTHER, client="c")
    alert.assert_not_called()


@pytest.mark.parametrize("stored", [SENT, SENT.upper(), None, "", 7])
def test_the_same_or_no_member_sends_nothing(stored):
    with (
        patch.object(lane_notices, "claim_row_alert", return_value=True) as claim,
        patch("src.services.ops_notify.notify_operators") as alert,
    ):
        lane_notices.notify_member_differs(_row(), stored, client="c")
    claim.assert_not_called()
    alert.assert_not_called()


def test_a_failed_claim_still_alerts_and_a_failed_alert_never_raises():
    with (
        patch.object(lane_notices, "claim_row_alert", side_effect=RuntimeError("down")),
        patch("src.services.ops_notify.notify_operators", side_effect=RuntimeError("slack")) as alert,
    ):
        lane_notices.notify_member_differs(_row(), OTHER, client="c")
    alert.assert_called_once()


def test_the_alert_copy_names_the_lane_and_no_user():
    from src.core.lanes import lane_alert_names
    from src.services import ops_notify

    text = ops_notify._canned_message("member_differs", lane_alert_names("gcp"))
    assert "Google Cloud" in text and "{" not in text and "Oracle" not in text


# --- the create path --------------------------------------------------------------------------------------------


def test_create_path_alerts_when_the_stored_member_differs():
    with patch.object(approvals.lane_notices, "notify_member_differs") as notice:
        out = _run(lambda *a, **k: {**SUCCESS, "lane_member": OTHER})
    notice.assert_called_once()
    assert notice.call_args.args[1] == OTHER
    assert notice.call_args.kwargs["client"] is out.client
    out.finalize.assert_called_once()


def test_create_path_without_a_lane_member_sends_nothing_for_an_oci_row():
    with patch.object(approvals.lane_notices, "notify_member_differs") as notice:
        _run(lambda *a, **k: SUCCESS)
    notice.assert_not_called()


def test_create_path_does_not_alert_for_a_pending_grant():
    with patch.object(approvals.lane_notices, "notify_member_differs") as notice:
        _run(lambda *a, **k: PENDING_OP)
    notice.assert_not_called()


# --- the reconcile path -----------------------------------------------------------------------------------------


def _ok(**extra):
    return {"status": "success", "success": True, "error": None, **extra}


def _reconcile_ok(seams, result, **row):  # noqa: F811
    seams.check.return_value = result
    with patch("src.core.approvals.finalize_approval"), patch.object(gr, "_terminal_presenter"):
        return gr._reconcile_lane_result(
            _request(**row), result, MagicMock(), claimed_generation=1, presenter_factory=None
        )


def test_reconcile_alerts_when_the_stored_member_differs(seams):  # noqa: F811
    with patch.object(gr.lane_notices, "notify_member_differs") as notice:
        out = _reconcile_ok(seams, _ok(lane_member=OTHER))
    assert out["result"] == "granted"
    notice.assert_called_once()
    assert notice.call_args.args[1] == OTHER


def test_reconcile_does_not_alert_when_the_row_was_not_moved_to_granted(seams):  # noqa: F811
    seams.granted.return_value = False
    with (
        patch.object(gr.lane_notices, "notify_member_differs") as notice,
        patch.object(gr, "_requeue_late_expiry_tombstone", return_value=None),
    ):
        out = _reconcile_ok(seams, _ok(lane_member=OTHER))
    assert out["result"] == "stale"
    notice.assert_not_called()


def test_reconcile_without_a_lane_member_sends_nothing_for_an_oci_row(seams):  # noqa: F811
    with patch.object(gr.lane_notices, "notify_member_differs") as notice:
        _reconcile_ok(seams, _ok())
    notice.assert_not_called()
