"""Task 15: Oracle propagation line, unverified-work-email requester line, one admin DM sent once."""

from dataclasses import replace
from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest
from src.services import notifications
from src.services.notifications import build_request_result_blocks

OCI_PROPAGATION_LINE = "Oracle access can take about 2 minutes to start working."
OCI_UNVERIFIED_EMAIL_LINE = (
    "Your Oracle work email is not verified yet, so console sign-in will fail until IT verifies it."
)

pytestmark = [
    pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("oci_flag_state"),
]


def _text(**kwargs) -> str:
    base = dict(status="approved", account_name="prod", permission="Admin", cloud_provider="oci", account_id="DEFAULT")
    base.update(kwargs)
    return build_request_result_blocks(**base)[1]["text"]["text"]


def test_copy_is_exact():
    assert notifications._LANE_PROPAGATION_LINES["oci"] == OCI_PROPAGATION_LINE
    assert set(notifications._LANE_PROPAGATION_LINES) == {"oci", "gcp", "azure"}
    assert notifications._LANE_UNVERIFIED_EMAIL_LINES == {"oci": OCI_UNVERIFIED_EMAIL_LINE}


def test_propagation_line_only_for_oci():
    assert OCI_PROPAGATION_LINE in _text()
    assert OCI_UNVERIFIED_EMAIL_LINE not in _text()
    assert OCI_UNVERIFIED_EMAIL_LINE in _text(email_unverified=True)
    for provider in ("aws", "aws-gov", "tencent", "alicloud"):
        text = _text(cloud_provider=provider, email_unverified=True)
        assert OCI_PROPAGATION_LINE not in text
        assert OCI_UNVERIFIED_EMAIL_LINE not in text
    assert OCI_PROPAGATION_LINE not in _text(status="denied")
    assert OCI_UNVERIFIED_EMAIL_LINE not in _text(status="denied", email_unverified=True)


def test_notices_are_keyed_by_the_catalog_lane_value():
    """The copy is looked up by the entry's ``lane``; a lane with no copy gets none (never Oracle's text)."""
    other_lane = replace(notifications.get_catalog_entry("oci"), lane="gcp")
    with patch.object(notifications, "get_catalog_entry", return_value=other_lane):
        text = _text(cloud_provider="gcp", email_unverified=True)
    assert OCI_PROPAGATION_LINE not in text
    assert OCI_UNVERIFIED_EMAIL_LINE not in text


def _request():
    request = AccessRequest(
        request_id="req-o",
        user_email="a@example.com",
        slack_user_id="U_REQ",
        account_id="DEFAULT",
        cloud_provider="oci",
        permission="Admin",
        justification="work",
        status="finalizing",
        created_at="2026-11-19T09:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.finalization_attempt_id = "attempt-1"
    return request


def _finalize(*, claim=True, alert_claim=True, notify=True, **kwargs):
    from src.core.approvals import finalize_approval

    request = _request()
    account = {
        "account_id": "DEFAULT",
        "account_name": "prod",
        "cloud_provider": "oci",
        "available_roles": [{"name": "Admin", "time_limited": False}],
    }
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_finalization", return_value=claim),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals._get_validated_account", return_value=account),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals._emit_approval_audit"),
        patch("src.core.approvals._emit_grant_created_audit"),
        patch("src.core.approvals.refresh_and_render", return_value=request),
        patch("src.core.approvals.send_request_result") as send,
        patch("src.core.approvals.claim_row_alert", return_value=alert_claim) as claim_alert,
        patch("src.core.approvals.notify_reconciliation_operators", return_value=notify) as notify_ops,
    ):
        finalize_approval(request, "U_ADMIN", MagicMock(), **kwargs)
    return send, claim_alert, notify_ops


def test_unverified_email_notice_sent_once_at_granted():
    send, claim_alert, notify_ops = _finalize(email_unverified=True)
    assert send.call_args.kwargs["email_unverified"] is True
    notify_ops.assert_called_once()
    assert notify_ops.call_args.kwargs["reason"] == "lane_email_unverified"
    detail = notify_ops.call_args.kwargs["detail"]
    assert "req-o" in detail and "DEFAULT" in detail
    assert claim_alert.call_args.kwargs["kind"] == "lane_email_unverified"
    assert claim_alert.call_args.kwargs["window"] is None

    # A second finalize_approval on the same row loses the finalization claim: nothing more is sent.
    send2, claim_alert2, notify2 = _finalize(claim=False, email_unverified=True)
    send2.assert_not_called()
    notify2.assert_not_called()
    claim_alert2.assert_not_called()


def test_admin_dm_not_repeated_when_alert_already_claimed_but_requester_line_still_sent():
    send, _, notify_ops = _finalize(alert_claim=False, email_unverified=True)
    notify_ops.assert_not_called()
    assert send.call_args.kwargs["email_unverified"] is True


def test_verified_or_unknown_email_sends_nothing_extra():
    send, claim_alert, notify_ops = _finalize()
    assert send.call_args.kwargs.get("email_unverified") is False
    notify_ops.assert_not_called()
    claim_alert.assert_not_called()


def test_failed_admin_notify_never_fails_finalization(caplog):
    send, _, notify_ops = _finalize(notify=False, email_unverified=True)
    send.assert_called_once()
    notify_ops.assert_called_once()
    assert "not fully delivered" in caplog.text


def test_recover_finalization_failure_sends_no_requester_line():
    from src.core import approvals

    presenter = MagicMock()
    with (
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.send_request_result") as send,
        patch("src.core.approvals.notify_reconciliation_operators") as notify_ops,
    ):
        approvals._recover_finalization_failure("req-o", "U_ADMIN", "attempt-1", MagicMock(), presenter)
    send.assert_not_called()
    notify_ops.assert_not_called()


def test_unverified_notice_after_lost_reply_comes_from_reensure():
    """Reconciliation's re-ensure result carries the flag; the granted branch passes it to finalize_approval."""
    from src.services import grant_reconciliation as gr

    request = _request()
    request.status = "grant_pending"
    for verified, expected in ((False, True), (True, False), (None, False)):
        result = {"status": "success", "success": True, "error": None, "work_email_verified": verified}
        with (
            patch.object(gr, "_transition_reconciled", return_value=True),
            patch.object(gr, "_terminal_presenter", return_value=MagicMock()),
            patch("src.core.approvals.finalize_approval") as finalize,
        ):
            outcome = gr._reconcile_lane_result(
                request, result, MagicMock(), claimed_generation=1, presenter_factory=MagicMock()
            )
        assert outcome["result"] == "granted"
        assert finalize.call_args.kwargs["email_unverified"] is expected


def test_approval_path_flag_is_true_only_for_an_explicit_false():
    from src.core.approvals import _email_unverified

    assert _email_unverified({"work_email_verified": False}) is True
    assert _email_unverified({"work_email_verified": True}) is False
    assert _email_unverified({"work_email_verified": None}) is False
    assert _email_unverified({}) is False
    assert _email_unverified(None) is False


def _resume(*, unverified):
    """finalize_approval on a row the granted write marked, after an earlier attempt died post-claim."""
    from src.core.approvals import finalize_approval

    request = _request()
    request.lane_email_unverified = True if unverified else None
    account = {
        "account_id": "DEFAULT",
        "account_name": "prod",
        "cloud_provider": "oci",
        "available_roles": [{"name": "Admin", "time_limited": False}],
    }
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals._get_validated_account", return_value=account),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals.maybe_schedule_revocation"),
        patch("src.core.approvals._emit_approval_audit"),
        patch("src.core.approvals._emit_grant_created_audit"),
        patch("src.core.approvals.refresh_and_render", return_value=request),
        patch("src.core.approvals.send_request_result") as send,
        patch("src.core.approvals.claim_row_alert", return_value=True),
        patch("src.core.approvals.notify_reconciliation_operators", return_value=True) as notify_ops,
    ):
        # No email_unverified argument: exactly what approve()'s granted/finalizing resume passes.
        finalize_approval(request, "U_ADMIN", MagicMock())
    return send, notify_ops


def test_resumed_finalization_still_tells_requester_and_admin_once():
    send, notify_ops = _resume(unverified=True)
    assert send.call_args.kwargs["email_unverified"] is True
    notify_ops.assert_called_once()


def test_resumed_finalization_of_a_verified_grant_adds_no_line():
    send, notify_ops = _resume(unverified=False)
    assert send.call_args.kwargs["email_unverified"] is False
    notify_ops.assert_not_called()


def test_the_flag_round_trips_through_the_row_model():
    from src.models.request import AccessRequest

    row = _request()
    assert "lane_email_unverified" not in row.to_item()
    row.lane_email_unverified = True
    assert AccessRequest.from_item(row.to_item()).lane_email_unverified is True


def test_reconcile_granted_write_carries_the_flag():
    from src.services import grant_reconciliation as gr

    request = _request()
    for verified, expected in ((False, True), (True, False), (None, False)):
        result = {"status": "success", "success": True, "error": None, "work_email_verified": verified}
        with (
            patch.object(gr, "_transition_reconciled", return_value=True) as transition,
            patch.object(gr, "_terminal_presenter", return_value=MagicMock()),
            patch("src.core.approvals.finalize_approval"),
        ):
            gr._reconcile_lane_result(request, result, MagicMock(), claimed_generation=1, presenter_factory=MagicMock())
        assert transition.call_args.kwargs["email_unverified"] is expected
