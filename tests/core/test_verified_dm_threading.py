"""The verification result reaches the requester's DM, and only when real."""

from unittest.mock import MagicMock, patch

from src.models.request import AccessRequest


def granted_request():
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="aws",
        permission="AdminAccess",
        justification="Need access",
        status="granted",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.finalization_attempt_id = "attempt-1"
    request.grant_started_at = "2026-07-13T08:01:00+00:00"
    return request


def _finalize(**kwargs):
    from src.core.approvals import finalize_approval

    request = granted_request()
    account = {
        "account_id": "100012345678",
        "account_name": "Production",
        "cloud_provider": "aws",
        "available_roles": [{"name": "AdminAccess", "time_limited": False}],
    }
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals._get_validated_account", return_value=account),
        patch("src.core.approvals.transition_request_status", return_value=True),
        patch("src.core.approvals._emit_approval_audit"),
        patch("src.core.approvals._emit_grant_created_audit"),
        patch("src.core.approvals.send_request_result") as send,
    ):
        request.status = "finalizing"
        finalize_approval(request, "U_ADMIN", MagicMock(), **kwargs)
    return send


def test_verified_flag_reaches_the_dm():
    send = _finalize(verified=True)

    assert send.call_args.kwargs["verified"] is True


def test_default_makes_no_verification_claim():
    send = _finalize()

    assert send.call_args.kwargs.get("verified") is not True


def test_resume_path_resolves_no_provider_when_verification_is_off():
    """get_provider assumes an IAM role. With the feature dark, the resume
    path must stay exactly as side-effect-free as it was before.
    """
    from src.core.approvals import approve

    request = granted_request()
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.verification_enabled", return_value=False),
        patch("src.core.approvals.get_provider") as get_provider,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        approve(request_id="req-1", approver_id="U_ADMIN", client=MagicMock())

    get_provider.assert_not_called()
    finalize.assert_called_once()
    assert finalize.call_args.kwargs["verified"] is None
