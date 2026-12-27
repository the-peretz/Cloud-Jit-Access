from unittest.mock import MagicMock, patch

from src.core import requests as core_requests
from src.models.request import AccessRequest


def _processed(refs):
    r = AccessRequest(
        request_id="req-b",
        user_email="joel@acme.example",
        slack_user_id="U_JOEL",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="User Work",
        status="processing",
        created_at="2026-09-30T08:00:03+00:00",
    )
    r.submission_account_name = "dev"
    r.submission_approval_channel = "C_APPROVALS"
    r.submission_admin_user_ids = ["U_ADMIN1"]
    r.approval_message_refs = refs
    return r


def test_the_notice_ts_is_passed_and_every_copy_is_persisted():
    send = MagicMock(return_value=[{"channel": "C_APPROVALS", "ts": "3.3"}, {"channel": "D_ADMIN1", "ts": "9.9"}])
    request = _processed([{"channel": "C_APPROVALS", "ts": "3.3", "kind": "auto_approved"}])
    with (
        patch("src.services.dynamo.append_approval_message_refs") as append,
        patch("src.services.dynamo.update_approval_message_coordinates") as coords,
    ):
        core_requests.post_manual_approval_fallback(MagicMock(), request, _send_approval_request=send)
    assert send.call_args.kwargs == {"notice_ts": "3.3"}
    append.assert_called_once_with(
        "req-b",
        [
            {"channel": "C_APPROVALS", "ts": "3.3", "kind": "approval"},
            {"channel": "D_ADMIN1", "ts": "9.9", "kind": "approval"},
        ],
    )
    coords.assert_called_once_with("req-b", channel_id="C_APPROVALS", message_ts="3.3")


def test_no_notice_keeps_the_pinned_positional_call_shape():
    """tests/test_modals.py pins assert_called_once_with(client, processed, name, channel, admins, account_id)."""
    send = MagicMock(return_value=None)
    client = MagicMock()
    request = _processed(None)
    with patch("src.services.dynamo.append_approval_message_refs") as append:
        core_requests.post_manual_approval_fallback(client, request, _send_approval_request=send)
    send.assert_called_once_with(client, request, "dev", "C_APPROVALS", ["U_ADMIN1"], "900000001003")
    append.assert_not_called()
