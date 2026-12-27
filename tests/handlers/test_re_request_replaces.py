"""Inverted threat-model case 38 / M10. Since 2026-09-22 a Request-again click
stores source="slack" (the click surface); ancestry is the audit-only
origin_source. So a human's click CAN replace their own pending mcp request,
and a non-original clicker never reaches begin_submission at all."""

from unittest.mock import MagicMock, patch

from src.handlers import re_request
from src.models.request import AccessRequest


def _original(slack_user_id="U01ABCDEFGH"):
    record = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id=slack_user_id,
        account_id="900000001002",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        request_id="req-orig",
        source="mcp",
    )
    record.status = "approved"
    return record


def _body(user="U01ABCDEFGH"):
    return {"user": {"id": user}, "actions": [{"value": "req-orig", "action_ts": "1.0"}]}


def test_a_re_request_submits_as_slack_with_mcp_kept_only_as_origin():
    with (
        patch("src.handlers.re_request.get_access_request", return_value=_original()),
        patch("src.handlers.re_request.get_account", return_value={"available_roles": [{"name": "ReadOnly"}]}),
        patch("src.handlers.re_request.validate_account_role_catalog", return_value=[{"name": "ReadOnly"}]),
        patch("src.handlers.re_request.core_requests.begin_submission") as begin,
        patch("src.handlers.re_request.core_requests.resume_submission", return_value=MagicMock()),
        patch("src.handlers.re_request.core_requests.route_approval"),
    ):
        re_request.handle_re_request_lazy(_body(), MagicMock())
    kwargs = begin.call_args.kwargs
    assert kwargs["source"] == "slack"
    assert kwargs["origin_source"] == "mcp"
    assert "self_submitted" not in kwargs  # slack is self by construction, never stamped


def test_a_different_clicker_never_submits():
    with (
        patch("src.handlers.re_request.get_access_request", return_value=_original()),
        patch("src.handlers.re_request.core_requests.begin_submission") as begin,
    ):
        re_request.handle_re_request_lazy(_body(user="U0OTHER0001"), MagicMock())
    begin.assert_not_called()
