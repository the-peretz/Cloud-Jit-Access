"""The Slack seam's copy of the recent-identical-grant rule.

Same helper as core.requests.create_request (core.requests.recent_identical_request),
so the two sites cannot disagree. Incident 2026-11-02: two Re-request clicks 13 s apart.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.policies import RuleDecision
from src.models.request import AccessRequest
from src.services import notifications
from src.services.submission_delivery import (
    _resolve_submission_snapshot,
    _SubmissionInitializationRejected,
)

NOW = datetime(2026, 11, 2, 4, 18, 5, tzinfo=timezone.utc)
REQUESTER = "dana@acme.example"
ACCOUNT_ID = "900000001009"
PERMISSION = "DevAdministratorAccess"
ACCOUNT = {
    "account_id": ACCOUNT_ID,
    "account_name": "dev",
    "cloud_provider": "aws",
    "available_roles": [{"name": PERMISSION, "time_limited": True, "duration_hours": 8}],
}


def _record(**fields) -> AccessRequest:
    record = AccessRequest.create(
        user_email=fields.pop("user_email", ""),
        slack_user_id="U01ABCDEFGH",
        account_id=ACCOUNT_ID,
        cloud_provider="aws",
        permission=fields.pop("permission", PERMISSION),
        justification="j",
    )
    for key, value in fields.items():
        setattr(record, key, value)
    return record


@pytest.fixture()
def this_request() -> AccessRequest:
    record = _record()
    record.submission_delivery_status = "initializing"
    record.created_at = NOW.isoformat()
    return record


def _earlier(*, status="approved", age_seconds=13, request_id="req-earlier", **fields) -> AccessRequest:
    record = _record(user_email=fields.pop("user_email", REQUESTER), **fields)
    record.request_id = request_id
    record.status = status
    record.created_at = (NOW - timedelta(seconds=age_seconds)).isoformat()
    record.expires_at = "2026-11-02T08:17:52+00:00"
    return record


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": REQUESTER}}}


def _snapshot(request, *rows, wall=NOW):
    by_id = {r.request_id: r for r in rows}

    def recent(status, created_after_iso, *, limit=100, start_key=None):
        return [r for r in rows if r.status == status and r.created_at > created_after_iso], None

    with (
        patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
        patch("src.services.submission_delivery.check_eligibility"),
        patch("src.core.requests.query_requests_by_status", lambda *a, **k: ([], None)),
        patch("src.core.requests.query_requests_by_status_created_after", recent),
        patch("src.core.requests.get_access_request", lambda request_id, consistent=False: by_id.get(request_id)),
        patch("src.core.requests._utc_now", return_value=wall),
        patch(
            "src.services.submission_delivery.evaluate_request",
            return_value=RuleDecision(action="allow", rule_id=None),
        ),
        patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=False),
        patch(
            "src.services.submission_delivery.get_config_value",
            side_effect=lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"],
        ),
    ):
        return _resolve_submission_snapshot(_Client(), request)


@pytest.mark.parametrize("recent_identical_flag_state", ["on"], indirect=True)
class TestSlackSeam:
    def test_a_double_click_is_refused(self, recent_identical_flag_state, this_request):
        with pytest.raises(_SubmissionInitializationRejected) as caught:
            _snapshot(this_request, _earlier())
        assert caught.value.reason_code == "recent_identical_grant"

    def test_the_refusal_is_audited_with_its_reason(self, recent_identical_flag_state, this_request):
        with (
            patch("src.services.submission_delivery.audit.emit") as emit,
            pytest.raises(_SubmissionInitializationRejected),
        ):
            _snapshot(this_request, _earlier())
        call = next(c for c in emit.call_args_list if c.args[0] == "request.duplicate_refused")
        assert call.kwargs["request_id"] == this_request.request_id
        assert call.kwargs["details"]["reason"] == "recent_identical_grant"
        assert call.kwargs["details"]["blocking_request_id"] == "req-earlier"
        assert call.kwargs["details"]["role"] == PERMISSION

    def test_an_extension_121_seconds_later_is_allowed(self, recent_identical_flag_state, this_request):
        assert _snapshot(this_request, _earlier(age_seconds=121))["user_email"] == REQUESTER

    def test_a_different_permission_is_allowed(self, recent_identical_flag_state, this_request):
        assert _snapshot(this_request, _earlier(permission="ReadOnlyAccess"))["user_email"] == REQUESTER

    def test_a_different_user_is_allowed(self, recent_identical_flag_state, this_request):
        assert _snapshot(this_request, _earlier(user_email="sam@acme.example"))["user_email"] == REQUESTER

    @pytest.mark.parametrize("status", ["denied", "failed", "expired", "revoked"])
    def test_a_finished_unsuccessful_request_does_not_block(self, recent_identical_flag_state, this_request, status):
        assert _snapshot(this_request, _earlier(status=status))["user_email"] == REQUESTER

    def test_a_processing_row_with_a_dead_lease_does_not_block(self, recent_identical_flag_state, this_request):
        with patch("src.core.approvals.processing_lease_is_live", return_value=False):
            assert _snapshot(this_request, _earlier(status="processing"))["user_email"] == REQUESTER

    def test_a_newer_row_never_refuses_the_redrive_of_an_older_request(self, recent_identical_flag_state, this_request):
        this_request.created_at = (NOW - timedelta(seconds=60)).isoformat()
        assert _snapshot(this_request, _earlier(age_seconds=10))["user_email"] == REQUESTER

    def test_the_request_does_not_refuse_itself(self, recent_identical_flag_state, this_request):
        """Older created_at, so only exclude_request_id (not the strict older-row rule) can save it."""
        me = _earlier(request_id=this_request.request_id, age_seconds=10)
        assert _snapshot(this_request, me)["user_email"] == REQUESTER

    def test_a_redriven_second_click_is_still_refused_minutes_later(self, recent_identical_flag_state, this_request):
        """The window is anchored on the request's own created_at, not processing time:
        the redrive (rate(5 minutes)) runs 300 s after the 13 s-earlier grant."""
        with pytest.raises(_SubmissionInitializationRejected) as caught:
            _snapshot(this_request, _earlier(age_seconds=13), wall=NOW + timedelta(seconds=300))
        assert caught.value.reason_code == "recent_identical_grant"

    def test_a_genuinely_later_request_still_passes_on_redrive(self, recent_identical_flag_state, this_request):
        snapshot = _snapshot(this_request, _earlier(age_seconds=121), wall=NOW + timedelta(seconds=300))
        assert snapshot["user_email"] == REQUESTER

    def test_an_unparseable_created_at_falls_back_to_wall_clock(self, recent_identical_flag_state, this_request):
        this_request.created_at = "not-a-date"
        earlier = _earlier(age_seconds=13)
        earlier.created_at = "2026-11-02T04:17:52+00:00"
        # Wall clock NOW: the earlier row is inside the window, and "<" on strings holds.
        with pytest.raises(_SubmissionInitializationRejected):
            _snapshot(this_request, earlier)

    def test_a_replaceable_pending_row_cannot_bypass_the_rule(self, recent_identical_flag_state, this_request):
        pending = _earlier(status="pending", request_id="req-pending", age_seconds=30)
        pending.source = "mcp"
        this_request.source = "slack"

        def by_status(status, *, limit=25, start_key=None):
            return ([pending] if status == "pending" else []), None

        with (
            patch("src.core.request_replacement.replacement_permitted", return_value=True),
            pytest.raises(_SubmissionInitializationRejected) as caught,
            patch("src.core.requests.query_requests_by_status", by_status),
        ):
            _snapshot(this_request, _earlier())
        assert caught.value.reason_code == "recent_identical_grant"


@pytest.mark.parametrize("recent_identical_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_or_killed_the_slack_seam_is_unchanged(recent_identical_flag_state, this_request):
    assert _snapshot(this_request, _earlier())["user_email"] == REQUESTER


def test_the_requester_is_told_what_happened_in_a_dm():
    client = MagicMock()
    notifications.send_submission_rejection(
        client, slack_user_id="U01", client_msg_id="m1", reason_code="recent_identical_grant"
    )
    text = client.chat_postMessage.call_args.kwargs["text"]
    assert client.chat_postMessage.call_args.kwargs["channel"] == "U01"
    assert "a moment ago" in text and "not submitted twice" in text
    assert "already have this access" in text and "will get a message" not in text
    assert text != notifications._DEFAULT_REJECTION_COPY
