"""Task 8: the duplicate guard's SECOND enforcement call site -- the Slack seam.

``create_request`` covers api/web/mcp only. The Slack modal path goes through
``_resolve_submission_snapshot`` instead, so a single call site would let EVERY
Slack request bypass the guard. Two sites, one function -- exactly how
``check_eligibility`` handles the same split.

Two exclusions are load-bearing here, and both have a test below:

* ``request_id`` -- by the time this seam runs, THIS request is already
  persisted as ``pending`` (``initialize_submission_request`` writes the
  resolved ``user_email`` in the same atomic transition), so the lookup would
  otherwise find itself. The exclusion happens INSIDE the walk, not in the
  caller: the index returns newest-first, so this request is the FIRST match
  and a caller-side ``!=`` would see only itself and skip the guard.
* ``created_at`` -- a request may only lose to an OLDER one, because this seam
  is re-entered on redrive.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.core.policies import RuleDecision
from src.models.request import AccessRequest
from src.services.submission_delivery import (
    _resolve_submission_snapshot,
    _SubmissionInitializationRejected,
)

ACCOUNT = {
    "account_id": "123456789012",
    "account_name": "prod-workloads",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
}

REQUESTER = "dana@acme.example"


@pytest.fixture()
def request_record() -> AccessRequest:
    """Reused from tests/services/test_submission_snapshot_approval_mode.py."""
    record = AccessRequest.create(
        user_email="",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
    )
    record.submission_delivery_status = "initializing"
    record.created_at = "2026-08-20T10:05:00+00:00"
    return record


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": REQUESTER}}}


def _pending(*, request_id, created_at, account_id="123456789012", user_email=REQUESTER):
    record = AccessRequest.create(
        user_email=user_email,
        slack_user_id="U01ABCDEFGH",
        account_id=account_id,
        cloud_provider="aws",
        permission="ReadOnly",
        justification="earlier ask",
    )
    record.request_id = request_id
    record.created_at = created_at
    record.status = "pending"
    return record


def _snapshot(request_record, *, pending_rows):
    """Resolve the snapshot with the REAL duplicate lookup running over
    ``pending_rows``, so a deleted guard call actually shows up as a failure."""

    def query(status, *, limit=25, start_key=None):
        # newest first, as the by_status GSI returns them
        rows = sorted(pending_rows, key=lambda r: r.created_at, reverse=True)
        return rows, None

    with (
        patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
        patch("src.services.submission_delivery.check_eligibility"),
        patch("src.core.requests.query_requests_by_status", query),
        patch(
            "src.services.submission_delivery.evaluate_request",
            return_value=RuleDecision(action="allow", rule_id=None),
        ),
        patch(
            "src.services.submission_delivery._auto_approve_toggle_enabled",
            return_value=False,
        ),
        patch(
            "src.services.submission_delivery.get_config_value",
            side_effect=lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"],
        ),
    ):
        return _resolve_submission_snapshot(_Client(), request_record)


class TestTheSlackSeamRefusesDuplicates:
    def test_an_older_pending_request_refuses_this_one(self, request_record):
        """THE POSITIVE CASE: this is what discriminates a working guard from
        dead code. The negative (redrive) test below passes either way."""
        older = _pending(request_id="req-older", created_at="2026-08-20T10:00:00+00:00")
        with pytest.raises(_SubmissionInitializationRejected) as caught:
            _snapshot(request_record, pending_rows=[older, _self_row(request_record)])
        assert caught.value.reason_code == "duplicate_request"

    def test_the_refusal_is_audited_with_the_blocking_request(self, request_record):
        older = _pending(request_id="req-older", created_at="2026-08-20T10:00:00+00:00")
        with (
            patch("src.services.submission_delivery.audit.emit") as emit,
            pytest.raises(_SubmissionInitializationRejected),
        ):
            _snapshot(request_record, pending_rows=[older, _self_row(request_record)])

        refusals = [c for c in emit.call_args_list if c.args and c.args[0] == "request.duplicate_refused"]
        assert len(refusals) == 1
        call = refusals[0]
        assert call.args[1] == REQUESTER
        assert call.args[2] == "user"
        assert call.kwargs["request_id"] == request_record.request_id
        assert call.kwargs["details"]["blocking_request_id"] == "req-older"

    def test_the_audit_row_keys_the_permission_as_role(self, request_record):
        """ONE action, ONE key name. ``request.duplicate_refused`` has two
        emitters -- this Slack seam and ``core.requests.create_request`` (which
        covers api/web/mcp) -- and core's copy keys the permission as
        details["role"], the convention every other emitter on the platform
        follows. Keyed as "permission" here, an audit query filtering on
        details.role silently returned only half this action's rows.

        Mirrors tests/core/test_approvals.py::TestApprovalTimeAccountBlock::
        test_the_audit_row_keys_the_permission_as_role.
        """
        older = _pending(request_id="req-older", created_at="2026-08-20T10:00:00+00:00")
        with (
            patch("src.services.submission_delivery.audit.emit") as emit,
            pytest.raises(_SubmissionInitializationRejected),
        ):
            _snapshot(request_record, pending_rows=[older, _self_row(request_record)])

        call = next(c for c in emit.call_args_list if c.args[0] == "request.duplicate_refused")
        assert call.kwargs["details"]["role"] == request_record.permission
        assert "permission" not in call.kwargs["details"]

    def test_finding_only_itself_is_not_a_duplicate(self, request_record):
        """This request is already persisted as pending when the seam runs, and
        the index returns it FIRST (newest-first). It must not refuse itself."""
        snapshot = _snapshot(request_record, pending_rows=[_self_row(request_record)])
        assert snapshot["user_email"] == REQUESTER

    def test_a_colleagues_pending_request_does_not_block(self, request_record):
        other = _pending(
            request_id="req-sam",
            created_at="2026-08-20T09:00:00+00:00",
            user_email="sam@acme.example",
        )
        snapshot = _snapshot(request_record, pending_rows=[other, _self_row(request_record)])
        assert snapshot["user_email"] == REQUESTER

    def test_another_account_does_not_block(self, request_record):
        other = _pending(
            request_id="req-other-acct",
            created_at="2026-08-20T09:00:00+00:00",
            account_id="900000001007",
        )
        snapshot = _snapshot(request_record, pending_rows=[other, _self_row(request_record)])
        assert snapshot["user_email"] == REQUESTER

    def test_redrive_of_an_older_request_is_not_refused_by_a_newer_one(self, request_record):
        """A transient snapshot failure leaves a row `initializing` and Lambda
        retries it. If the user resubmitted meanwhile, the redrive of the
        ORIGINAL must not lose to the newer row -- that would convert a
        transient blip into a permanently dead request."""
        request_record.created_at = "2026-08-20T10:00:00+00:00"
        newer = _pending(request_id="req-newer", created_at="2026-08-20T10:05:00+00:00")
        snapshot = _snapshot(request_record, pending_rows=[newer, _self_row(request_record)])
        assert snapshot["user_email"] == REQUESTER


def _self_row(request_record: AccessRequest) -> AccessRequest:
    """This request as the by_status index already holds it: pending, with the
    resolved email that initialize_submission_request wrote."""
    return _pending(
        request_id=request_record.request_id,
        created_at=request_record.created_at,
    )


class TestTheSlackSeamRefusesInFlightDuplicates:
    @pytest.mark.parametrize("status", ["processing", "grant_pending"])
    def test_an_older_in_flight_request_refuses_this_one(self, request_record, status):
        from datetime import datetime, timezone

        older = _pending(request_id="req-older", created_at="2026-08-20T10:00:00+00:00")
        older.status = status
        older.processing_started_at = datetime.now(timezone.utc).isoformat()
        with pytest.raises(_SubmissionInitializationRejected) as caught:
            _snapshot(request_record, pending_rows=[older, _self_row(request_record)])
        assert caught.value.reason_code == "duplicate_request"

    def test_an_approved_grant_still_does_not_refuse(self, request_record):
        """The expiry-window re-request flow is unchanged."""
        older = _pending(request_id="req-live", created_at="2026-08-20T10:00:00+00:00")
        older.status = "approved"
        _snapshot(request_record, pending_rows=[older, _self_row(request_record)])
