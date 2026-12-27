"""Issue #49 gaps 2 and 3: reconciliation redraws every stored approval copy
for a row that has refs but no legacy pair, and on the expiry branch.

The real handle_grant_reconciliation_event, the real _expire_reconciled_grant
and the real production presenter factory (src.handlers.slack_presenter) run.
Only DynamoDB, the provider, the coverage lookup, the requester DM and the
audit write are faked; the Slack client is a MagicMock.
"""

import logging
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.presenter import NULL_PRESENTER
from src.models.request import AccessRequest
from src.services import grant_reconciliation

CHANNEL = {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"}
DM1 = {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"}
DM2 = {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"}
ALL_COPIES = [("C_APPROVALS", "1.1"), ("D_ADMIN1", "2.2"), ("D_ADMIN2", "3.3")]
COPY_FAILURE_PREFIX = "Failed to update a stored approval message copy"


def _pending(*, refs=(CHANNEL, DM1, DM2), legacy=(None, None), expiry_due=False):
    row = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-10-01T08:00:00+00:00",
        approver_id="admin@acme.example",
    )
    row.processing_attempt_id = "attempt-1"
    row.provider_operation_id = "task-1"
    row.grant_started_at = "2026-10-01T08:01:00+00:00"
    row.granted_at = row.grant_started_at
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-req-1"
    row.expires_at = "2026-10-01T20:01:00+00:00"
    row.reconciliation_generation = 0
    row.approval_message_refs = list(refs) if refs is not None else None
    row.approval_message_channel, row.approval_message_ts = legacy
    if expiry_due:
        row.grant_expiry_due_at = "2026-10-01T20:01:00+00:00"
    return row


def _provider(status):
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": status,
        "success": status == "success",
        "operation_id": "task-1",
        "error": None if status == "success" else "AccessDenied",
    }
    return provider


def _factory(client):
    """The production factory src/app.py injects."""
    from src.handlers.slack_presenter import approval_message_presenter

    return lambda channel_id, message_ts: approval_message_presenter(client, channel_id, message_ts)


def _run(request, client, *, provider, expired=True, covering=None, revoke=None):
    with (
        patch.object(grant_reconciliation, "_utc_now", return_value=datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)),
        patch.object(grant_reconciliation, "get_access_request", return_value=request),
        patch.object(grant_reconciliation, "get_provider", return_value=provider),
        patch.object(grant_reconciliation, "claim_grant_reconciliation", return_value=True),
        patch.object(grant_reconciliation, "transition_grant_pending_request", return_value=True),
        patch.object(grant_reconciliation, "cancel_revocation_schedule", return_value=True),
        patch.object(grant_reconciliation, "_notify_ops", return_value=True),
        patch.object(grant_reconciliation, "find_covering_grant", return_value=covering),
        patch.object(
            grant_reconciliation,
            "execute_revoke_role",
            return_value=revoke if revoke is not None else {"success": True},
        ),
        patch.object(grant_reconciliation, "expire_grant_pending_after_reconciliation", return_value=expired),
        patch.object(
            grant_reconciliation, "_manual_review", return_value={"statusCode": 202, "result": "manual_review"}
        ),
        patch("src.core.grants.emit_access_ended") as dm,
        patch("src.core.audit.emit"),
    ):
        result = grant_reconciliation.handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "req-1", "generation": 0},
            client,
            owner_id="lambda-1",
            presenter_factory=_factory(client),
        )
    return result, dm


def _updated(client):
    return [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list]


class TestRefsOnlyRows:
    """Gap 2: refs recorded, legacy pair never written (the coordinate write
    failed, delivery was DM-only, or the post response had no ts, and no click
    ever backfilled it)."""

    def test_a_definitive_failure_redraws_every_copy_once(self):
        client = MagicMock()
        result, _ = _run(_pending(), client, provider=_provider("failure"))

        assert result == {"statusCode": 200, "result": "failed"}
        assert _updated(client) == ALL_COPIES
        for call in client.chat_update.call_args_list:
            rendered = str(call.kwargs["blocks"])
            assert "still pending" not in rendered
            assert "approve_request" in rendered and "deny_request" in rendered

    def test_a_grant_hands_finalize_a_presenter_aimed_at_the_first_approval_ref(self):
        request, client = _pending(), MagicMock()
        with patch("src.core.approvals.finalize_approval") as finalize:
            result, _ = _run(request, client, provider=_provider("success"))

        assert result == {"statusCode": 200, "result": "granted"}
        presenter = finalize.call_args.kwargs["presenter"]
        assert presenter is not NULL_PRESENTER
        # finalize_approval ends with show_resolved + _sync_copies on this presenter.
        request.status = "approved"
        presenter.show_resolved("approved", request.approver_id)
        presenter.sync_copies(request)
        assert _updated(client) == ALL_COPIES  # source drawn once, then skipped by the sync
        for call in client.chat_update.call_args_list:
            assert "*Approved*" in str(call.kwargs["blocks"])

    def test_refs_holding_only_an_auto_approved_notice_draw_nothing(self):
        notice = {"channel": "C_APPROVALS", "ts": "9.9", "kind": "auto_approved"}
        client = MagicMock()
        result, _ = _run(_pending(refs=[notice]), client, provider=_provider("failure"))

        assert result == {"statusCode": 200, "result": "failed"}
        client.chat_update.assert_not_called()

    def test_a_malformed_first_ref_is_skipped_for_the_next_valid_one(self):
        broken = {"channel": "C_BROKEN", "ts": 1.1, "kind": "approval"}  # a non-string ts
        client = MagicMock()
        _run(_pending(refs=[broken, DM1, DM2]), client, provider=_provider("failure"))

        assert _updated(client) == [("D_ADMIN1", "2.2"), ("D_ADMIN2", "3.3")]

    def test_the_legacy_pair_still_wins_when_both_exist(self):
        """A click backfill pointed the legacy pair at a DM; that DM stays the
        source and every copy is still drawn exactly once."""
        client = MagicMock()
        _run(_pending(legacy=("D_ADMIN1", "2.2")), client, provider=_provider("failure"))

        assert _updated(client) == [("D_ADMIN1", "2.2"), ("C_APPROVALS", "1.1"), ("D_ADMIN2", "3.3")]


class TestReconciliationExpiry:
    """Gap 3: a grant that lands after its expiry is revoked (or kept for a
    covering grant) and the row goes expired; the copies must leave "Check
    grant status"."""

    @pytest.mark.parametrize("legacy", [("C_APPROVALS", "1.1"), (None, None)], ids=["legacy-pair", "refs-only"])
    def test_every_copy_is_redrawn_once_to_expired_with_no_buttons(self, legacy):
        client = MagicMock()
        result, dm = _run(_pending(legacy=legacy, expiry_due=True), client, provider=_provider("success"))

        assert result == {"statusCode": 200, "result": "expired"}
        dm.assert_called_once()
        assert _updated(client) == ALL_COPIES
        for call in client.chat_update.call_args_list:
            rendered = str(call.kwargs["blocks"])
            assert "Request status: expired" in rendered
            assert "approve_request" not in rendered
            assert "deny_request" not in rendered

    def test_a_covered_expiry_is_redrawn_too(self):
        client = MagicMock()
        covering = MagicMock(request_id="req-later")
        result, dm = _run(_pending(expiry_due=True), client, provider=_provider("success"), covering=covering)

        assert result == {"statusCode": 200, "result": "expired"}
        dm.assert_not_called()
        assert _updated(client) == ALL_COPIES
        assert all("Request status: expired" in str(c.kwargs["blocks"]) for c in client.chat_update.call_args_list)

    def test_a_stale_expiry_write_draws_nothing(self):
        client = MagicMock()
        result, _ = _run(_pending(expiry_due=True), client, provider=_provider("success"), expired=False)

        assert result == {"statusCode": 200, "result": "stale"}
        client.chat_update.assert_not_called()

    def test_an_unconfirmed_revoke_goes_to_manual_review_and_draws_nothing(self):
        client = MagicMock()
        result, _ = _run(_pending(expiry_due=True), client, provider=_provider("success"), revoke={"success": False})

        assert result == {"statusCode": 202, "result": "manual_review"}
        client.chat_update.assert_not_called()

    def test_a_failing_chat_update_is_tried_once_per_copy_and_never_changes_the_result(self, caplog):
        client = MagicMock()
        client.chat_update.side_effect = RuntimeError("ratelimited")
        with caplog.at_level(logging.WARNING):
            result, _ = _run(_pending(expiry_due=True), client, provider=_provider("success"))

        assert result == {"statusCode": 200, "result": "expired"}
        assert client.chat_update.call_count == len(ALL_COPIES)  # once each, never retried
        # The two synced copies log the #44 line (request id + class only). The
        # source copy logs through replace_source's pre-existing line.
        lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith(COPY_FAILURE_PREFIX)]
        assert len(lines) == len(ALL_COPIES) - 1
        assert all("request_id=req-1" in m and "exception_class=RuntimeError" in m for m in lines)

    def test_without_a_factory_the_expiry_draws_nothing(self):
        client = MagicMock()
        with (
            patch.object(grant_reconciliation, "find_covering_grant", return_value=None),
            patch.object(grant_reconciliation, "execute_revoke_role", return_value={"success": True}),
            patch.object(grant_reconciliation, "expire_grant_pending_after_reconciliation", return_value=True),
            patch("src.core.grants.emit_access_ended"),
            patch("src.core.audit.emit"),
        ):
            result = grant_reconciliation._expire_reconciled_grant(_pending(expiry_due=True), MagicMock(), client)

        assert result == {"statusCode": 200, "result": "expired"}
        client.chat_update.assert_not_called()
