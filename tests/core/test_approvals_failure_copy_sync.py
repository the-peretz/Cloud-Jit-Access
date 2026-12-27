"""Issue #49 gap 1: a synchronous provider failure redraws every stored copy.

The real ``approve`` engine runs; only DynamoDB, the rules read, the account
read, the provider call and the ops alert are faked (the seam set
tests/core/test_approvals_stored_copies.py already uses). The Slack client is a
MagicMock, so every assertion is about the exact ``chat_update`` calls made.
"""

import logging
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.core.errors import ProviderDisabled
from src.handlers.slack_presenter import SlackMessagePresenter, request_state_view
from src.models.request import AccessRequest
from src.services.approval_presenter import stored_copies_presenter

ACCOUNT = {
    "account_id": "900000001000",
    "account_name": "test-account",
    "cloud_provider": "tencent",
    "approval_required": True,
    "available_roles": [{"name": "Billing", "time_limited": False}],
}
DECLINED = {"status": "failure", "success": False}
ALL_COPIES = [("C_APPROVALS", "1.1"), ("D_ADMIN1", "2.2"), ("D_ADMIN2", "3.3")]
OTHER_COPIES = ALL_COPIES[1:]
COPY_FAILURE_PREFIX = "Failed to update a stored approval message copy"


def _row():
    row = AccessRequest(
        request_id="r-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="Billing",
        justification="testing",
        status="pending",
        created_at="2026-10-01T08:00:00+00:00",
    )
    row.approval_message_refs = [
        {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"},
        {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"},
        {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"},
    ]
    row.approval_message_channel, row.approval_message_ts = "C_APPROVALS", "1.1"
    return row


CONFLICT = {"status": "pending", "success": False, "error": None, "error_code": "ConflictException"}


def _one_grant_pending_sibling(status, *, limit=25, start_key=None):
    if status != "grant_pending":
        return [], None
    sibling = _row()
    sibling.request_id, sibling.status = "r-0", "grant_pending"
    return [sibling], None


# Each failure site in approve() that reaches _record_provider_failure.
SITES = {
    "provider_declined": {"execute_assign_role": {"return_value": DECLINED}},
    "policy_validation": {"_get_validated_account": {"side_effect": ValueError("account not found")}},
    "snapshot_prepare": {"_prepare_provider_snapshot": {"return_value": (False, {})}},
    "provider_disabled": {
        "execute_assign_role": {"side_effect": ProviderDisabled("tencent", "approve", "Tencent Cloud")}
    },
    # A create conflict against an identical in-flight sibling closes this
    # request as a duplicate; it fails through the same helper.
    "superseded": {
        "execute_assign_role": {"return_value": CONFLICT},
        "query_requests_by_status": {"side_effect": _one_grant_pending_sibling},
        "mark_request_superseded": {"return_value": True},
        "send_request_superseded": {},
        "render_superseded_notice": {},
    },
}


@contextmanager
def engine_seams(row, durable, site="provider_declined", *, transition_lands=True):
    """``durable`` records what the fenced write stored. The write deliberately
    does NOT touch ``row``: the real one does not change the caller's
    in-memory object, and a seam that did would hide a missing status update."""

    def transition(_request_id, *, attempt_id, status, **kwargs):
        if not transition_lands or row.processing_attempt_id != attempt_id:
            return False
        durable.update(status=status, **kwargs)
        return True

    overrides = SITES[site]
    defaults = {
        "get_access_request": {"return_value": row},
        "evaluate_request": {"return_value": MagicMock(action="allow")},
        "claim_request_processing": {"return_value": True},
        "get_account": {"return_value": ACCOUNT},
        "get_provider": {"return_value": MagicMock()},
        "maybe_schedule_revocation": {},
        "persist_processing_grant_safety": {"return_value": True},
        "transition_processing_request": {"side_effect": transition},
        "notify_reconciliation_operators": {},
        "execute_assign_role": {"return_value": DECLINED},
    }
    defaults.update(overrides)
    patches = [patch.object(approvals, name, **kwargs) for name, kwargs in defaults.items()]
    for p in patches:
        p.start()
    try:
        yield
    finally:
        for p in reversed(patches):
            p.stop()


def _approve(row, presenter, client, site="provider_declined", **seam_kwargs):
    durable = {}
    with engine_seams(row, durable, site, **seam_kwargs):
        approvals.approve(
            request_id="r-1",
            approver_id="U_ADMIN",
            client=client,
            presenter=presenter,
            source="slack",
        )
    return durable.get("status")


def _updated(client):
    return [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list]


def _assert_failure_view(call):
    rendered = str(call.kwargs["blocks"])
    assert call.kwargs["text"] == "Access grant failed"
    assert "approve_request" in rendered  # Retry approval
    assert "deny_request" in rendered  # Deny


def _click_presenter(client):
    """The Slack-click presenter: the admin pressed the channel copy."""
    body = {"channel": {"id": "C_APPROVALS"}, "message": {"ts": "1.1"}}
    respond = MagicMock()
    return SlackMessagePresenter(client, body, respond), respond


class TestSlackClick:
    @pytest.mark.parametrize("site", sorted(SITES))
    def test_the_other_copies_are_redrawn_once_and_the_clicked_copy_is_not(self, site):
        row, client = _row(), MagicMock()
        presenter, respond = _click_presenter(client)

        assert _approve(row, presenter, client, site) == "failed"
        # The clicked copy is drawn by show_provider_failure, through respond...
        replaced = [c for c in respond.call_args_list if c.kwargs.get("replace_original") is True]
        assert replaced[-1].kwargs["text"] == "Access grant failed"
        # ...and the sync skips it: one chat.update per OTHER copy, nothing else.
        assert _updated(client) == OTHER_COPIES
        for call in client.chat_update.call_args_list:
            _assert_failure_view(call)

    def test_a_lost_failure_write_draws_nothing_on_the_other_copies(self):
        row, client = _row(), MagicMock()
        presenter, _respond = _click_presenter(client)

        assert _approve(row, presenter, client, transition_lands=False) is None
        assert _updated(client) == []


class TestStoredCopies:
    """The core half of the console and MCP paths: no clicked copy, so every
    stored copy is redrawn, once."""

    @pytest.mark.parametrize("site", sorted(SITES))
    def test_every_copy_is_redrawn_once_with_retry_and_deny(self, site):
        row, client = _row(), MagicMock()

        assert _approve(row, stored_copies_presenter(client), client, site) == "failed"
        assert _updated(client) == ALL_COPIES
        for call in client.chat_update.call_args_list:
            _assert_failure_view(call)
        client.chat_postMessage.assert_not_called()
        client.chat_postEphemeral.assert_not_called()

    def test_a_failing_chat_update_is_tried_once_per_copy_and_never_undoes_the_failure(self, caplog):
        row, client = _row(), MagicMock()
        client.chat_update.side_effect = RuntimeError("ratelimited")

        with caplog.at_level(logging.WARNING):
            assert _approve(row, stored_copies_presenter(client), client) == "failed"

        assert client.chat_update.call_count == len(ALL_COPIES)
        lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith(COPY_FAILURE_PREFIX)]
        assert len(lines) == len(ALL_COPIES)
        assert all("request_id=r-1" in m and "exception_class=RuntimeError" in m for m in lines)
        assert "ratelimited" not in caplog.text

    def test_a_lost_failure_write_redraws_nothing(self):
        row, client = _row(), MagicMock()

        assert _approve(row, stored_copies_presenter(client), client, transition_lands=False) is None
        assert _updated(client) == []


def test_the_clicked_copy_and_the_synced_copies_show_the_same_failed_view():
    """show_provider_failure (the source) and request_state_view (the sync)
    must agree, or the clicked copy and the others would disagree."""
    client = MagicMock()
    presenter, respond = _click_presenter(client)
    presenter.show_provider_failure("r-1")
    row = _row()
    row.status = "failed"

    text, blocks = request_state_view(row)
    assert respond.call_args.kwargs["text"] == text
    assert respond.call_args.kwargs["blocks"] == blocks


def test_a_kept_schedule_decline_shows_the_same_view_clicked_and_synced(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    row, client = _row(), MagicMock()
    row.scheduler_arn = "arn:schedule"
    row.scheduler_name = "revoke-r-1"
    row.expires_at = "2026-10-08T00:00:00+00:00"
    presenter, respond = _click_presenter(client)
    durable = {}
    with engine_seams(row, durable), patch.object(approvals, "cancel_revocation_schedule") as cancel:
        assert (
            approvals.approve(
                request_id="r-1",
                approver_id="U_ADMIN",
                client=client,
                presenter=presenter,
                source="slack",
            )
            is None
        )
    cancel.assert_not_called()
    source = [c for c in respond.call_args_list if c.kwargs.get("replace_original") is True][-1]
    synced = client.chat_update.call_args_list[0]
    assert source.kwargs["text"] == synced.kwargs["text"]
    assert source.kwargs["blocks"] == synced.kwargs["blocks"]
    assert "approve_request" not in str(source.kwargs["blocks"])
