"""Issue #44. The presenter for a decision made OFF Slack (web console, MCP):
there is no clicked message, so every stored copy is re-rendered and nobody is
messaged."""

import logging
from unittest.mock import MagicMock

import pytest

from src.core.presenter import Presenter
from src.handlers.slack_presenter import StoredCopiesPresenter
from src.models.request import AccessRequest

CHANNEL = {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"}
DM1 = {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"}
DM2 = {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"}
ALL = [("C_APPROVALS", "1.1"), ("D_ADMIN1", "2.2"), ("D_ADMIN2", "3.3")]


def _request(status, refs=(CHANNEL, DM1, DM2), legacy=("C_APPROVALS", "1.1")):
    r = AccessRequest(
        request_id="req-c",
        user_email="k@acme.example",
        slack_user_id="U_JOEL",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="User Work",
        status=status,
        created_at="2026-10-01T08:00:00+00:00",
        approver_id="admin@acme.example",
    )
    r.approval_message_refs = list(refs) if refs is not None else None
    r.approval_message_channel, r.approval_message_ts = legacy
    return r


def _updated(client):
    return [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list]


def test_it_satisfies_the_presenter_protocol():
    assert isinstance(StoredCopiesPresenter(MagicMock()), Presenter)


@pytest.mark.parametrize("status, marker", [("approved", "*Approved*"), ("denied", "*Denied*")])
def test_a_decision_updates_every_copy_with_no_source_skipped(status, marker):
    client = MagicMock()
    StoredCopiesPresenter(client).sync_copies(_request(status))
    assert _updated(client) == ALL
    for call in client.chat_update.call_args_list:
        rendered = str(call.kwargs["blocks"])
        assert marker in rendered
        assert "approve_request" not in rendered
        assert "deny_request" not in rendered


def test_a_legacy_only_row_updates_exactly_the_legacy_pair():
    client = MagicMock()
    StoredCopiesPresenter(client).sync_copies(_request("denied", refs=None))
    assert _updated(client) == [("C_APPROVALS", "1.1")]


def test_an_unconverted_auto_approved_notice_is_never_touched():
    client = MagicMock()
    notice = {"channel": "C_APPROVALS", "ts": "5.5", "kind": "auto_approved"}
    StoredCopiesPresenter(client).sync_copies(_request("approved", refs=[notice], legacy=(None, None)))
    client.chat_update.assert_not_called()


def test_render_status_draws_the_pending_grant_view_on_every_copy():
    client = MagicMock()
    StoredCopiesPresenter(client).render_status(_request("grant_pending"))
    assert _updated(client) == ALL
    for call in client.chat_update.call_args_list:
        rendered = str(call.kwargs["blocks"])
        assert "still pending" in rendered
        assert "deny_request" not in rendered


@pytest.mark.parametrize("status", ["pending", "processing", "finalizing", "granted"])
@pytest.mark.parametrize("method", ["sync_copies", "render_status"])
def test_an_open_or_leased_request_is_never_redrawn(method, status):
    """pending: the original Approve/Deny message IS its view; redrawing would
    strip the buttons from an open request. processing/finalizing/granted:
    only reachable here from a lost race -- another actor's lease -- and a
    redraw could overwrite that actor's own "Approved"."""
    client = MagicMock()
    getattr(StoredCopiesPresenter(client), method)(_request(status))
    client.chat_update.assert_not_called()


def test_a_failed_request_redraws_retry_and_deny_on_every_copy():
    client = MagicMock()
    StoredCopiesPresenter(client).render_status(_request("failed"))
    assert _updated(client) == ALL
    for call in client.chat_update.call_args_list:
        assert "deny_request" in str(call.kwargs["blocks"])


def test_it_never_messages_anyone_or_edits_a_source():
    client = MagicMock()
    presenter = StoredCopiesPresenter(client)
    presenter.notify_actor("admin@acme.example", "Cloud grant is still in progress")
    presenter.replace_source("x", [])
    presenter.show_processing("req-c", "admin@acme.example")
    presenter.show_finalizing("req-c", "admin@acme.example")
    presenter.show_provider_failure("req-c")
    presenter.show_granted_pending_finalization("req-c")
    presenter.show_resolved("approved", "admin@acme.example")
    assert client.method_calls == []


def test_one_failed_update_does_not_stop_the_rest_and_nothing_is_retried(caplog):
    client = MagicMock()
    client.chat_update.side_effect = [RuntimeError("message_not_found"), None, None]
    with caplog.at_level(logging.WARNING):
        StoredCopiesPresenter(client).sync_copies(_request("approved"))
    assert _updated(client) == ALL  # each tried exactly once
    failures = [
        r.getMessage()
        for r in caplog.records
        if r.getMessage().startswith("Failed to update a stored approval message copy")
    ]
    assert failures == [
        "Failed to update a stored approval message copy (request_id=req-c, exception_class=RuntimeError)"
    ]
    assert "message_not_found" not in caplog.text


def test_render_status_failures_are_swallowed_too():
    client = MagicMock()
    client.chat_update.side_effect = RuntimeError("boom")
    StoredCopiesPresenter(client).render_status(_request("grant_pending"))  # must not raise
    assert client.chat_update.call_count == 3


def test_a_duplicated_ref_is_updated_once():
    client = MagicMock()
    StoredCopiesPresenter(client).sync_copies(_request("approved", refs=[CHANNEL, DM1, dict(DM1)], legacy=(None, None)))
    assert _updated(client) == [("C_APPROVALS", "1.1"), ("D_ADMIN1", "2.2")]
