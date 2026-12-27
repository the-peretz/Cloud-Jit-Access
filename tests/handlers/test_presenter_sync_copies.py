import logging
from unittest.mock import MagicMock

from src.handlers.slack_presenter import SlackMessagePresenter
from src.models.request import AccessRequest


def _approved(refs, legacy=("C_APPROVALS", "1.1")):
    r = AccessRequest(
        request_id="req-b",
        user_email="k@acme.example",
        slack_user_id="U_JOEL",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="User Work",
        status="approved",
        created_at="2026-09-30T08:00:03+00:00",
        approver_id="U_ADMIN1",
    )
    r.approval_message_refs = refs
    r.approval_message_channel, r.approval_message_ts = legacy
    return r


def _updated(client):
    return [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list]


def test_a_dm_click_updates_the_channel_copy_and_other_dms_but_not_itself():
    client = MagicMock()
    body = {"channel": {"id": "D_ADMIN1"}, "message": {"ts": "2.2"}}
    request = _approved(
        [
            {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"},
            {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"},
            {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"},
        ]
    )
    SlackMessagePresenter(client, body).sync_copies(request)
    assert _updated(client) == [("C_APPROVALS", "1.1"), ("D_ADMIN2", "3.3")]
    assert all("Approved" in str(c.kwargs["blocks"]) for c in client.chat_update.call_args_list)


def test_a_denied_request_renders_denied_on_the_other_copies():
    client = MagicMock()
    request = _approved([{"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"}], legacy=(None, None))
    request.status = "denied"
    SlackMessagePresenter(client, {"channel": {"id": "D_ADMIN1"}, "message": {"ts": "2.2"}}).sync_copies(request)
    assert _updated(client) == [("C_APPROVALS", "1.1")]
    assert "Denied" in str(client.chat_update.call_args.kwargs["blocks"])


def test_an_unconverted_auto_approved_notice_is_never_touched():
    client = MagicMock()
    request = _approved([{"channel": "C_APPROVALS", "ts": "5.5", "kind": "auto_approved"}], legacy=(None, None))
    SlackMessagePresenter(client, {"channel": {"id": "D_X"}, "message": {"ts": "9"}}).sync_copies(request)
    client.chat_update.assert_not_called()


def test_a_converted_notice_is_updated_once_not_once_per_ref():
    # The manual-fallback conversion leaves an auto_approved AND an approval ref
    # on the same (channel, ts), and the legacy pair names it a third time.
    client = MagicMock()
    request = _approved(
        [
            {"channel": "C_APPROVALS", "ts": "1.1", "kind": "auto_approved"},
            {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"},
            {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"},
        ]
    )
    SlackMessagePresenter(client, {"channel": {"id": "D_ADMIN1"}, "message": {"ts": "2.2"}}).sync_copies(request)
    assert _updated(client) == [("C_APPROVALS", "1.1"), ("D_ADMIN2", "3.3")]


def test_the_clicking_copy_is_skipped_even_when_it_is_only_the_legacy_pair():
    client = MagicMock()
    request = _approved([{"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"}], legacy=("C_APPROVALS", "1.1"))
    SlackMessagePresenter(client, {"channel": {"id": "C_APPROVALS"}, "message": {"ts": "1.1"}}).sync_copies(request)
    assert _updated(client) == [("D_ADMIN2", "3.3")]


def test_legacy_rows_without_refs_still_update_the_channel_copy():
    client = MagicMock()
    SlackMessagePresenter(client, {"channel": {"id": "D_ADMIN1"}, "message": {"ts": "2.2"}}).sync_copies(
        _approved(None)
    )
    client.chat_update.assert_called_once()
    assert client.chat_update.call_args.kwargs["channel"] == "C_APPROVALS"


def test_malformed_refs_are_ignored():
    client = MagicMock()
    request = _approved(
        ["junk", {"channel": "C1"}, {"kind": "approval", "channel": "", "ts": "1"}, {"kind": "approval", "ts": 5}],
        legacy=(None, None),
    )
    SlackMessagePresenter(client, {}).sync_copies(request)
    client.chat_update.assert_not_called()


def test_one_failed_update_does_not_stop_the_rest_and_nothing_is_retried(caplog):
    client = MagicMock()
    client.chat_update.side_effect = [RuntimeError("channel_not_found"), None]
    request = _approved(
        [
            {"channel": "C_APPROVALS", "ts": "1.1", "kind": "approval"},
            {"channel": "D_ADMIN2", "ts": "3.3", "kind": "approval"},
        ],
        legacy=(None, None),
    )
    with caplog.at_level(logging.WARNING):
        SlackMessagePresenter(client, {"channel": {"id": "D_ADMIN1"}, "message": {"ts": "2.2"}}).sync_copies(request)
    assert _updated(client) == [("C_APPROVALS", "1.1"), ("D_ADMIN2", "3.3")]  # each tried exactly once
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "req-b" in logged
    assert "RuntimeError" in logged
    assert "channel_not_found" not in logged
