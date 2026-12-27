from unittest.mock import MagicMock

from src.models.request import AccessRequest


def _req():
    return AccessRequest(
        request_id="req-b",
        user_email="joel@acme.example",
        slack_user_id="U_JOEL",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="User Work",
        status="failed",
        created_at="2026-09-30T08:00:03+00:00",
    )


def test_with_a_notice_the_channel_copy_is_updated_not_reposted():
    from src.services.notifications import send_approval_request

    client = MagicMock()
    client.chat_postMessage.return_value = {"ok": True, "ts": "9.9", "channel": "D_ADMIN1"}
    refs = send_approval_request(client, _req(), "dev", "C_APPROVALS", ["U_ADMIN1"], "900000001003", notice_ts="3.3")
    client.chat_update.assert_called_once()
    assert client.chat_update.call_args.kwargs["channel"] == "C_APPROVALS"
    assert client.chat_update.call_args.kwargs["ts"] == "3.3"
    posted_channels = [c.kwargs["channel"] for c in client.chat_postMessage.call_args_list]
    assert posted_channels == ["U_ADMIN1"]  # the DM only -- no second channel post
    assert refs == [{"channel": "C_APPROVALS", "ts": "3.3"}, {"channel": "D_ADMIN1", "ts": "9.9"}]


def test_without_a_notice_it_posts_as_before_and_returns_refs():
    from src.services.notifications import send_approval_request

    client = MagicMock()
    client.chat_postMessage.side_effect = [
        {"ok": True, "ts": "1.1", "channel": "C_APPROVALS"},
        {"ok": True, "ts": "2.2", "channel": "D_ADMIN1"},
    ]
    refs = send_approval_request(client, _req(), "dev", "C_APPROVALS", ["U_ADMIN1"], "900000001003")
    client.chat_update.assert_not_called()
    assert refs == [{"channel": "C_APPROVALS", "ts": "1.1"}, {"channel": "D_ADMIN1", "ts": "2.2"}]
    ids = {c.kwargs["client_msg_id"] for c in client.chat_postMessage.call_args_list}
    assert len(ids) == 2  # deterministic per target, so a Lambda retry does not double-post


def test_a_failed_update_falls_back_to_exactly_one_new_post():
    from src.services.notifications import send_approval_request

    client = MagicMock()
    client.chat_update.side_effect = RuntimeError("message_not_found")
    client.chat_postMessage.return_value = {"ok": True, "ts": "1.1", "channel": "C_APPROVALS"}
    send_approval_request(client, _req(), "dev", "C_APPROVALS", [], "900000001003", notice_ts="3.3")
    assert client.chat_postMessage.call_count == 1


def test_a_failed_dm_keeps_every_copy_that_landed_and_still_tries_the_rest():
    from src.services.notifications import send_approval_request

    client = MagicMock()
    client.chat_postMessage.side_effect = [
        {"ok": True, "ts": "1.1", "channel": "C_APPROVALS"},
        {"ok": True, "ts": "2.2", "channel": "D_ADMIN1"},
        RuntimeError("cannot_dm_bot"),
        {"ok": True, "ts": "4.4", "channel": "D_ADMIN3"},
    ]
    refs = send_approval_request(client, _req(), "dev", "C_APPROVALS", ["U_A1", "U_A2", "U_A3"], "900000001003")
    assert client.chat_postMessage.call_count == 4  # one attempt each, no retry, third admin still tried
    assert refs == [
        {"channel": "C_APPROVALS", "ts": "1.1"},
        {"channel": "D_ADMIN1", "ts": "2.2"},
        {"channel": "D_ADMIN3", "ts": "4.4"},
    ]


def test_a_failed_channel_post_after_a_failed_update_still_sends_the_dms():
    from src.services.notifications import send_approval_request

    client = MagicMock()
    client.chat_update.side_effect = RuntimeError("message_not_found")
    client.chat_postMessage.side_effect = [
        RuntimeError("channel_not_found"),
        {"ok": True, "ts": "2.2", "channel": "D_ADMIN1"},
    ]
    refs = send_approval_request(client, _req(), "dev", "C_APPROVALS", ["U_A1"], "900000001003", notice_ts="3.3")
    assert client.chat_update.call_count == 1
    assert client.chat_postMessage.call_count == 2
    assert refs == [{"channel": "D_ADMIN1", "ts": "2.2"}]
