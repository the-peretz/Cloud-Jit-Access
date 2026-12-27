from unittest.mock import MagicMock

from src.services.notifications import send_request_replaced


def _send(**overrides):
    client = MagicMock()
    kwargs = {
        "slack_user_id": "U01ABCDEFGH",
        "client_msg_id": "msg-1",
        "old_request_id": "req-old",
        "old_role": "AdministratorAccess",
        "new_request_id": "req-new",
        "new_role": "ReadOnly",
    }
    kwargs.update(overrides)
    send_request_replaced(client, **kwargs)
    return client.chat_postMessage.call_args.kwargs


def test_names_both_roles_and_both_ids():
    """M5: the guard is per ACCOUNT, so the replaced ask may be a different
    role -- the requester must see exactly what was withdrawn."""
    sent = _send()
    for fragment in ("AdministratorAccess", "ReadOnly", "req-old", "req-new"):
        assert fragment in sent["text"]
    assert sent["channel"] == "U01ABCDEFGH"
    assert sent["client_msg_id"] == "msg-1"


def test_never_says_denied():
    """M6: the human who replaced their own request must not be told it was denied."""
    assert "denied" not in _send()["text"].lower()


def test_role_names_are_mrkdwn_escaped():
    sent = _send(old_role="<!channel>*x*")
    assert "<!channel>" not in sent["text"]
