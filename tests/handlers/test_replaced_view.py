from unittest.mock import MagicMock

from src.handlers.slack_presenter import StoredCopiesPresenter, request_state_view
from src.models.request import AccessRequest


def _row(**fields):
    record = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="900000001002",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="j",
        request_id="req-old",
    )
    record.status = "denied"
    for name, value in fields.items():
        setattr(record, name, value)
    return record


def test_a_replaced_row_renders_replaced_not_denied():
    text, blocks = request_state_view(_row(replaced_by_request_id="req-new"))
    rendered = blocks[0]["text"]["text"]
    assert "Replaced" in text and "req-new" in rendered
    assert "Denied" not in rendered
    assert not any(block.get("type") == "actions" for block in blocks)


def test_the_replaced_by_id_is_mrkdwn_escaped():
    _, blocks = request_state_view(_row(replaced_by_request_id="<!channel>"))
    rendered = blocks[0]["text"]["text"]
    assert "<!channel>" not in rendered
    assert "&lt;!channel&gt;" in rendered


def test_an_ordinary_denial_still_renders_denied():
    _, blocks = request_state_view(_row(approver_id="U09ADMIN123"))
    assert blocks[0]["text"]["text"].startswith("*Denied*")


def test_a_mock_attribute_never_triggers_the_replaced_view():
    """Presenter doubles are often MagicMocks: a truthy auto-attribute must not
    read as 'replaced'."""
    request = MagicMock(status="denied", approver_id=None, request_id="req-old")
    _, blocks = request_state_view(request)
    assert blocks[0]["text"]["text"].startswith("*Denied*")


def test_stored_copies_presenter_redraws_every_copy_with_the_replaced_view():
    client = MagicMock()
    row = _row(
        replaced_by_request_id="req-new",
        approval_message_refs=[
            {"channel": "C01ABCDEFGH", "ts": "1.1", "kind": "approval"},
            {"channel": "D09ADMIN", "ts": "2.2", "kind": "approval"},
        ],
    )
    StoredCopiesPresenter(client).sync_copies(row)
    assert client.chat_update.call_count == 2
    for call in client.chat_update.call_args_list:
        assert "req-new" in call.kwargs["blocks"][0]["text"]["text"]
