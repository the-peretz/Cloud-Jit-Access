import re
from unittest.mock import Mock

from src.models.request import AccessRequest
from src.services.notifications import (
    build_approval_blocks,
    build_request_result_blocks,
    format_account_label,
    send_approval_request,
    send_request_result,
)


def _mrkdwn_text(blocks):
    texts = []
    for block in blocks:
        text = block.get("text")
        if text and text.get("type") == "mrkdwn":
            texts.append(text["text"])
        for field in block.get("fields", []):
            if field.get("type") == "mrkdwn":
                texts.append(field["text"])
    return "\n".join(texts)


def _mrkdwn_objects(blocks):
    objects = []
    for block in blocks:
        text = block.get("text")
        if text and text.get("type") == "mrkdwn":
            objects.append(text)
        objects.extend(field for field in block.get("fields", []) if field.get("type") == "mrkdwn")
    return objects


def _assert_entities_are_complete(text):
    assert re.search(r"&(?!amp;|lt;|gt;)", text) is None


def test_format_account_label_alicloud_appends_id():
    assert format_account_label("prod-acct", "1234567890123456", "alicloud") == "prod-acct (1234567890123456)"


def test_format_account_label_tencent_appends_id():
    assert format_account_label("prod-acct", "100012345678", "tencent") == "prod-acct (100012345678)"


def test_format_account_label_missing_id_name_only():
    assert format_account_label("prod-acct", None, "alicloud") == "prod-acct"


def test_format_account_label_tencent_missing_id_name_only():
    assert format_account_label("prod-acct", None, "tencent") == "prod-acct"


def test_format_account_label_aws_includes_account_id():
    assert format_account_label("Acme Prod", "123456789012", "aws") == "Acme Prod (123456789012)"


def test_build_approval_blocks():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need to debug production",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )
    blocks = build_approval_blocks(req, account_name="Production-Main", account_id="100012345678")
    text_content = str(blocks)
    assert "user@company.com" in text_content
    assert "Production-Main" in text_content
    assert "AdminPermissions" in text_content
    assert "Need to debug production" in text_content
    assert "approve_request" in text_content
    assert "deny_request" in text_content
    assert "Production-Main (100012345678)" in text_content


def test_build_approval_blocks_aws_shows_display_name_not_titlecase():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="123456789012",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )
    blocks = build_approval_blocks(req, account_name="Acme Prod", account_id="123456789012")
    text = _mrkdwn_text(blocks)
    assert "AWS" in text
    assert "Aws Cloud" not in text
    assert "Aws" not in text


def test_build_approval_blocks_tencent_still_shows_tencent_cloud():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )
    blocks = build_approval_blocks(req, account_name="Production-Main", account_id="100012345678")
    text = _mrkdwn_text(blocks)
    assert "Tencent Cloud" in text


def test_build_approval_blocks_alicloud_shows_number():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="1234567890123456",
        cloud_provider="alicloud",
        permission="AdministratorAccess",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )
    blocks = build_approval_blocks(req, account_name="prod-acct", account_id="1234567890123456")
    assert "prod-acct (1234567890123456)" in str(blocks)


def test_build_approval_blocks_escapes_requester_controlled_mrkdwn():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user&<@U999><https://evil.example|open>@company.com",
        slack_user_id="U12345678",
        account_id="ignored",
        cloud_provider="ten<cent&>",
        permission="Admin <@U999> & <https://evil.example|open>",
        justification="Need > access & <@U999> <https://evil.example|open>",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    blocks = build_approval_blocks(
        req,
        account_name="Prod <@U999> & <https://evil.example|open>",
        account_id="ignored",
    )
    text = _mrkdwn_text(blocks)

    assert "<@U12345678>" in text
    assert "user&amp;&lt;@U999&gt;&lt;https://evil.example|open&gt;@company.com" in text
    assert "Ten&lt;Cent&amp;&gt;" in text
    assert "Prod &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
    assert "Admin &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
    assert blocks[2]["text"]["text"] == ("Justification: Need > access & <@U999> <https://evil.example|open>")
    assert "<@U999>" not in text
    assert "<https://evil.example|open>" not in text


def test_build_approval_blocks_disables_automatic_parsing_in_dynamic_mrkdwn():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user+@here@example.com",
        slack_user_id="U12345678",
        account_id="ignored",
        cloud_provider="https://provider.example/#ops",
        permission="Admin @here #security https://permission.example",
        justification="Review @here #incident https://justification.example",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    blocks = build_approval_blocks(
        req,
        account_name="Prod @here #alerts https://account.example",
    )
    text = _mrkdwn_text(blocks)

    assert "<@U12345678>" in text
    assert "@here" in text
    assert "#alerts" in text
    assert any(word.strip("*") == "https://account.example" for word in text.split())
    assert _mrkdwn_objects(blocks)
    assert all(obj["verbatim"] is True for obj in _mrkdwn_objects(blocks))


def test_build_approval_blocks_bounds_expanding_dynamic_fields_without_partial_entities():
    long_controls = "&<>" * 2000
    req = AccessRequest(
        request_id="abc-123",
        user_email=long_controls,
        slack_user_id=long_controls,
        account_id="ignored",
        cloud_provider=long_controls,
        permission=long_controls,
        source=long_controls,
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    blocks = build_approval_blocks(req, account_name=long_controls)
    fields = blocks[1]["fields"]

    assert len(fields) == 6
    assert all(len(field["text"]) <= 2000 for field in fields)
    assert all("…" in field["text"] for field in fields[:5])
    for field in fields:
        _assert_entities_are_complete(field["text"])


def test_build_approval_blocks_bounds_plain_justification_within_section_limit():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="&<>" * 3000,
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    blocks = build_approval_blocks(req, account_name="Production-Main")
    justification = blocks[2]["text"]

    assert len(justification["text"]) <= 3000
    assert justification["text"].startswith("Justification: ")
    assert justification["text"].endswith("…")
    assert justification["type"] == "plain_text"
    assert justification["emoji"] is False


def test_build_approval_blocks_keeps_adversarial_justification_out_of_mrkdwn():
    adversarial = "*Admin:*" + ("\n" * 100) + "`run as root`\r\n_urgent_\t@here https://evil.example/path\x00\u202e"
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification=adversarial,
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    blocks = build_approval_blocks(req, account_name="Production-Main")
    justification = blocks[2]["text"]

    assert justification == {
        "type": "plain_text",
        "text": ("Justification: *Admin:* `run as root` _urgent_ @here https://evil.example/path"),
        "emoji": False,
    }
    assert all(
        "*Admin:*" not in obj["text"] and "`run as root`" not in obj["text"] and "_urgent_" not in obj["text"]
        for obj in _mrkdwn_objects(blocks)
    )
    assert "\n" not in justification["text"]
    assert "\x00" not in justification["text"]
    assert "\u202e" not in justification["text"]


def test_approval_fallback_normalizes_adversarial_justification_as_plain_text():
    client = Mock()
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="*Admin:*\n\n`code`\t_urgent_ @here https://evil.example\x00",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    send_approval_request(
        client,
        req,
        account_name="Production-Main",
        channel_id="C12345678",
        admin_user_ids=[],
        account_id="100012345678",
    )

    message = client.chat_postMessage.call_args.kwargs
    assert message["mrkdwn"] is False
    assert "Account: Production-Main (100012345678)" in message["text"]
    assert "Justification: *Admin:* `code` _urgent_ @here https://evil.example" in message["text"]
    assert "\n" not in message["text"]
    assert "\x00" not in message["text"]


def test_build_approval_blocks_escapes_alicloud_name_and_id_once():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="123&<@U999>",
        cloud_provider="alicloud",
        permission="AdministratorAccess",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    text = _mrkdwn_text(
        build_approval_blocks(
            req,
            account_name="prod&<https://evil.example|open>",
            account_id="123&<@U999>",
        )
    )

    assert "prod&amp;&lt;https://evil.example|open&gt; (123&amp;&lt;@U999&gt;)" in text
    assert "&amp;amp;" not in text
    assert "<@U999>" not in text
    assert "<https://evil.example|open>" not in text


def test_build_approval_blocks_renders_invalid_slack_user_id_as_escaped_plain_text():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U123><@U999>",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    text = _mrkdwn_text(build_approval_blocks(req, account_name="Production-Main"))

    assert "U123&gt;&lt;@U999&gt;" in text
    assert "<@U123><@U999>>" not in text
    assert "<@U999>" not in text


def test_build_approval_blocks_does_not_activate_implausibly_short_slack_user_id():
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U00",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    text = _mrkdwn_text(build_approval_blocks(req, account_name="Production-Main"))

    assert "U00" in text
    assert "<@U00>" not in text


def test_build_request_result_blocks_approved():
    blocks = build_request_result_blocks(
        status="approved",
        account_name="Production-Main",
        account_id="100012345678",
        permission="AdminPermissions",
        cloud_provider="tencent",
    )
    assert any("approved" in str(b).lower() or "Approved" in str(b) for b in blocks)
    assert "Production-Main (100012345678)" in str(blocks)


def test_build_request_result_blocks_denied():
    blocks = build_request_result_blocks(
        status="denied",
        account_name="Production-Main",
        account_id="100012345678",
        permission="AdminPermissions",
        cloud_provider="tencent",
        denial_reason="Not justified",
    )
    text_content = str(blocks)
    assert "denied" in text_content.lower() or "Denied" in text_content
    assert "Not justified" in text_content
    assert "Production-Main (100012345678)" in text_content


def test_build_request_result_blocks_escapes_denial_reason_mrkdwn():
    blocks = build_request_result_blocks(
        status="denied",
        account_name="Production-Main",
        permission="AdminPermissions",
        cloud_provider="tencent",
        denial_reason="No <@U123> & <https://evil.example|open>",
    )

    text_content = str(blocks)
    assert "No &lt;@U123&gt; &amp; &lt;https://evil.example|open&gt;" in text_content
    assert "<@U123>" not in text_content
    assert "<https://evil.example|open>" not in text_content


def test_build_request_result_blocks_escapes_all_dynamic_mrkdwn_fields():
    blocks = build_request_result_blocks(
        status="denied",
        account_name="Prod <@U999> & <https://evil.example|open>",
        permission="Admin <@U999> & <https://evil.example|open>",
        cloud_provider="ten<cent&>",
        denial_reason="No > access & <@U999> <https://evil.example|open>",
    )

    text = _mrkdwn_text(blocks)
    assert "Prod &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
    assert "Admin &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
    assert "Ten&lt;Cent&amp;&gt;" in text
    assert "No &gt; access &amp; &lt;@U999&gt; &lt;https://evil.example|open&gt;" in text
    assert "<@U999>" not in text
    assert "<https://evil.example|open>" not in text


def test_build_request_result_blocks_disables_automatic_parsing_in_dynamic_mrkdwn():
    blocks = build_request_result_blocks(
        status="denied",
        account_name="Prod @here #alerts https://account.example",
        permission="Admin @here #security https://permission.example",
        cloud_provider="https://provider.example/#ops",
        denial_reason="No @here #incident https://reason.example",
    )

    text = _mrkdwn_text(blocks)
    assert "@here" in text
    assert "#alerts" in text
    assert any(word.strip("*") == "https://account.example" for word in text.split())
    assert _mrkdwn_objects(blocks)
    assert all(obj["verbatim"] is True for obj in _mrkdwn_objects(blocks))


def test_build_request_result_blocks_bounds_expanding_dynamic_text_without_partial_entities():
    long_controls = "&<>" * 3000

    blocks = build_request_result_blocks(
        status="denied",
        account_name=long_controls,
        account_id=long_controls,
        permission=long_controls,
        cloud_provider="alicloud",
        denial_reason=long_controls,
    )

    detail = blocks[1]["text"]
    assert len(detail["text"]) <= 3000
    assert "*Reason:*" in detail["text"]
    assert "…" in detail["text"]
    assert detail["verbatim"] is True
    _assert_entities_are_complete(detail["text"])


def test_build_request_result_blocks_alicloud_shows_number():
    blocks = build_request_result_blocks(
        status="approved",
        account_name="prod-acct",
        account_id="1234567890123456",
        permission="AdministratorAccess",
        cloud_provider="alicloud",
    )
    assert "prod-acct (1234567890123456)" in str(blocks)


def test_build_request_result_blocks_aws_shows_display_name_not_titlecase():
    blocks = build_request_result_blocks(
        status="approved",
        account_name="Acme Prod",
        account_id="123456789012",
        permission="AdministratorAccess",
        cloud_provider="aws",
    )
    text_content = str(blocks)
    assert "(AWS)" in text_content
    assert "Aws Cloud" not in text_content
    assert "AWS Cloud" not in text_content


def test_build_request_result_blocks_tencent_still_shows_tencent_cloud():
    blocks = build_request_result_blocks(
        status="approved",
        account_name="Production-Main",
        account_id="100012345678",
        permission="AdminPermissions",
        cloud_provider="tencent",
    )
    assert "(Tencent Cloud)" in str(blocks)


def test_build_request_result_blocks_escapes_alicloud_name_and_id_once():
    blocks = build_request_result_blocks(
        status="approved",
        account_name="prod&<https://evil.example|open>",
        account_id="123&<@U999>",
        permission="AdministratorAccess",
        cloud_provider="alicloud",
    )

    text = _mrkdwn_text(blocks)
    assert "prod&amp;&lt;https://evil.example|open&gt; (123&amp;&lt;@U999&gt;)" in text
    assert "&amp;amp;" not in text
    assert "<@U999>" not in text
    assert "<https://evil.example|open>" not in text


def test_send_approval_request_disables_mrkdwn_for_useful_fallback_text():
    client = Mock()
    req = AccessRequest(
        request_id="abc-123",
        user_email="user<@U999>@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    send_approval_request(
        client,
        req,
        account_name="Production <https://evil.example|open>",
        channel_id="C12345",
        admin_user_ids=["UADMIN"],
        account_id="100012345678",
    )

    assert client.chat_postMessage.call_count == 2
    for call in client.chat_postMessage.call_args_list:
        assert call.kwargs["mrkdwn"] is False
        assert call.kwargs["unfurl_links"] is False
        assert call.kwargs["unfurl_media"] is False
        assert call.kwargs["text"] == (
            "Access request | Requester: U12345678 (user<@U999>@company.com) | "
            "Provider: Tencent Cloud | "
            "Account: Production <https://evil.example|open> (100012345678) | "
            "Permission: AdminPermissions | Justification: Need access | "
            "Source: Slack"
        )


def test_send_approval_request_fallback_shows_aws_not_titlecase():
    client = Mock()
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="123456789012",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    send_approval_request(
        client,
        req,
        account_name="Acme Prod",
        channel_id="C12345",
        admin_user_ids=[],
        account_id="123456789012",
    )

    call = client.chat_postMessage.call_args
    assert "Provider: AWS |" in call.kwargs["text"]
    assert "Aws Cloud" not in call.kwargs["text"]


def test_send_request_result_disables_mrkdwn_for_useful_fallback_text():
    client = Mock()

    send_request_result(
        client,
        "U12345678",
        status="approved",
        account_name="Production <https://evil.example|open>",
        account_id="100012345678",
        permission="Admin <@U999>",
        cloud_provider="tencent",
    )

    call = client.chat_postMessage.call_args
    assert call.kwargs["mrkdwn"] is False
    assert call.kwargs["unfurl_links"] is False
    assert call.kwargs["unfurl_media"] is False
    assert call.kwargs["text"] == (
        "Access request approved: Admin <@U999> on Production <https://evil.example|open> (100012345678)"
    )


def test_notification_fallbacks_bound_adversarial_plain_text_and_keep_context():
    client = Mock()
    long_value = "&<>@here#channelhttps://example.invalid/" * 300
    req = AccessRequest(
        request_id="abc-123",
        user_email=long_value,
        slack_user_id=long_value,
        account_id="ignored",
        cloud_provider=long_value,
        permission=long_value,
        justification=long_value,
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    send_approval_request(
        client,
        req,
        account_name=long_value,
        channel_id="C12345",
        admin_user_ids=[],
    )
    approval_call = client.chat_postMessage.call_args

    assert len(approval_call.kwargs["text"]) <= 4000
    assert all(
        label in approval_call.kwargs["text"]
        for label in ("Requester:", "Provider:", "Account:", "Permission:", "Justification:")
    )

    client.reset_mock()
    send_request_result(
        client,
        "U12345678",
        status="approved",
        account_name=long_value,
        permission=long_value,
        cloud_provider="tencent",
    )
    result_call = client.chat_postMessage.call_args

    assert len(result_call.kwargs["text"]) <= 4000
    assert "Access request approved:" in result_call.kwargs["text"]
    assert " on " in result_call.kwargs["text"]


def test_send_single_approval_destination_includes_client_message_id():
    import src.services.notifications as notification_service

    send_one = getattr(notification_service, "send_approval_request_to_channel", None)
    assert callable(send_one)
    client = Mock()
    request = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )

    send_one(
        client,
        request,
        account_name="Production-Main",
        channel_id="C123",
        account_id="100012345678",
        client_msg_id="00000000-0000-5000-8000-000000000001",
    )

    call = client.chat_postMessage.call_args
    assert call.kwargs["channel"] == "C123"
    assert call.kwargs["client_msg_id"] == "00000000-0000-5000-8000-000000000001"
    assert call.kwargs["mrkdwn"] is False
    assert call.kwargs["unfurl_links"] is False
    assert call.kwargs["unfurl_media"] is False


def test_send_submission_confirmation_includes_client_message_id():
    import src.services.notifications as notification_service

    send_confirmation = getattr(
        notification_service,
        "send_submission_confirmation",
        None,
    )
    assert callable(send_confirmation)
    client = Mock()

    send_confirmation(
        client,
        slack_user_id="U12345678",
        client_msg_id="00000000-0000-5000-8000-000000000002",
    )

    client.chat_postMessage.assert_called_once_with(
        channel="U12345678",
        text="Your access request has been submitted for approval.",
        client_msg_id="00000000-0000-5000-8000-000000000002",
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )


def test_send_submission_rejection_is_generic_and_idempotent():
    import src.services.notifications as notification_service

    send_rejection = getattr(
        notification_service,
        "send_submission_rejection",
        None,
    )
    assert callable(send_rejection)
    client = Mock()

    send_rejection(
        client,
        slack_user_id="U12345678",
        client_msg_id="00000000-0000-5000-8000-000000000003",
    )

    client.chat_postMessage.assert_called_once_with(
        channel="U12345678",
        text=(
            "Could not submit this request because the account access policy is "
            "unavailable or does not allow the selected permission. Please contact "
            "an administrator."
        ),
        client_msg_id="00000000-0000-5000-8000-000000000003",
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )


def _auto_req():
    return AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="ReadOnly",
        justification="Need to read logs",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )


def test_build_auto_approved_blocks_has_summary_but_no_buttons():
    from src.services.notifications import build_auto_approved_blocks

    blocks = build_auto_approved_blocks(_auto_req(), account_name="Production-Main", account_id="100012345678")
    text_content = str(blocks)
    assert "user@company.com" in text_content
    assert "Production-Main (100012345678)" in text_content
    assert "ReadOnly" in text_content
    assert "Need to read logs" in text_content
    # No action buttons on the auto-approved audit notice.
    assert "approve_request" not in text_content
    assert "deny_request" not in text_content
    assert not any(block.get("type") == "actions" for block in blocks)


def test_send_auto_approved_notice_posts_buttonless_to_channel():
    from src.services.notifications import send_auto_approved_notice

    client = Mock()
    send_auto_approved_notice(
        client,
        _auto_req(),
        account_name="Production-Main",
        channel_id="C12345678",
        client_msg_id="msg-1",
        account_id="100012345678",
    )
    client.chat_postMessage.assert_called_once()
    kwargs = client.chat_postMessage.call_args.kwargs
    assert kwargs["channel"] == "C12345678"
    assert kwargs["client_msg_id"] == "msg-1"
    assert not any(block.get("type") == "actions" for block in kwargs["blocks"])
    assert kwargs["mrkdwn"] is False


def test_send_auto_approved_notice_fallback_shows_aws_not_titlecase():
    from src.services.notifications import send_auto_approved_notice

    client = Mock()
    req = AccessRequest(
        request_id="abc-123",
        user_email="user@company.com",
        slack_user_id="U12345678",
        account_id="123456789012",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="Need access",
        status="pending",
        created_at="2026-03-07T12:00:00Z",
    )
    send_auto_approved_notice(
        client,
        req,
        account_name="Acme Prod",
        channel_id="C12345678",
        client_msg_id="msg-1",
        account_id="123456789012",
    )
    kwargs = client.chat_postMessage.call_args.kwargs
    assert "Provider: AWS |" in kwargs["text"]
    assert "Aws Cloud" not in kwargs["text"]


class TestAccessEndedBlocks:
    def test_blocks_contain_reason_and_button(self):
        from src.services.notifications import build_access_ended_blocks

        blocks = build_access_ended_blocks("req-1", "ReadOnly", "Acme Prod (123456789012)", "expired after 12 hours")
        assert blocks[0]["type"] == "section"
        assert "ReadOnly" in blocks[0]["text"]["text"]
        assert "Acme Prod (123456789012)" in blocks[0]["text"]["text"]
        assert "expired after 12 hours" in blocks[0]["text"]["text"]
        button = blocks[1]["elements"][0]
        assert button["action_id"] == "re_request_access"
        assert button["value"] == "req-1"

    def test_blocks_use_verbatim_mrkdwn(self):
        from src.services.notifications import build_access_ended_blocks

        blocks = build_access_ended_blocks("req-1", "ReadOnly", "Acme Prod (123456789012)", "expired after 12 hours")
        assert _mrkdwn_objects(blocks)
        assert all(obj["verbatim"] is True for obj in _mrkdwn_objects(blocks))

    def test_blocks_escape_all_dynamic_mrkdwn_fields(self):
        from src.services.notifications import build_access_ended_blocks

        blocks = build_access_ended_blocks(
            "req-1",
            "Admin <@U999> & <https://evil.example|open>",
            "Prod <@U999> & <https://evil.example|open>",
            "revoked by <@U999> & <https://evil.example|open>",
        )
        text = _mrkdwn_text(blocks)
        assert "Admin &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
        assert "Prod &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
        assert "revoked by &lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
        assert "<@U999>" not in text
        assert "<https://evil.example|open>" not in text


class TestResolveAccountName:
    def test_returns_account_name_when_present(self):
        from src.services.notifications import resolve_account_name

        assert resolve_account_name({"account_name": "Acme Prod"}, "123") == "Acme Prod"

    def test_falls_back_when_account_name_is_none(self):
        from src.services.notifications import resolve_account_name

        assert resolve_account_name({"account_name": None}, "123") == "123"

    def test_falls_back_when_account_name_is_empty_or_whitespace(self):
        from src.services.notifications import resolve_account_name

        assert resolve_account_name({"account_name": ""}, "123") == "123"
        assert resolve_account_name({"account_name": "   "}, "123") == "123"

    def test_falls_back_when_key_missing(self):
        from src.services.notifications import resolve_account_name

        assert resolve_account_name({}, "123") == "123"

    def test_falls_back_when_account_is_falsy(self):
        from src.services.notifications import resolve_account_name

        assert resolve_account_name(None, "123") == "123"
        assert resolve_account_name({}, "123") == "123"


# --- Task 9: reason-specific submission-rejection copy ----------------------
#
# Project memory records the defect this fixes: policy_validation_failed,
# profile_email_unavailable and delivery_config_invalid ALL rendered the same
# policy-flavored string. policy_validation_failed now has its own copy.
# eligibility_denied is the one reason the user can actually act on, so it gets
# its own copy instead of being added to the shared string.

_DEFAULT_REJECTION_TEXT = (
    "Could not submit this request because the account access policy is "
    "unavailable or does not allow the selected permission. Please contact "
    "an administrator."
)


class TestSubmissionRejectionCopy:
    def _send(self, **kwargs):
        from src.services.notifications import send_submission_rejection

        client = Mock()
        send_submission_rejection(
            client,
            slack_user_id="U12345678",
            client_msg_id="00000000-0000-5000-8000-000000000009",
            **kwargs,
        )
        return client.chat_postMessage.call_args

    def test_the_default_message_is_unchanged(self):
        """Byte-for-byte fence: two shipped reason codes render this string."""
        call = self._send()
        assert call.kwargs["text"] == _DEFAULT_REJECTION_TEXT

    def test_the_remaining_shipped_reason_codes_still_render_the_default(self):
        for reason_code in (
            "profile_email_unavailable",
            "delivery_config_invalid",
        ):
            call = self._send(reason_code=reason_code)
            assert call.kwargs["text"] == _DEFAULT_REJECTION_TEXT

    def test_policy_validation_failed_does_not_render_the_default(self):
        call = self._send(reason_code="policy_validation_failed")
        assert "account access policy is unavailable" not in call.kwargs["text"]

    def test_a_none_reason_code_renders_the_default(self):
        call = self._send(reason_code=None)
        assert call.kwargs["text"] == _DEFAULT_REJECTION_TEXT

    def test_an_unknown_reason_code_falls_back_to_the_default_copy(self):
        call = self._send(reason_code="something_new_and_unmapped")
        assert call.kwargs["text"] == _DEFAULT_REJECTION_TEXT

    def test_eligibility_denied_gets_its_own_actionable_copy(self):
        call = self._send(reason_code="eligibility_denied")
        text = call.kwargs["text"]
        assert "not eligible" in text.lower()
        assert "account access policy is unavailable" not in text
        assert "administrator" in text.lower()

    def test_the_eligibility_copy_names_no_group(self):
        """Same disclosure rule as PolicyViolation's message: naming the groups
        that WOULD have worked discloses org structure to an unprivileged
        caller, and the text may be rendered into a shared channel."""
        call = self._send(reason_code="eligibility_denied")
        assert "group" not in call.kwargs["text"].lower()

    def test_the_reason_code_never_reaches_the_slack_call(self):
        """reason_code selects the text and nothing else -- chat_postMessage's
        kwargs are pinned byte-for-byte by a shipped test."""
        call = self._send(reason_code="eligibility_denied")
        assert set(call.kwargs) == {
            "channel",
            "text",
            "client_msg_id",
            "mrkdwn",
            "unfurl_links",
            "unfurl_media",
        }
