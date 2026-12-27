from unittest.mock import Mock


def _send(reason_code):
    from src.services.notifications import send_submission_rejection

    client = Mock()
    send_submission_rejection(
        client,
        slack_user_id="U12345678",
        client_msg_id="00000000-0000-5000-8000-000000000009",
        reason_code=reason_code,
    )
    return client.chat_postMessage.call_args.kwargs["text"]


def test_policy_validation_failed_has_its_own_copy():
    assert _send("policy_validation_failed") == (
        "Could not submit this request: the selected permission isn't available on this account, "
        "or the account isn't set up correctly. Open the form again and choose from the "
        "permissions it lists, or contact an administrator."
    )


def test_unknown_code_still_gets_default_copy():
    assert _send("unmapped_reason") == (
        "Could not submit this request because the account access policy is unavailable or does "
        "not allow the selected permission. Please contact an administrator."
    )


def test_eligibility_denied_copy_unchanged():
    assert _send("eligibility_denied") == (
        "You are not eligible to request this permission on this account. Please contact an "
        "administrator if you believe you should have access."
    )
