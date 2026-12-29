from src.services import slack_profile_email, submission_delivery


def test_reexported_identically():
    assert submission_delivery._resolve_requester_email is slack_profile_email._resolve_requester_email
    assert submission_delivery.SUBMISSION_EMAIL_LOOKUP_ATTEMPTS is slack_profile_email.SUBMISSION_EMAIL_LOOKUP_ATTEMPTS


def test_logger_name_unchanged():
    assert slack_profile_email.logger.name == "src.services.submission_delivery"
