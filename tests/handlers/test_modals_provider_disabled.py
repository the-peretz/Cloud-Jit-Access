from unittest.mock import MagicMock, patch

import pytest


def _body():
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "user": {"id": "U123"},
        "view": {
            "id": "V123",
            "private_metadata": '{"cloud_provider":"aws-gov"}',
            "state": {
                "values": {
                    "account_block": {"account_select": {"selected_option": {"value": "123456789012"}}},
                    "permission_block": {"permission_select": {"selected_option": {"value": "ReadOnly"}}},
                    "justification_block": {"justification_input": {"value": "testing"}},
                }
            },
        },
    }


@pytest.mark.parametrize("rollout,killed", [("false", False), ("true", True)], ids=["never-enabled", "killed"])
def test_pre_ack_shows_in_modal_error_and_stores_nothing(monkeypatch, rollout, killed):
    from src.core import flags
    from src.handlers import modals

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed)
    ack = MagicMock()
    with patch.object(modals, "create_or_get_submission_request") as persist:
        modals.handle_details_submission(ack, _body())
    ack.assert_called_once_with(
        response_action="errors", errors={"account_block": "AWS GovCloud is currently unavailable"}
    )
    persist.assert_not_called()


def test_pre_ack_accepts_aws_gov_when_enabled(monkeypatch):
    from src.core import flags
    from src.handlers import modals

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    ack = MagicMock()
    with patch.object(modals, "create_or_get_submission_request", return_value=MagicMock()) as persist:
        modals.handle_details_submission(ack, _body())
    ack.assert_called_once_with()
    persist.assert_called_once()


def test_lazy_half_returns_quietly_when_disabled_and_no_row(monkeypatch):
    from src.core import flags
    from src.handlers import modals

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: True)
    with patch.object(modals.core_requests, "resume_submission", return_value=None) as resume:
        modals.handle_details_submission_lazy(_body(), MagicMock())
    resume.assert_called_once()


def test_lazy_half_still_raises_when_enabled_and_row_missing(monkeypatch):
    from src.core import flags
    from src.handlers import modals

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    with patch.object(modals.core_requests, "resume_submission", return_value=None):
        with pytest.raises(RuntimeError, match="provisional submission is missing"):
            modals.handle_details_submission_lazy(_body(), MagicMock())
