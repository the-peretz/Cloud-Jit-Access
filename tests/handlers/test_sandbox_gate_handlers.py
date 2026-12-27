"""Task 4: how the Slack handlers surface the sandbox gate's refusals.

``begin_submission`` raises ``PolicyViolation`` (pool account) or ``Transient``
(catalog unreadable). The picker hides pool accounts, so these are the
defence-in-depth path; none may escape as an unhandled listener error.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import PolicyViolation, Transient

SENTENCE = (
    "This account is in the AWS sandbox pool and is not leased to anyone right now. "
    "Request a sandbox from the console's Sandbox section."
)
REFUSAL = f"sandbox_not_leased: {SENTENCE}"


def _modal_body():
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "user": {"id": "U123"},
        "view": {
            "id": "V123",
            "private_metadata": '{"cloud_provider":"aws"}',
            "state": {
                "values": {
                    "account_block": {"account_select": {"selected_option": {"value": "222222222222"}}},
                    "permission_block": {"permission_select": {"selected_option": {"value": "ReadOnly"}}},
                    "justification_block": {"justification_input": {"value": "testing"}},
                }
            },
        },
    }


def test_modal_pre_ack_shows_the_refusal_in_the_modal(monkeypatch):
    from src.handlers import modals

    ack = MagicMock()
    with (
        patch.object(modals.core_requests, "begin_submission", side_effect=PolicyViolation(REFUSAL)),
        patch.object(modals, "_picker_state_error", return_value=None),
    ):
        modals.handle_details_submission(ack, _modal_body())
    ack.assert_called_once_with(response_action="errors", errors={"account_block": SENTENCE})


def test_modal_pre_ack_asks_to_retry_when_the_gate_is_unavailable():
    from src.handlers import modals

    ack = MagicMock()
    with (
        patch.object(
            modals.core_requests,
            "begin_submission",
            side_effect=Transient("x", reason_code="sandbox_gate_unavailable"),
        ),
        patch.object(modals, "_picker_state_error", return_value=None),
    ):
        modals.handle_details_submission(ack, _modal_body())
    ack.assert_called_once_with(response_action="errors", errors={"account_block": modals._DETAILS_RETRY_TEXT})


def test_lazy_half_returns_quietly_for_a_refused_pool_account():
    from src.handlers import modals

    with (
        patch.object(modals.core_requests, "resume_submission", return_value=None),
        patch.object(modals, "require_sandbox_access_allowed", side_effect=PolicyViolation(REFUSAL)),
        patch.object(modals, "_picker_state_error", return_value=None),
    ):
        modals.handle_details_submission_lazy(_modal_body(), MagicMock())


@pytest.mark.parametrize("gate_error", [None, Transient("x", reason_code="sandbox_gate_unavailable")])
def test_lazy_half_still_raises_when_the_row_is_missing_and_the_account_is_not_pool(gate_error):
    from src.handlers import modals

    with (
        patch.object(modals.core_requests, "resume_submission", return_value=None),
        patch.object(modals, "require_sandbox_access_allowed", side_effect=gate_error),
        patch.object(modals, "_picker_state_error", return_value=None),
    ):
        with pytest.raises(RuntimeError, match="provisional submission is missing"):
            modals.handle_details_submission_lazy(_modal_body(), MagicMock())


@pytest.mark.parametrize(
    "error, expected",
    [
        (PolicyViolation(REFUSAL), SENTENCE),
        (
            Transient("x", reason_code="sandbox_gate_unavailable"),
            "We couldn't submit your re-request just now. Please try again in a moment.",
        ),
    ],
)
def test_re_request_dms_the_gate_refusal(monkeypatch, error, expected):
    from src.handlers import re_request
    from tests.handlers.test_re_request import _body, _original_request

    monkeypatch.setattr(re_request, "get_access_request", lambda *a, **k: _original_request())
    monkeypatch.setattr(
        re_request, "get_account", lambda *a, **k: {"account_id": "123456789012", "cloud_provider": "aws"}
    )
    monkeypatch.setattr(re_request, "validate_account_role_catalog", lambda *a, **k: [{"name": "ReadOnly"}])
    client = MagicMock()
    with (
        patch.object(re_request.core_requests, "begin_submission", side_effect=error),
        patch.object(re_request.core_requests, "resume_submission") as resume,
    ):
        re_request.handle_re_request_lazy(_body(), client)
    client.chat_postMessage.assert_called_once_with(channel="U123", text=expected)
    resume.assert_not_called()
