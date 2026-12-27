"""Task 4: the sandbox gate read inside the Slack modal's pre-ack window.

Shape of tests/handlers/test_slack_interaction_latency.py. The suite-wide
``_stub_sandbox_pool_read`` is overridden so the REAL gate runs against a fake
catalog row and these prove two things: the read uses the ack-bounded resource,
and a read that spends the budget makes the handler refuse the write exactly as
the over-ask path does (in-modal retry error, nothing persisted).

Worst-case arithmetic (budget 2.5 s, one bounded attempt 0.5 + 1.0 = 1.5 s,
required steps admitted while any budget remains): without the re-check, an
over-ask read (1.5 s) + gate read (1.5 s) + write (1.5 s) ends at 4.5 s. With it,
the write starts only if the budget is not spent, so the last step starts before
2.5 s, the same ceiling as before the gate existed (the write is the last step).
"""

from unittest import mock

import pytest

from src.security.deadline import Deadline

BUDGET_SECONDS = 2.0


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here."""
    yield


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _context(clock):
    return {"deadline": Deadline.start(clock=clock, budget_seconds=BUDGET_SECONDS)}


def _aws_body(provider="aws"):
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "enterprise": None,
        "user": {"id": "U12345"},
        "view": {
            "id": "V1",
            "private_metadata": f'{{"cloud_provider": "{provider}"}}',
            "state": {
                "values": {
                    "account_block": {"account_select": {"selected_option": {"value": "123456789012"}}},
                    "permission_block": {"permission_select": {"selected_option": {"value": "ReadOnly"}}},
                    "justification_block": {"justification_input": {"value": "Need access for debugging"}},
                }
            },
        },
    }


def test_the_gate_read_and_the_write_both_use_the_bounded_resource():
    from src.handlers import modals

    bounded = object()
    ack = mock.MagicMock()
    persist = mock.MagicMock(side_effect=lambda request, **_kwargs: (request, True))
    with (
        mock.patch.object(modals, "get_interaction_dynamodb", return_value=bounded),
        mock.patch.object(modals, "_picker_state_error", return_value=None),
        mock.patch("src.services.dynamo.get_account", return_value={"account_id": "123456789012"}) as read,
        mock.patch.object(modals, "create_or_get_submission_request", persist),
    ):
        modals.handle_details_submission(ack, _aws_body(), context=_context(Clock()))

    read.assert_called_once_with("123456789012", consistent=True, dynamodb_resource=bounded)
    assert persist.call_args.kwargs["dynamodb_resource"] is bounded
    ack.assert_called_once_with()


def test_a_gate_read_that_spends_the_budget_refuses_the_write_like_the_over_ask_path():
    from src.handlers import modals

    clock = Clock()
    ack = mock.MagicMock()
    persist = mock.MagicMock()

    def slow_read(*_args, **_kwargs):
        clock.advance(BUDGET_SECONDS)  # the read spends the whole budget
        return {"account_id": "123456789012"}

    with (
        mock.patch.object(modals, "_picker_state_error", return_value=None),
        mock.patch("src.services.dynamo.get_account", side_effect=slow_read),
        mock.patch.object(modals, "create_or_get_submission_request", persist),
        mock.patch.object(modals.logger, "warning") as warn,
    ):
        modals.handle_details_submission(ack, _aws_body(), context=_context(clock))

    persist.assert_not_called()
    ack.assert_called_once_with(response_action="errors", errors={"account_block": modals._DETAILS_RETRY_TEXT})
    assert "request budget" in warn.call_args.args[0]
    assert warn.call_args.args[1] == "write"


def test_a_non_aws_provider_pays_no_gate_read_and_is_still_admitted():
    from src.handlers import modals

    ack = mock.MagicMock()
    persist = mock.MagicMock(side_effect=lambda request, **_kwargs: (request, True))
    with (
        mock.patch.object(modals, "_picker_state_error", return_value=None),
        mock.patch("src.services.dynamo.get_account") as read,
        mock.patch.object(modals, "create_or_get_submission_request", persist),
    ):
        modals.handle_details_submission(ack, _aws_body("tencent"), context=_context(Clock()))

    read.assert_not_called()
    persist.assert_called_once()
    ack.assert_called_once_with()
