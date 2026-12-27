"""`lookup_approver_email`: exactly one `users_info` call, no retry.

Kept in `src.security.decision_dispatch` (not its own module) so the
boundary's hand-maintained import-closure env-var pin
(`tests/terraform/test_trusted_authority_terraform.py`) does not need a new
entry -- see that function's own docstring. No env var, no client
construction -- the caller builds the `WebClient` and hands it in.
"""

from __future__ import annotations

import pytest
from src.security.decision_dispatch import lookup_approver_email


class _FakeSlackResponse:
    """Mimics `slack_sdk.web.SlackResponse`'s `.data` dict attribute."""

    def __init__(self, data: dict):
        self.data = data


class _CountingClient:
    def __init__(self, response):
        self._response = response
        self.calls: list[str] = []

    def users_info(self, *, user: str):
        self.calls.append(user)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


def test_exactly_one_call_no_retry():
    client = _CountingClient(_FakeSlackResponse({"user": {"profile": {"email": "alexm.smith@acme.example"}}}))

    email = lookup_approver_email(client, "U_APPROVER")

    assert email == "alexm.smith@acme.example"
    assert client.calls == ["U_APPROVER"], "must call users_info exactly once"


def test_unwraps_a_slackresponse_like_data_attribute():
    client = _CountingClient(_FakeSlackResponse({"user": {"profile": {"email": "someone@acme.example"}}}))

    assert lookup_approver_email(client, "U_X") == "someone@acme.example"


def test_accepts_a_plain_dict_test_double():
    client = _CountingClient({"user": {"profile": {"email": "someone@acme.example"}}})

    assert lookup_approver_email(client, "U_X") == "someone@acme.example"


@pytest.mark.parametrize(
    "payload",
    [
        {"user": {"profile": {}}},
        {"user": {"profile": {"email": ""}}},
        {"user": {"profile": {"email": "   "}}},
        {"user": {}},
        {},
    ],
)
def test_returns_none_for_a_missing_or_blank_email(payload):
    client = _CountingClient(_FakeSlackResponse(payload))

    assert lookup_approver_email(client, "U_X") is None


def test_trims_whitespace_from_the_email():
    client = _CountingClient(_FakeSlackResponse({"user": {"profile": {"email": "  alexm@acme.example  "}}}))

    assert lookup_approver_email(client, "U_X") == "alexm@acme.example"


def test_propagates_exceptions():
    client = _CountingClient(RuntimeError("simulated SlackApiError"))

    with pytest.raises(RuntimeError, match="simulated SlackApiError"):
        lookup_approver_email(client, "U_X")
