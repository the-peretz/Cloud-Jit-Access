"""A Slack 429 inside the gateway becomes Slack's own ratelimited body instead of a Lambda error."""

from __future__ import annotations

import logging

import pytest
from slack_sdk.errors import SlackApiError
from slack_sdk.web import SlackResponse
from src.security import slack_gateway
from src.services.slack_client import GatewayWebClient
from tests.security.test_slack_gateway import _gateway


class _Raising:
    def __init__(self, exc):
        self._exc = exc

    def api_call(self, api_method, **kwargs):
        raise self._exc


def _error(*, status=429, headers=None, data=None):
    response = SlackResponse(
        client=None,
        http_verb="POST",
        api_url="u",
        req_args={},
        data=data if data is not None else {"ok": False, "error": "ratelimited"},
        headers=headers if headers is not None else {},
        status_code=status,
    )
    return SlackApiError("ratelimited", response)


def _call(exc, method="users.list"):
    return slack_gateway.gateway_response(_gateway(_Raising(exc)), method, {"limit": 200})


def test_a_429_becomes_a_ratelimited_body_with_retry_after():
    assert _call(_error(headers={"Retry-After": "7"})) == {"ok": False, "error": "ratelimited", "retry_after": 7}


def test_the_retry_after_header_lookup_is_case_insensitive():
    assert _call(_error(headers={"retry-after": "3"}))["retry_after"] == 3


@pytest.mark.parametrize(
    ("headers", "expected"),
    [({}, 1), ({"Retry-After": "0"}, 1), ({"Retry-After": "900"}, 60), ({"Retry-After": "soon"}, 1)],
)
def test_retry_after_is_clamped_to_one_to_sixty_and_defaults_to_one(headers, expected):
    assert _call(_error(headers=headers))["retry_after"] == expected


def test_a_ratelimited_error_code_without_a_429_status_is_also_reported():
    assert _call(_error(status=200, headers={"Retry-After": "2"}))["error"] == "ratelimited"


def test_it_logs_a_warning_with_the_method_and_retry_after(caplog):
    with caplog.at_level(logging.WARNING, logger=slack_gateway.logger.name):
        _call(_error(headers={"Retry-After": "7"}))

    assert "slack_gateway.ratelimited method=users.list retry_after=7" in caplog.text


def test_other_slack_errors_still_propagate():
    with pytest.raises(SlackApiError):
        _call(_error(status=200, data={"ok": False, "error": "invalid_auth"}))


def test_non_slack_exceptions_still_propagate():
    with pytest.raises(RuntimeError):
        _call(RuntimeError("boom"))


def test_the_adapter_raises_slackapierror_carrying_the_code():
    body = _call(_error(headers={"Retry-After": "7"}))
    client = GatewayWebClient(invoke=lambda method, args: body)

    with pytest.raises(SlackApiError) as raised:
        client.users_list(limit=200)

    assert raised.value.response["error"] == "ratelimited"
    assert raised.value.response["retry_after"] == 7
