"""The handler-wide Deadline and bounded ack-path clients.

The handler budget is `t_receipt + 2.5 s`; ack-path DynamoDB/Lambda clients are
bounded (connect 0.5 s / read 1.0 s / one attempt, no botocore retry); an
event-invoke retries at most once, and only when the retry's own worst case
still fits inside the remaining budget (ruling P8 / PF8: the same floor logic
gates the authority invoke and `authorize_request`).
"""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from src.security import deadline as dl


class _Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def test_the_deadline_is_receipt_plus_two_and_a_half_seconds():
    clock = _Clock()
    d = dl.Deadline.start(100.0, clock=clock)
    clock.t = 101.0
    assert d.remaining() == 1.5
    clock.t = 103.0
    assert d.remaining() == 0.0


def test_the_slack_timeout_is_derived_from_remaining_and_skipped_when_short():
    clock = _Clock()
    d = dl.Deadline.start(100.0, clock=clock)
    assert d.slack_timeout() == 1.5
    clock.t = 101.5  # remaining 1.0
    assert d.slack_timeout() == 0.7
    clock.t = 101.75  # remaining 0.75 -> 0.45 < 0.5
    assert d.slack_timeout() is None


def test_the_ack_client_config_is_the_spec_value():
    config = dl.ack_client_config()
    assert config.connect_timeout == 0.5
    assert config.read_timeout == 1.0
    assert config.retries == {"total_max_attempts": 1}


class _FlakyLambda:
    def __init__(self, failures, *, clock=None, burn=0.0):
        self.failures = failures
        self.calls = []
        self.clock = clock
        self.burn = burn

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        if len(self.calls) <= self.failures:
            if self.clock is not None:
                self.clock.t += self.burn
            raise EndpointConnectionError(endpoint_url="https://lambda")
        return {"StatusCode": 202}


def _client_error(code: str, status: int) -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": "x"}, "ResponseMetadata": {"HTTPStatusCode": status}},
        "Invoke",
    )


class _RaisingLambda:
    """Always raises the same exception on `invoke`; counts calls."""

    def __init__(self, exc):
        self.exc = exc
        self.calls = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        raise self.exc


class _FlakyThenOkLambda:
    """Raises `exc` on the first N calls, then succeeds."""

    def __init__(self, exc, failures):
        self.exc = exc
        self.failures = failures
        self.calls = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        if len(self.calls) <= self.failures:
            raise self.exc
        return {"StatusCode": 202}


def test_an_event_invoke_retries_once_only_when_the_retry_fits():
    clock = _Clock()
    roomy = dl.Deadline.start(100.0, clock=clock)
    client = _FlakyLambda(failures=1)
    assert dl.invoke_event(client, function_name="f", payload={"a": "b"}, qualifier="live", deadline=roomy) is True
    assert len(client.calls) == 2
    assert all(c["InvocationType"] == "Event" and c["Qualifier"] == "live" for c in client.calls)


def test_no_retry_when_the_worst_case_does_not_fit():
    clock = _Clock()
    tight = dl.Deadline.start(100.0, clock=clock)
    clock.t = 101.0  # remaining 1.5 < 1.7
    client = _FlakyLambda(failures=1)
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=tight) is False
    assert len(client.calls) == 1
    assert "Qualifier" not in client.calls[0]


def test_the_retry_floor_is_rechecked_after_the_first_attempt_not_before():
    # Roomy enough to authorize a retry up front (remaining 1.8 >= 1.7), but
    # the first attempt itself burns 1.5s (its own worst case), leaving only
    # 0.3s -- which must NOT fit a second 1.5s-worst-case attempt.
    clock = _Clock()
    roomy_at_start = dl.Deadline.start(100.0, clock=clock)
    clock.t = 100.2  # remaining 1.8 >= RETRY_FLOOR_SECONDS (1.7)
    client = _FlakyLambda(failures=1, clock=clock, burn=1.5)
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=roomy_at_start) is False
    assert len(client.calls) == 1


def test_a_none_deadline_still_retries_once():
    client = _FlakyLambda(failures=1)
    assert dl.invoke_event(client, function_name="f", payload={"a": 1}, qualifier=None, deadline=None) is True
    assert len(client.calls) == 2


def test_invoke_event_never_raises_on_an_unencodable_payload():
    client = _FlakyLambda(failures=0)
    assert dl.invoke_event(client, function_name="f", payload={"x": object()}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 0


def test_a_definite_client_error_does_not_retry():
    client = _RaisingLambda(_client_error("AccessDeniedException", 403))
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 1


def test_resource_not_found_does_not_retry():
    client = _RaisingLambda(_client_error("ResourceNotFoundException", 404))
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 1


def test_invalid_parameter_value_does_not_retry():
    client = _RaisingLambda(_client_error("InvalidParameterValueException", 400))
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 1


def test_request_too_large_does_not_retry():
    client = _RaisingLambda(_client_error("RequestTooLargeException", 413))
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 1


def test_kms_access_denied_does_not_retry():
    client = _RaisingLambda(_client_error("KMSAccessDeniedException", 403))
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 1


def test_a_throttle_error_retries_and_can_succeed():
    client = _FlakyThenOkLambda(_client_error("TooManyRequestsException", 429), failures=1)
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is True
    assert len(client.calls) == 2


def test_a_throttling_exception_retries():
    client = _FlakyThenOkLambda(_client_error("ThrottlingException", 429), failures=1)
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is True
    assert len(client.calls) == 2


def test_a_server_error_retries():
    client = _FlakyThenOkLambda(_client_error("InternalServerError", 500), failures=1)
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is True
    assert len(client.calls) == 2


def test_a_non_botocore_exception_does_not_retry():
    client = _RaisingLambda(RuntimeError("boom"))
    assert dl.invoke_event(client, function_name="f", payload={}, qualifier=None, deadline=None) is False
    assert len(client.calls) == 1


def test_ack_client_config_makes_exactly_one_attempt(monkeypatch):
    # Behavioural pin (M1): a real lambda client pointed at an address nothing
    # listens on must make exactly ONE `before-send` attempt with our Config,
    # proving retries={"total_max_attempts": 1} actually suppresses botocore's
    # own retry machinery (not just that the Config object holds the value).
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    client = boto3.client(
        "lambda",
        endpoint_url="http://127.0.0.1:9",
        config=dl.ack_client_config(),
    )
    attempts = []
    client.meta.events.register("before-send.lambda", lambda **kwargs: attempts.append(kwargs))
    with pytest.raises(Exception):  # noqa: PT011 -- any connection failure is fine, only the count matters
        client.invoke(FunctionName="f", InvocationType="Event", Payload=b"{}")
    assert len(attempts) == 1
