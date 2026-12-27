"""The web forward's read timeout is derived from the Lambda's remaining time.

A fixed 26 s wait plus ~4.7 s of cold first-call setup outran the boundary's
30 s timeout (2026-11-03, 2026-11-06): Lambda killed the function instead of
the boundary answering its own handled 504.
"""

import io
import json
import time

import pytest

from src import app_identity_boundary as boundary

ARN = "arn:aws:lambda:us-east-1:1:function:api:live"


class _Context:
    def __init__(self, remaining_ms):
        self._ms = remaining_ms

    def get_remaining_time_in_millis(self):
        return self._ms


@pytest.fixture
def captured(monkeypatch):
    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", ARN)
    seen = {"configs": [], "calls": 0}

    class _Client:
        def invoke(self, **kwargs):
            seen["calls"] += 1
            return {"Payload": io.BytesIO(json.dumps({"statusCode": 200}).encode())}

    def _client(service, **kwargs):
        seen["configs"].append(kwargs["config"])
        return _Client()

    import boto3

    monkeypatch.setattr(boto3, "client", _client)
    return seen


def _web_event():
    return {"version": "2.0", "requestContext": {"http": {"method": "GET"}}, "rawPath": "/v1/health"}


def test_budget_math_caps_at_the_default_when_plenty_remains():
    assert boundary._web_read_timeout(remaining_seconds=100) == boundary.WEB_INVOKE_READ_TIMEOUT_SECONDS


def test_budget_math_subtracts_connect_and_safety_margin():
    expected = 20 - boundary.INVOKE_CONNECT_TIMEOUT_SECONDS - boundary.WEB_RESPONSE_SAFETY_MARGIN_SECONDS
    assert boundary._web_read_timeout(remaining_seconds=20) == expected


def test_budget_math_returns_none_below_the_floor():
    below = boundary.INVOKE_CONNECT_TIMEOUT_SECONDS + boundary.WEB_RESPONSE_SAFETY_MARGIN_SECONDS
    assert boundary._web_read_timeout(remaining_seconds=below + boundary.WEB_MIN_READ_TIMEOUT_SECONDS - 0.1) is None
    assert boundary._web_read_timeout(remaining_seconds=0) is None
    assert boundary._web_read_timeout(remaining_seconds=-5) is None


def test_no_context_keeps_the_default(captured):
    boundary._forward_web(_web_event())
    assert captured["configs"][0].read_timeout == boundary.WEB_INVOKE_READ_TIMEOUT_SECONDS


def test_a_deadline_below_the_default_shortens_the_wait(captured):
    token = boundary._web_deadline.set(time.monotonic() + 24)
    try:
        boundary._forward_web(_web_event())
    finally:
        boundary._web_deadline.reset(token)
    read = captured["configs"][0].read_timeout
    assert read < boundary.WEB_INVOKE_READ_TIMEOUT_SECONDS
    assert read + boundary.INVOKE_CONNECT_TIMEOUT_SECONDS + boundary.WEB_RESPONSE_SAFETY_MARGIN_SECONDS <= 24.01


def test_exhausted_budget_returns_handled_504_without_invoking(captured):
    token = boundary._web_deadline.set(time.monotonic() + 1)
    try:
        response = boundary._forward_web(_web_event())
    finally:
        boundary._web_deadline.reset(token)
    assert response["statusCode"] == 504
    assert json.loads(response["body"])["code"] == "gateway_timeout"
    assert captured["calls"] == 0
    assert captured["configs"] == []


def test_lambda_handler_derives_the_deadline_from_the_context(captured, monkeypatch):
    seen = {}

    def _fake_handle(event):
        seen["deadline"] = boundary._web_deadline.get()
        return {"statusCode": 200}

    monkeypatch.setattr(boundary, "is_web_request", lambda e: True)
    monkeypatch.setattr(boundary, "handle_web_request", _fake_handle)
    before = time.monotonic()
    boundary.lambda_handler(_web_event(), _Context(25_000))
    assert seen["deadline"] is not None
    assert before + 24.5 <= seen["deadline"] <= time.monotonic() + 25
    assert boundary._web_deadline.get() is None, "the deadline must not leak past the invocation"


def test_lambda_handler_cold_context_returns_504_instead_of_timing_out(captured, monkeypatch):
    monkeypatch.setattr(boundary, "is_web_request", lambda e: True)
    monkeypatch.setattr(boundary, "handle_web_request", lambda e: boundary._forward_web(e))
    response = boundary.lambda_handler(_web_event(), _Context(3_000))
    assert response["statusCode"] == 504
    assert captured["calls"] == 0


def test_lambda_handler_without_context_leaves_no_deadline(monkeypatch):
    seen = {}
    monkeypatch.setattr(boundary, "is_web_request", lambda e: True)
    monkeypatch.setattr(
        boundary, "handle_web_request", lambda e: seen.update(d=boundary._web_deadline.get()) or {"statusCode": 200}
    )
    boundary.lambda_handler(_web_event(), None)
    assert seen["d"] is None


def test_client_build_time_is_subtracted_from_the_budget(monkeypatch):
    """First boto3 import/client build on a cold instance advances the clock;
    the read timeout must be computed after it."""
    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", ARN)
    clock = {"now": 1000.0}
    monkeypatch.setattr(boundary.time, "monotonic", lambda: clock["now"])
    configs = []

    class _Client:
        def invoke(self, **kwargs):
            return {"Payload": io.BytesIO(json.dumps({"statusCode": 200}).encode())}

    def _client(service, **kwargs):
        configs.append(kwargs["config"].read_timeout)
        if len(configs) == 1:
            clock["now"] += 6  # cold import + credential resolution
        return _Client()

    import boto3

    monkeypatch.setattr(boto3, "client", _client)
    token = boundary._web_deadline.set(1000.0 + 20)
    try:
        boundary._forward_web(_web_event())
    finally:
        boundary._web_deadline.reset(token)
    assert configs[0] == 15  # 20 - 2 - 3
    assert configs[-1] == 9  # 14 - 2 - 3, after the 6 s build
    assert len(configs) == 2


def test_client_build_consuming_all_time_returns_handled_504(monkeypatch):
    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", ARN)
    clock = {"now": 0.0}
    monkeypatch.setattr(boundary.time, "monotonic", lambda: clock["now"])
    invoked = []

    class _Client:
        def invoke(self, **kwargs):
            invoked.append(1)

    def _client(service, **kwargs):
        clock["now"] += 18
        return _Client()

    import boto3

    monkeypatch.setattr(boto3, "client", _client)
    token = boundary._web_deadline.set(20.0)
    try:
        response = boundary._forward_web(_web_event())
    finally:
        boundary._web_deadline.reset(token)
    assert response["statusCode"] == 504
    assert invoked == []
