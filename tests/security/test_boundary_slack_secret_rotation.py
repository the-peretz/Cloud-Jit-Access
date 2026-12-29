"""The boundary re-reads the Slack signing secret after a signature mismatch.

Hard cutover, never dual-accept: a request is accepted only if it verifies
against exactly one secret -- the cached one, or the one just re-read.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from unittest import mock

import pytest

import src.app_identity_boundary as boundary
import src.config as config
from tests.security.test_slack_boundary import _interaction_body, _legacy_body, _slack_event
from tests.support.fake_ssm import FakeSsm


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(config, "_monotonic", c)
    return c


@pytest.fixture
def env(monkeypatch, clock):
    config.reset_config()
    for name in ("SSM_SLACK_SIGNING_SECRET", "SSM_SLACK_BOT_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "old")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    yield
    config.reset_config()


@pytest.fixture
def forwarded(monkeypatch, env):
    sent = []
    monkeypatch.setattr(
        boundary, "_forward", lambda event, assertion: sent.append(event["body"]) or {"statusCode": 200}
    )
    monkeypatch.setattr(boundary, "_get_signer", lambda: mock.Mock(sign=lambda a: "ASSERTION"))
    return sent


def _reads(monkeypatch):
    """Count refresh reads by spying on the gate-guarded body's env access."""
    calls = []
    real = config.refresh_slack_secret

    def spy(key):
        result = real(key)
        calls.append(result)
        return result

    monkeypatch.setattr(config, "refresh_slack_secret", spy)
    return calls


def test_a_request_signed_with_the_rotated_secret_is_accepted_after_one_refresh(monkeypatch, forwarded):
    body = _legacy_body()
    assert boundary._config()["SLACK_SIGNING_SECRET"] == "old"
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "new")

    result = boundary.handle_slack_request(_slack_event(body, secret="new"))

    assert result["statusCode"] == 200
    assert forwarded == [body.decode()]
    assert boundary._config()["SLACK_SIGNING_SECRET"] == "new"


def test_after_rotation_the_old_secret_is_refused(monkeypatch, forwarded, clock):
    body = _legacy_body()
    boundary._config()
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "new")
    boundary.handle_slack_request(_slack_event(body, secret="new"))
    forwarded.clear()

    clock.advance(120)
    result = boundary.handle_slack_request(_slack_event(body, secret="old"))

    assert result["statusCode"] == 401
    assert forwarded == []


def test_a_forged_request_flood_reads_the_secret_at_most_once_per_gate(monkeypatch, forwarded, clock):
    fake = FakeSsm({"/p/sign": "old", "/p/bot": "xoxb"})
    monkeypatch.setattr(config.boto3, "client", fake)
    monkeypatch.setenv("SSM_SLACK_SIGNING_SECRET", "/p/sign")
    monkeypatch.setenv("SSM_SLACK_BOT_TOKEN", "/p/bot")
    boundary._config()
    assert fake.calls["/p/sign"] == 1  # the initial load
    body = _legacy_body()

    for _ in range(50):
        assert boundary.handle_slack_request(_slack_event(body, secret="forged"))["statusCode"] == 401
        clock.advance(1)
    assert fake.calls["/p/sign"] == 2  # exactly one refresh read

    clock.advance(60)
    assert boundary.handle_slack_request(_slack_event(body, secret="forged"))["statusCode"] == 401
    assert fake.calls["/p/sign"] == 3


def test_refresh_read_failure_keeps_the_old_value_and_refuses(monkeypatch, forwarded, caplog):
    fake = FakeSsm({"/p/sign": "old", "/p/bot": "xoxb"})
    monkeypatch.setattr(config.boto3, "client", fake)
    monkeypatch.setenv("SSM_SLACK_SIGNING_SECRET", "/p/sign")
    monkeypatch.setenv("SSM_SLACK_BOT_TOKEN", "/p/bot")
    assert boundary._config()["SLACK_SIGNING_SECRET"] == "old"
    fake.error = RuntimeError("ssm down")

    with caplog.at_level(logging.WARNING):
        result = boundary.handle_slack_request(_slack_event(_legacy_body(), secret="new"))

    assert result["statusCode"] == 401
    assert boundary._config()["SLACK_SIGNING_SECRET"] == "old"
    assert "outcome=read_failed" in caplog.text
    assert forwarded == []


def test_an_exception_escaping_the_refresh_still_refuses_with_401(monkeypatch, forwarded):
    boundary._config()

    def boom(key):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(config, "refresh_slack_secret", boom)

    result = boundary.handle_slack_request(_slack_event(_legacy_body(), secret="new"))

    assert result["statusCode"] == 401
    assert forwarded == []


def test_an_unchanged_secret_does_not_re_verify(monkeypatch, forwarded):
    import src.security.slack_ingress as ingress

    boundary._config()
    calls = []
    real = ingress.assert_slack_request

    def spy(*args, **kwargs):
        calls.append(kwargs["signing_secret"])
        return real(*args, **kwargs)

    monkeypatch.setattr(ingress, "assert_slack_request", spy)

    result = boundary.handle_slack_request(_slack_event(_legacy_body(), secret="forged"))

    assert result["statusCode"] == 401
    assert calls == ["old"]


@pytest.mark.parametrize("reason_case", ["stale_forged", "stale_signed", "malformed_body", "no_signature"])
def test_only_a_well_formed_signature_mismatch_triggers_a_refresh(monkeypatch, forwarded, reason_case):
    boundary._config()
    reads = _reads(monkeypatch)
    body = _legacy_body()
    stale = str(int(time.time()) - 3600)
    if reason_case == "stale_forged":
        event = _slack_event(body, timestamp=stale, secret="forged")
    elif reason_case == "stale_signed":
        event = _slack_event(body, timestamp=stale, secret="old")
    elif reason_case == "malformed_body":
        event = {**_slack_event(body, secret="old"), "body": "!!!", "isBase64Encoded": True}
    else:
        event = _slack_event(body, secret="old")
        del event["headers"]["x-slack-signature"]

    assert boundary.handle_slack_request(event)["statusCode"] == 401
    assert reads == []


def test_a_rotated_github_jit_interaction_re_verifies_with_the_fresh_secret(monkeypatch, forwarded):
    boundary._config()
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "new")
    monkeypatch.setenv("SLACK_WORKSPACE_ID", "T_WORKSPACE")
    reached = []
    monkeypatch.setattr(boundary, "_handle_decision", lambda evidence, deadline: reached.append(evidence) or {})
    monkeypatch.setattr(boundary, "_now", lambda: datetime.now(UTC))

    boundary.handle_slack_request(_slack_event(_interaction_body(), secret="new"))

    assert len(reached) == 1
    assert boundary._config()["SLACK_SIGNING_SECRET"] == "new"
