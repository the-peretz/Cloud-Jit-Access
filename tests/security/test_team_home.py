"""The App Home, published at the boundary while GitHub team requests are on.

Events are signed like Slack's own. Flag states come from the ``FLAG_*``
variables and a real kill row. The deadline-bounded gateway is the real one; only
Slack's HTTP transport and the general handler are stood in for.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import os
import socket
import time
from unittest.mock import Mock

import boto3
import pytest
import slack_sdk
from moto import mock_aws
from src.core import kill_switches
from src.handlers.home import build_home_view
from src.security import web_github
from src.security.deadline import Deadline

import src.app_identity_boundary as boundary

USER = "U1"
TEAM_FLAG = "FLAG_GITHUB_JIT_TEAM_REQUESTS"
ACCEPT_FLAG = "FLAG_GITHUB_JIT_ACCEPT_REQUESTS"
EMPTY_200 = {"statusCode": 200, "body": "", "headers": {}}
FORWARDED = {"statusCode": 200, "body": "forwarded", "headers": {}}


def _event(body: str) -> dict:
    stamp = str(int(time.time()))
    digest = hmac.new(os.environ["SLACK_SIGNING_SECRET"].encode(), f"v0:{stamp}:{body}".encode(), hashlib.sha256)
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": f"v0={digest.hexdigest()}",
            "x-slack-request-timestamp": stamp,
            "content-type": "application/json",
        },
        "body": body,
        "isBase64Encoded": False,
    }


def _callback(**inner) -> dict:
    return _event(json.dumps({"type": "event_callback", "team_id": "T1", "api_app_id": "A1", "event": inner}))


def _home_opened() -> dict:
    return _callback(type="app_home_opened", user=USER, tab="home")


class Stage:
    def __init__(self, monkeypatch):
        self.forwarded: list = []
        #: One entry per request that would have left for Slack.
        self.sent: list = []
        self.answer = {"ok": True}

        def transport(client, *, url, args):
            self.sent.append((url.rsplit("/", 1)[-1], args["json"], client.timeout))
            return {"status": 200, "headers": {}, "body": json.dumps(self.answer)}

        self.real_transport = slack_sdk.WebClient._perform_urllib_http_request
        monkeypatch.setattr(slack_sdk.WebClient, "_perform_urllib_http_request", transport)
        monkeypatch.setattr(boundary, "_get_decision_stores", lambda *, bounded=False: {"protected_store": Mock()})
        monkeypatch.setattr(boundary, "_forward", lambda event, envelope: self.forwarded.append(event) or FORWARDED)
        monkeypatch.setattr(boundary, "_get_signer", lambda: Mock(sign=lambda assertion: "signed"))


def _deadline(remaining: float) -> Deadline:
    return Deadline.start(0.0, clock=lambda: 2.5 - remaining)


def _published() -> tuple:
    return "views.publish", {"user_id": USER, "view": build_home_view(teams=True)}


def _failure_lines(caplog) -> list[str]:
    records = [r for r in caplog.records if r.getMessage().startswith("github_jit.app_home.")]
    assert all(r.exc_info is None for r in records)
    return [r.getMessage() for r in records]


@pytest.fixture(autouse=True)
def _real_kill_switch_seam():
    yield


@pytest.fixture
def stage(monkeypatch):
    kill_switches.reset_cache()
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="switches",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "flag_name", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "flag_name", "AttributeType": "S"}],
        )
        monkeypatch.setenv("KILL_SWITCHES_TABLE", "switches")
        monkeypatch.setenv(ACCEPT_FLAG, "true")
        monkeypatch.setenv(TEAM_FLAG, "true")
        yield Stage(monkeypatch)
    kill_switches.reset_cache()


def _kill_teams():
    boto3.client("dynamodb", region_name="us-east-1").put_item(
        TableName="switches", Item={"flag_name": {"S": "github_jit.team_requests"}, "killed": {"BOOL": True}}
    )
    kill_switches.reset_cache()


def test_teams_on_publishes_here(stage):
    response = boundary.handle_slack_request(_home_opened())

    assert [call[:2] for call in stage.sent] == [_published()]
    assert stage.forwarded == []
    assert response == EMPTY_200


@pytest.mark.parametrize("off", ["never_enabled", "killed", "intake_paused"])
def test_teams_off_forwards_the_same_event(stage, monkeypatch, off):
    if off == "never_enabled":
        monkeypatch.delenv(TEAM_FLAG)
    elif off == "killed":
        _kill_teams()
    else:
        monkeypatch.setenv(ACCEPT_FLAG, "false")
    event = _home_opened()
    before = copy.deepcopy(event)

    response = boundary.handle_slack_request(event)

    assert stage.sent == []
    assert stage.forwarded == [before]
    assert response == FORWARDED


def test_a_kill_takes_effect_on_the_next_visit(stage):
    boundary.handle_slack_request(_home_opened())
    _kill_teams()
    event = _home_opened()

    boundary.handle_slack_request(event)

    assert len(stage.sent) == 1
    assert stage.forwarded == [event]


# Built inside the test: ingress refuses a signature older than its replay window,
# so an event signed at collection time fails late in a long run.
@pytest.mark.parametrize(
    "build",
    [
        lambda: _callback(type="app_home_opened", user=USER, tab="messages"),
        lambda: _callback(type="message", channel_type="im", user=USER, text="hi"),
        lambda: _event(json.dumps({"type": "url_verification", "challenge": "c"})),
        lambda: _event("not json"),
    ],
    ids=["messages_tab", "direct_message", "url_verification", "broken_body"],
)
def test_url_verification_is_answered_locally_and_other_events_are_forwarded(stage, monkeypatch, build):
    event = build()
    # No other Slack event may cost a kill-switch read.
    monkeypatch.setattr(web_github, "team_requests_enabled", Mock(side_effect=AssertionError("flag read")))

    before = copy.deepcopy(event)

    response = boundary.handle_slack_request(event)

    assert stage.sent == []
    if before["body"] == json.dumps({"type": "url_verification", "challenge": "c"}):
        assert stage.forwarded == []
        assert response == {
            "statusCode": 200,
            "body": json.dumps({"challenge": "c"}),
            "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
        }
    else:
        assert stage.forwarded == [before]
        assert response == FORWARDED


@pytest.mark.parametrize(
    "body",
    [
        "{broken",
        "not json",
        "[]",
        "{}",
        '{"type": "event_callback"}',
        '{"type": "event_callback", "event": "app_home_opened"}',
        '{"type": "other", "event": {"type": "app_home_opened", "tab": "home"}}',
        "[" * 100_000,
        "{" + '"a": {' * 100_000,
    ],
)
def test_an_unreadable_body_is_not_an_app_home_open(body):
    assert boundary._is_app_home_opened({"body": body, "isBase64Encoded": False}) is False


def test_an_undecodable_body_is_not_an_app_home_open():
    assert boundary._is_app_home_opened({"body": "%%%", "isBase64Encoded": True}) is False


@pytest.mark.parametrize(("remaining", "timeout"), [(2.5, 1.5), (1.0, 0.7)])
def test_the_publish_client_is_capped_by_the_deadline(stage, remaining, timeout):
    response = boundary.handle_slack_request(_home_opened(), deadline=_deadline(remaining))

    assert [call[:2] for call in stage.sent] == [_published()]
    assert stage.sent[0][2] == pytest.approx(timeout)
    assert response == EMPTY_200


def test_a_spent_deadline_publishes_nothing(stage, caplog):
    with caplog.at_level(logging.WARNING, logger=boundary.__name__):
        response = boundary.handle_slack_request(_home_opened(), deadline=_deadline(0.0))

    assert stage.sent == []
    assert stage.forwarded == []
    assert response == EMPTY_200
    assert _failure_lines(caplog) == ["github_jit.app_home.publish_failed exception_class=TimeoutError"]


def test_a_slack_timeout_answers_200_inside_the_budget(stage, monkeypatch, caplog):
    """A real socket that connects and never answers."""
    monkeypatch.setattr(slack_sdk.WebClient, "_perform_urllib_http_request", stage.real_transport)
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with socket.create_server(("127.0.0.1", 0)) as silent:
        url = f"http://127.0.0.1:{silent.getsockname()[1]}/api/"

        class Stalled(slack_sdk.WebClient):
            def __init__(self, **kwargs):
                super().__init__(base_url=url, **kwargs)

        monkeypatch.setattr(slack_sdk, "WebClient", Stalled)
        event = _home_opened()
        started = time.monotonic()
        with caplog.at_level(logging.WARNING, logger=boundary.__name__):
            response = boundary.handle_slack_request(event)
        elapsed = time.monotonic() - started

    assert response == EMPTY_200
    assert stage.forwarded == []
    assert elapsed < 2.5
    assert _failure_lines(caplog) == ["github_jit.app_home.publish_failed exception_class=TimeoutError"]


def test_a_refusal_from_slack_still_answers_200(stage, caplog):
    stage.answer = {"ok": False, "error": "secret-detail"}

    with caplog.at_level(logging.WARNING, logger=boundary.__name__):
        response = boundary.handle_slack_request(_home_opened())

    assert response == EMPTY_200
    assert stage.forwarded == []
    assert _failure_lines(caplog) == ["github_jit.app_home.publish_failed exception_class=SlackApiError"]
    assert "secret-detail" not in caplog.text
