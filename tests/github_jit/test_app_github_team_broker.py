"""The two team broker entry points: what they accept, and what they answer."""

from __future__ import annotations

import logging

import pytest

from src import app_github_team_broker as app

SECRET = "ghs_FAKEtokenFAKE"
UNKNOWN = {"outcome": "unknown", "reason": "internal_error"}
NOT_SENT = {"outcome": "not_sent", "reason": "internal_error"}
MALFORMED = {"outcome": "refused", "reason": "malformed_event"}

GRANT_ACTIONS = ("check", "add", "verify")
REMOVE_EVENT = {"action": "remove", "entitlement_key": "key", "grant_id": "grant"}


class Recorder:
    def __init__(self, raises: Exception | None = None):
        self.calls: list[tuple] = []
        self.raises = raises

    def _call(self, *call):
        self.calls.append(call)
        if self.raises is not None:
            raise self.raises
        return {"outcome": "clear", "reason": None}

    def check(self, intent_id):
        return self._call("check", intent_id)

    def add(self, intent_id):
        return self._call("add", intent_id)

    def verify(self, intent_id):
        return self._call("verify", intent_id)

    def remove(self, entitlement_key, grant_id):
        return self._call("remove", entitlement_key, grant_id)


@pytest.fixture
def broker(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr(app, "_build_grant_broker", lambda: recorder)
    monkeypatch.setattr(app, "_build_revoke_broker", lambda: recorder)
    return recorder


@pytest.fixture
def unbuildable(monkeypatch):
    def build():
        raise KeyError(SECRET)

    monkeypatch.setattr(app, "_build_grant_broker", build)
    monkeypatch.setattr(app, "_build_revoke_broker", build)


@pytest.mark.parametrize("action", GRANT_ACTIONS)
def test_a_grant_event_reaches_its_method(broker, action):
    result = app.grant_lambda_handler({"action": action, "intent_id": "i-1"}, None)

    assert result == {"outcome": "clear", "reason": None}
    assert broker.calls == [(action, "i-1")]


def test_a_revoke_event_reaches_remove(broker):
    assert app.revoke_lambda_handler(dict(REMOVE_EVENT), None) == {"outcome": "clear", "reason": None}
    assert broker.calls == [("remove", "key", "grant")]


@pytest.mark.parametrize(
    "event",
    [
        None,
        "check",
        [],
        {},
        {"action": "check"},
        {"intent_id": "i-1"},
        {"action": "check", "intent_id": ""},
        {"action": "check", "intent_id": 7},
        {"action": "check", "intent_id": None},
        {"action": "check", "intent_id": "i-1", "team_id": "7"},
        {"action": "remove", "intent_id": "i-1"},
        {"action": "CHECK", "intent_id": "i-1"},
        {"action": "", "intent_id": "i-1"},
        {"action": ["check"], "intent_id": "i-1"},
        {"action": "_run", "intent_id": "i-1"},
        REMOVE_EVENT,
    ],
)
def test_a_bad_grant_event_is_refused_before_anything_is_built(unbuildable, event):
    assert app.grant_lambda_handler(event, None) == MALFORMED


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"action": "remove", "entitlement_key": "key"},
        {"action": "remove", "grant_id": "grant"},
        {**REMOVE_EVENT, "entitlement_key": ""},
        {**REMOVE_EVENT, "grant_id": 1},
        {**REMOVE_EVENT, "team_id": "7"},
        {**REMOVE_EVENT, "action": "add"},
        {"action": "add", "intent_id": "i-1"},
    ],
)
def test_a_bad_revoke_event_is_refused_before_anything_is_built(unbuildable, event):
    assert app.revoke_lambda_handler(event, None) == MALFORMED


def test_the_event_is_never_logged(broker, caplog):
    caplog.set_level(logging.DEBUG)

    app.grant_lambda_handler({"action": "check", "intent_id": "i-1", "token": SECRET}, None)
    app.revoke_lambda_handler({**REMOVE_EVENT, "action": SECRET}, None)

    assert SECRET not in caplog.text


@pytest.mark.parametrize(("action", "expected"), [("check", UNKNOWN), ("add", NOT_SENT), ("verify", UNKNOWN)])
def test_a_grant_broker_that_cannot_be_built(unbuildable, caplog, action, expected):
    caplog.set_level(logging.DEBUG)

    assert app.grant_lambda_handler({"action": action, "intent_id": "i-1"}, None) == expected
    assert "exception_class=KeyError" in caplog.text
    assert SECRET not in caplog.text


def test_a_revoke_broker_that_cannot_be_built(unbuildable, caplog):
    caplog.set_level(logging.DEBUG)

    assert app.revoke_lambda_handler(dict(REMOVE_EVENT), None) == UNKNOWN
    assert "exception_class=KeyError" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.parametrize(
    ("handler", "event"),
    [
        *[("grant_lambda_handler", {"action": action, "intent_id": "i-1"}) for action in GRANT_ACTIONS],
        ("revoke_lambda_handler", REMOVE_EVENT),
    ],
)
def test_an_exception_from_the_broker_is_unknown_and_only_its_class_is_logged(broker, caplog, handler, event):
    """``add`` included: the broker was called, so the add may have been sent."""
    caplog.set_level(logging.DEBUG)
    broker.raises = RuntimeError(SECRET)

    assert getattr(app, handler)(dict(event), None) == UNKNOWN
    assert len(broker.calls) == 1
    assert "exception_class=RuntimeError" in caplog.text
    assert SECRET not in caplog.text
    assert "Traceback" not in caplog.text


# -- the real wiring -----------------------------------------------------------

ORGANIZATIONS = "10000001:acmesecurity"
APPS = "10000001:123:arn:aws:secretsmanager:us-east-1:111111111111:secret:app-key"


@pytest.fixture
def environment(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("GITHUB_APPS", APPS)
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", ORGANIZATIONS)
    monkeypatch.setenv("POLICY_AUTHORITY_TABLE", "policy-table")
    monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", "authority-table")
    monkeypatch.setenv("GITHUB_TEAM_ENTITLEMENTS_TABLE", "team-table")


def test_the_grant_broker_is_wired_for_team_requests(environment):
    built = app._build_grant_broker()

    assert type(built).__name__ == "TeamGrantBroker"
    assert built._authority._accept_teams is True
    assert built._authority._table.name == "authority-table"
    assert built._entitlements._table_name == "team-table"
    assert built._config.worker_timeout_seconds == 35


def test_the_revoke_broker_never_builds_an_authority_store(environment, monkeypatch):
    from src.github_jit.authority_store import AuthorityStore

    def refuse(*args, **kwargs):
        raise AssertionError("the revoke broker has no grant on the authority table")

    monkeypatch.setattr(AuthorityStore, "__init__", refuse)
    monkeypatch.delenv("GITHUB_AUTHORITY_TABLE")

    built = app._build_revoke_broker()

    assert type(built).__name__ == "TeamRevokeBroker"
    assert built._entitlements._table_name == "team-table"
    assert built._config.worker_timeout_seconds == 35
