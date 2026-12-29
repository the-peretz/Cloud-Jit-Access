"""The helpers that leave a moto mock open must not outlive their test."""

from __future__ import annotations

import os

import httpx
import pytest

from tests import conftest
from tests.support import web_assertions

_CREDENTIALS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")


@pytest.fixture
def credentials_restored():
    """Checks after every fixture listed later has been torn down, so it must be requested first."""
    before = {name: os.environ.get(name) for name in _CREDENTIALS}
    yield
    assert web_assertions._OPEN_CONTEXTS == []
    assert {name: os.environ.get(name) for name in _CREDENTIALS} == before


@pytest.fixture
def outer_mock():
    """A fixture-owned mock around the test, as tests/api/conftest.py's make_client has."""
    with web_assertions.minting():
        yield


def _oauth_human(monkeypatch, client):
    record = {"token_id": "f" * 16, "kind": "access", "email": "alice@acme.example", "client_id": "spa-console"}
    web_assertions.authenticate_as_oauth_human(monkeypatch, client, {**record, "session_id": "s"})


def _api_key(monkeypatch, client):
    record = {"key_id": "a" * 16, "owner_email": "alice@acme.example", "scopes": [], "first_party": True}
    web_assertions.authenticate_as_api_key(monkeypatch, client, record)


@pytest.mark.parametrize("authenticate", [_oauth_human, _api_key])
def test_a_helper_inside_another_mock_leaves_nothing_behind(
    credentials_restored, outer_mock, monkeypatch, authenticate
):
    with httpx.Client() as client:
        authenticate(monkeypatch, client)
    assert web_assertions._OPEN_CONTEXTS


class _Context:
    def __init__(self, name, closed, error=None):
        self.name, self.closed, self.error = name, closed, error

    def __exit__(self, *args):
        self.closed.append(self.name)
        if self.error:
            raise self.error


def _open_two_where_the_newer_fails(monkeypatch):
    closed = []
    contexts = [_Context("older", closed), _Context("newer", closed, RuntimeError("newer failed"))]
    monkeypatch.setattr(web_assertions, "_OPEN_CONTEXTS", contexts)
    return closed


def test_a_failing_close_still_closes_the_older_context_and_raises(monkeypatch):
    closed = _open_two_where_the_newer_fails(monkeypatch)

    with pytest.raises(RuntimeError, match="newer failed"):
        web_assertions.close_open_contexts()

    assert closed == ["newer", "older"]
    assert web_assertions._OPEN_CONTEXTS == []


def test_the_teardown_hook_runs_the_wrapped_teardown_when_closing_fails(monkeypatch):
    _open_two_where_the_newer_fails(monkeypatch)
    hook = conftest.pytest_runtest_teardown(item=None, nextitem=None)

    next(hook)  # pauses where pytest runs the fixture finalizers
    with pytest.raises(RuntimeError, match="newer failed"):
        hook.send(None)
