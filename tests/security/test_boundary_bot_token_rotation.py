"""The boundary re-reads the Slack bot token after a token-auth error and retries once."""

from __future__ import annotations

import logging
from unittest import mock

import pytest
from slack_sdk.errors import SlackApiError

import src.app_identity_boundary as boundary
import src.config as config
from src.app_identity_boundary import SLACK_TOKEN_AUTH_ERRORS


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def built_clients(monkeypatch):
    config.reset_config()
    for name in ("SSM_SLACK_SIGNING_SECRET", "SSM_SLACK_BOT_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "sig")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "old")
    monkeypatch.setattr(config, "_monotonic", Clock())
    boundary._gateway = boundary._slack_client = boundary._ack_verify_gateway = None
    stub = mock.Mock()
    stub.is_protected.return_value = False
    monkeypatch.setattr(boundary, "_get_protected_store", lambda: stub)
    monkeypatch.setattr(boundary, "_get_decision_stores", lambda bounded=False: {"protected_store": stub})
    built = []

    class FakeClient:
        def __init__(self, token=None, **_):
            self.token = token
            self.calls = 0
            built.append(self)

        def api_call(self, method, **_):
            self.calls += 1
            if self.token == "old" and not self.always_ok:
                raise SlackApiError("x", {"ok": False, "error": self.code})
            return {"ok": True}

    FakeClient.users_info = lambda self, user: self.api_call("users.info")
    FakeClient.always_ok = False
    FakeClient.code = "invalid_auth"
    monkeypatch.setattr("slack_sdk.WebClient", FakeClient)
    yield built, FakeClient
    boundary._gateway = boundary._slack_client = boundary._ack_verify_gateway = None
    config.reset_config()


EVENT = {"action": "slack_api", "method": "chat.postMessage", "args": {"channel": "C1", "text": "hi"}}


@pytest.mark.parametrize("code", sorted(SLACK_TOKEN_AUTH_ERRORS))
def test_a_rotated_bot_token_is_picked_up_and_the_call_retried_once(monkeypatch, built_clients, code):
    built, fake = built_clients
    fake.code = code
    boundary._get_gateway()
    monkeypatch.setenv("SLACK_BOT_TOKEN", "new")
    assert boundary.handle_slack_api_call(EVENT) == {"ok": True}
    assert [c.token for c in built] == ["old", "new"]
    assert built[1].calls == 1


def test_the_ack_verify_gateway_is_rebuilt_on_the_new_token(monkeypatch, built_clients):
    boundary._get_gateway()
    boundary._get_ack_verify_gateway()
    monkeypatch.setenv("SLACK_BOT_TOKEN", "new")
    boundary.handle_slack_api_call(EVENT)
    assert boundary._get_ack_verify_gateway()._slack.token == "new"


def test_an_unchanged_token_re_raises_without_retry(built_clients, caplog):
    built, _ = built_clients
    with caplog.at_level(logging.WARNING), pytest.raises(SlackApiError):
        boundary.handle_slack_api_call(EVENT)
    assert [c.token for c in built] == ["old"]
    assert built[0].calls == 1
    assert "credential_refresh source=slack_bot_token outcome=unchanged" in caplog.text
    assert "old" not in caplog.text.replace("slack_bot_token", "")


def test_a_gated_refresh_re_raises_without_retry(monkeypatch, built_clients):
    built, _ = built_clients
    with pytest.raises(SlackApiError):
        boundary.handle_slack_api_call(EVENT)  # unchanged, consumes the gate
    monkeypatch.setenv("SLACK_BOT_TOKEN", "new")
    with pytest.raises(SlackApiError):
        boundary.handle_slack_api_call(EVENT)  # gated inside 60 s: no read
    assert [c.token for c in built] == ["old"]


def test_a_refresh_exception_re_raises_the_original_error(monkeypatch, built_clients):
    monkeypatch.setattr(config, "refresh_slack_secret", mock.Mock(side_effect=RuntimeError("boom")))
    with pytest.raises(SlackApiError):
        boundary.handle_slack_api_call(EVENT)


def test_not_authed_is_not_a_rotation(monkeypatch, built_clients):
    _, fake = built_clients
    fake.code = "not_authed"
    refresh = mock.Mock(return_value=True)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    with pytest.raises(SlackApiError):
        boundary.handle_slack_api_call(EVENT)
    refresh.assert_not_called()


@pytest.mark.parametrize("code", ["channel_not_found", "missing_scope"])
def test_ordinary_slack_errors_never_refresh(monkeypatch, built_clients, code):
    _, fake = built_clients
    fake.code = code
    refresh = mock.Mock(return_value=True)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    with pytest.raises(SlackApiError):
        boundary.handle_slack_api_call(EVENT)
    refresh.assert_not_called()


def test_a_ratelimited_reply_is_a_body_not_a_token_error_and_never_refreshes(monkeypatch, built_clients):
    _, fake = built_clients
    fake.code = "ratelimited"
    refresh = mock.Mock(return_value=True)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    assert boundary.handle_slack_api_call(EVENT) == {"ok": False, "error": "ratelimited", "retry_after": 1}
    refresh.assert_not_called()


def test_a_gateway_denial_never_refreshes(monkeypatch, built_clients):
    refresh = mock.Mock(return_value=True)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    boundary._get_protected_store().is_protected.return_value = True
    result = boundary.handle_slack_api_call(
        {"action": "slack_api", "method": "chat.update", "args": {"channel": "C1", "ts": "1.2", "text": "x"}}
    )
    assert result == {"ok": False, "error": "gateway_denied:protected_message_edit"}
    refresh.assert_not_called()


# -- every boundary Slack path reports a token-auth error (no retry; the next call heals)


class _Deadline:
    def slack_timeout(self):
        return 1.0


def _rotate(monkeypatch):
    boundary._get_gateway()
    monkeypatch.setenv("SLACK_BOT_TOKEN", "new")


def test_the_ack_path_client_triggers_the_refresh_and_the_next_ack_call_heals(monkeypatch, built_clients):
    _rotate(monkeypatch)
    with pytest.raises(SlackApiError):
        boundary._ack_gateway(_Deadline())._slack.api_call("chat.update")
    assert boundary._gateway is None  # dropped
    assert boundary._ack_gateway(_Deadline())._slack.api_call("chat.update") == {"ok": True}


def test_the_approver_lookup_client_triggers_the_refresh(monkeypatch, built_clients):
    _rotate(monkeypatch)
    with pytest.raises(SlackApiError):
        boundary._approver_email_resolver("U1", 0.5)
    assert boundary._get_gateway()._slack.token == "new"


def test_the_bolt_client_path_triggers_the_refresh_and_uses_the_new_token(monkeypatch, built_clients):
    _rotate(monkeypatch)
    client = boundary._bolt_gateway_client()
    with pytest.raises(SlackApiError):
        client.chat_postMessage(channel="C1", text="hi")
    assert client.chat_postMessage(channel="C1", text="hi")["ok"] is True


def test_post_github_approval_client_triggers_the_refresh_without_retry(monkeypatch, built_clients):
    built, _ = built_clients
    _rotate(monkeypatch)
    approval = boundary._get_gateway()._approval_slack
    assert approval.retry_handlers == []
    with pytest.raises(SlackApiError):
        approval.api_call("chat.postMessage")
    assert approval.calls == 1  # one attempt, no retry here
    assert boundary._get_gateway()._slack.token == "new"


def test_a_non_token_error_on_the_ack_path_never_refreshes(monkeypatch, built_clients):
    _, fake = built_clients
    fake.code = "channel_not_found"
    refresh = mock.Mock(return_value=True)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    with pytest.raises(SlackApiError):
        boundary._ack_gateway(_Deadline())._slack.api_call("chat.update")
    refresh.assert_not_called()


# -- the time-based check: at most once per 300 s, run from handle_slack_api_call


@pytest.fixture
def ticking(monkeypatch):
    now = [5000.0]
    monkeypatch.setattr(boundary.time, "monotonic", lambda: now[0])
    boundary._bot_token_checked_at = None
    yield now
    boundary._bot_token_checked_at = None


def _spy_refresh(monkeypatch):
    calls = []
    real = config.refresh_slack_secret

    def spy(key):
        calls.append(key)
        return real(key)

    monkeypatch.setattr(config, "refresh_slack_secret", spy)
    return calls


def test_no_ssm_read_inside_300_seconds_and_one_read_after(monkeypatch, built_clients, ticking):
    """No auth error anywhere: only the timer can cause the read."""
    _, fake = built_clients
    fake.always_ok = True
    calls = _spy_refresh(monkeypatch)
    for step in (0, 100, 299):
        ticking[0] = 5000.0 + step
        assert boundary.handle_slack_api_call(EVENT) == {"ok": True}
    assert calls == []
    ticking[0] = 5000.0 + 301
    assert boundary.handle_slack_api_call(EVENT) == {"ok": True}
    assert calls == ["SLACK_BOT_TOKEN"]
    ticking[0] = 5000.0 + 400  # the timer restarted at 301
    boundary.handle_slack_api_call(EVENT)
    assert calls == ["SLACK_BOT_TOKEN"]


def test_a_recheck_after_300_seconds_picks_up_a_changed_token_and_drops_the_clients(
    monkeypatch, built_clients, ticking
):
    built, fake = built_clients
    fake.always_ok = True
    boundary.handle_slack_api_call(EVENT)  # arms the timer
    boundary._get_ack_verify_gateway()
    monkeypatch.setenv("SLACK_BOT_TOKEN", "new")
    ticking[0] += 301
    boundary.handle_slack_api_call(EVENT)
    assert boundary._config()["SLACK_BOT_TOKEN"] == "new"
    assert boundary._ack_verify_gateway is None  # dropped by the recheck
    assert [c.token for c in built] == ["old", "new"]  # the call itself already used the new token


def test_an_unchanged_token_at_the_recheck_keeps_the_clients(monkeypatch, built_clients, ticking):
    built, fake = built_clients
    fake.always_ok = True
    calls = _spy_refresh(monkeypatch)
    boundary.handle_slack_api_call(EVENT)
    ticking[0] += 301
    boundary.handle_slack_api_call(EVENT)
    assert calls == ["SLACK_BOT_TOKEN"]
    assert [c.token for c in built] == ["old"]


def test_an_ssm_failure_in_the_recheck_keeps_the_old_token(monkeypatch, built_clients, ticking, caplog):
    built, fake = built_clients
    fake.always_ok = True
    boundary.handle_slack_api_call(EVENT)
    refresh = mock.Mock(side_effect=RuntimeError("boom"))
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "new")
    ticking[0] += 301
    with caplog.at_level(logging.WARNING):
        assert boundary.handle_slack_api_call(EVENT) == {"ok": True}
    refresh.assert_called_once_with("SLACK_BOT_TOKEN")
    assert boundary._config()["SLACK_BOT_TOKEN"] == "old"
    assert [c.token for c in built] == ["old"]
    assert "credential_refresh source=slack_bot_token outcome=read_failed exception_class=RuntimeError" in caplog.text
