"""LIFE-7: expired agent_session rows leave `approved`, dark behind agent_sessions.close_expired."""

import logging
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core import agent_session_expiry as mod
from src.core import flags, kill_switches

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
PAST = "2026-12-09T10:00:00+00:00"
FUTURE = "2026-12-09T14:00:00+00:00"


def _row(request_id, *, grant_kind="agent_session", expires_at=PAST):
    return SimpleNamespace(
        request_id=request_id,
        grant_kind=grant_kind,
        expires_at=expires_at,
        cloud_provider="aws",
        account_id="111111111111",
    )


def _pages(*pages):
    """query stub: each page is (rows, cursor)."""
    iterator = iter(pages)
    return MagicMock(side_effect=lambda *a, **k: next(iterator))


@pytest.fixture
def dyn():
    with (
        patch.object(mod.dynamo, "query_requests_by_status_oldest_first") as query,
        patch.object(mod.dynamo, "close_expired_agent_session", return_value=True) as close,
        patch("src.core.audit.emit") as emit,
    ):
        yield SimpleNamespace(query=query, close=close, emit=emit)


def test_only_expired_agent_rows_are_closed(dyn):
    dyn.query.side_effect = _pages(
        (
            [
                _row("human", grant_kind=None),
                _row("live", expires_at=FUTURE),
                _row("bad", expires_at="not-a-date"),
                _row("naive", expires_at="2026-12-09T10:00:00"),
                _row("none", expires_at=None),
                _row("due"),
            ],
            None,
        )
    )
    result = mod.close_expired_agent_sessions(now=NOW)
    assert result == {"scanned": 6, "closed": 1, "truncated": False}
    dyn.close.assert_called_once()
    assert dyn.close.call_args.args == ("due",)
    assert dyn.close.call_args.kwargs["expires_at"] == PAST


def test_the_close_cap_reports_truncated(dyn):
    dyn.query.side_effect = _pages(([_row("a"), _row("b"), _row("c")], {"k": 1}))
    result = mod.close_expired_agent_sessions(now=NOW, max_closes=2)
    assert result["closed"] == 2
    assert result["truncated"] is True


def test_the_close_cap_on_the_last_page_is_not_truncated(dyn):
    dyn.query.side_effect = _pages(([_row("a"), _row("b")], None))
    result = mod.close_expired_agent_sessions(now=NOW, max_closes=2)
    assert result == {"scanned": 2, "closed": 2, "truncated": False}


def test_the_page_cap_reports_truncated(dyn):
    dyn.query.side_effect = _pages(
        ([_row("a", expires_at=FUTURE)], {"k": 1}), ([_row("b", expires_at=FUTURE)], {"k": 2})
    )
    result = mod.close_expired_agent_sessions(now=NOW, max_pages=2)
    assert dyn.query.call_count == 2
    assert result == {"scanned": 2, "closed": 0, "truncated": True}


def test_one_failing_close_does_not_stop_the_walk(dyn, caplog):
    dyn.close.side_effect = [RuntimeError("boom"), True]
    dyn.query.side_effect = _pages(([_row("a"), _row("b")], None))
    with caplog.at_level(logging.WARNING):
        result = mod.close_expired_agent_sessions(now=NOW)
    assert result["closed"] == 1
    assert "RuntimeError" in caplog.text
    assert "boom" not in caplog.text


def test_a_lost_race_is_not_counted_or_audited(dyn):
    dyn.close.return_value = False
    dyn.query.side_effect = _pages(([_row("a")], None))
    result = mod.close_expired_agent_sessions(now=NOW)
    assert result["closed"] == 0
    dyn.emit.assert_not_called()


def test_each_close_emits_one_grant_expired_audit_row(dyn):
    dyn.query.side_effect = _pages(([_row("a"), _row("b")], None))
    mod.close_expired_agent_sessions(now=NOW)
    assert dyn.emit.call_count == 2
    args, kwargs = dyn.emit.call_args
    assert args[0] == "grant.expired"
    assert kwargs["request_id"] == "b"
    assert kwargs["details"] == {"grant_kind": "agent_session", "trigger": "agent_session_close"}


# --- app_revoke wiring --------------------------------------------------------------------------

ENV = "FLAG_AGENT_SESSIONS_CLOSE_EXPIRED"


def _ctx(remaining):
    return SimpleNamespace(get_remaining_time_in_millis=lambda: remaining)


@pytest.fixture
def sync_env(monkeypatch):
    kill_switches.reset_cache()
    monkeypatch.delenv(ENV, raising=False)
    with (
        patch("src.app_revoke.sync_slack_users"),
        patch("src.app_revoke.sync_accounts_for_all_providers") as sync,
        patch("src.core.agent_session_expiry.close_expired_agent_sessions") as close,
    ):
        close.return_value = {"scanned": 1, "closed": 1, "truncated": False}
        yield SimpleNamespace(sync=sync, close=close, monkeypatch=monkeypatch)
    kill_switches.reset_cache()


@pytest.mark.parametrize("state", ["on", "off", "killed"])
def test_sync_action_closes_only_when_the_flag_is_on(state, sync_env):
    from src import app_revoke

    if state != "off":
        sync_env.monkeypatch.setenv(ENV, "true")
    if state == "killed":
        sync_env.monkeypatch.setattr(flags, "_killed", lambda name: True)
    assert app_revoke.lambda_handler({"action": "sync_accounts"}, _ctx(600000)) == {"statusCode": 200}
    sync_env.sync.assert_called_once()
    assert sync_env.close.call_count == (1 if state == "on" else 0)


def test_sync_action_skips_the_close_under_30s_remaining(sync_env):
    from src import app_revoke

    sync_env.monkeypatch.setenv(ENV, "true")
    assert app_revoke.lambda_handler({"action": "sync_accounts"}, _ctx(29999)) == {"statusCode": 200}
    sync_env.close.assert_not_called()


def test_a_raising_close_never_fails_the_sync_action(sync_env, caplog):
    from src import app_revoke

    sync_env.monkeypatch.setenv(ENV, "true")
    sync_env.close.side_effect = RuntimeError("boom")
    with caplog.at_level(logging.WARNING):
        assert app_revoke.lambda_handler({"action": "sync_accounts"}, _ctx(600000)) == {"statusCode": 200}
    assert "RuntimeError" in caplog.text


def test_the_close_run_is_logged(sync_env, caplog):
    from src import app_revoke

    sync_env.monkeypatch.setenv(ENV, "true")
    with caplog.at_level(logging.INFO):
        app_revoke.lambda_handler({"action": "sync_accounts"}, _ctx(600000))
    assert "agent_session.close_run scanned=1 closed=1 truncated=False" in caplog.text
