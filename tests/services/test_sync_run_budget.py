import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_registry import all_providers, is_enabled_entry


@pytest.fixture(autouse=True)
def _shared_providers_only(monkeypatch):
    monkeypatch.setenv("FLAG_PROVIDER_GCP", "false")
    monkeypatch.setenv("FLAG_PROVIDER_OCI", "false")
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "false")


def _enabled():
    return [e.id for e in all_providers() if is_enabled_entry(e)]


def _provider():
    provider = MagicMock()
    provider.list_accounts.return_value = [{"id": "a-1", "name": "n"}]
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = {}
    return provider


def _run(caplog, remaining_ms=None):
    from src.services.sync import sync_accounts_for_all_providers

    with (
        patch("src.services.sync.get_provider", side_effect=lambda name: _provider()) as get_provider,
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}) as accounts,
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.services.sync.apply_aws_available_roles", return_value={}),
        patch("src.core.audit.emit") as emit,
        caplog.at_level(logging.INFO),
    ):
        if remaining_ms is None:
            sync_accounts_for_all_providers()
        else:
            sync_accounts_for_all_providers(remaining_ms=remaining_ms)
    messages = [r.getMessage() for r in caplog.records if r.name == "src.services.sync"]
    return messages, get_provider, accounts, emit


def test_no_clock_runs_every_provider_without_budget_lines(caplog):
    messages, get_provider, _, _ = _run(caplog)
    assert get_provider.call_count == len(_enabled())
    assert not [m for m in messages if m.startswith(("sync.deadline_skipped", "sync.run_slow"))]
    assert [m for m in messages if m.startswith("sync.run_duration duration_ms=")]


def test_each_provider_logs_its_duration(caplog):
    messages, _, _, _ = _run(caplog)
    for p in _enabled():
        assert [m for m in messages if m.startswith(f"sync.provider_duration provider={p} duration_ms=")]


def test_every_provider_under_the_reserve_is_skipped_audited_and_unwritten(caplog):
    messages, get_provider, accounts, emit = _run(caplog, lambda: 59_999)
    assert get_provider.call_count == 0 and accounts.call_count == 0
    for p in _enabled():
        assert f"sync.deadline_skipped provider={p} remaining_ms=59999" in messages
    skipped = [c for c in emit.call_args_list if c.args[0] == "sync.failed"]
    assert {c.kwargs["details"]["stage"] for c in skipped} == {"deadline"}
    assert {c.kwargs["details"]["failed_stages"][0] for c in skipped} == {"deadline"}
    assert len(skipped) == len(_enabled())


def test_exactly_the_reserve_still_runs(caplog):
    messages, get_provider, _, _ = _run(caplog, lambda: 60_000)
    assert get_provider.call_count == len(_enabled())
    assert not [m for m in messages if m.startswith("sync.deadline_skipped")]


def test_clock_dropping_mid_run_skips_only_later_providers(caplog):
    values = iter([200_000, 30_000, 30_000, 30_000, 30_000, 30_000, 30_000, 30_000])
    messages, get_provider, _, _ = _run(caplog, lambda: next(values))
    assert get_provider.call_count == 1
    assert len([m for m in messages if m.startswith("sync.deadline_skipped")]) == len(_enabled()) - 1


def test_run_slow_below_120s_headroom(caplog):
    messages, _, _, _ = _run(caplog, lambda: 119_999)
    slow = [m for m in messages if m.startswith("sync.run_slow duration_ms=")]
    assert slow and slow[0].endswith("remaining_ms=119999")


def test_no_run_slow_at_120s_headroom(caplog):
    messages, _, _, _ = _run(caplog, lambda: 120_000)
    assert not [m for m in messages if m.startswith("sync.run_slow")]


def _handler(event, ctx):
    from src.app_revoke import lambda_handler

    with patch("src.app_revoke.sync_slack_users"), patch("src.app_revoke.sync_accounts_for_all_providers") as sync:
        lambda_handler(event, ctx)
    return sync


def test_handler_passes_the_lambda_clock():
    ctx = SimpleNamespace(get_remaining_time_in_millis=lambda: 1)
    sync = _handler({"action": "sync_accounts"}, ctx)
    assert sync.call_args.kwargs["remaining_ms"] is ctx.get_remaining_time_in_millis


def test_manual_trigger_gets_the_lambda_clock():
    ctx = SimpleNamespace(get_remaining_time_in_millis=lambda: 1)
    sync = _handler({"action": "sync_accounts", "trigger": "manual"}, ctx)
    assert sync.call_args.kwargs["remaining_ms"] is ctx.get_remaining_time_in_millis


def test_handler_without_lambda_clock_passes_none():
    sync = _handler({"action": "sync_accounts"}, {})
    assert sync.call_args.kwargs["remaining_ms"] is None
