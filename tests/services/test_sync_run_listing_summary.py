"""One sync.run_listing_failed line per run, only when an account or user listing stage failed."""

import logging
from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_registry import all_providers, is_enabled_entry

TOKEN = "sync.run_listing_failed"


@pytest.fixture(autouse=True)
def _shared_providers_only(monkeypatch):
    monkeypatch.setenv("FLAG_PROVIDER_GCP", "false")
    monkeypatch.setenv("FLAG_PROVIDER_OCI", "false")
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "false")


def _enabled():
    return [e.id for e in all_providers() if is_enabled_entry(e)]


def _run(caplog, failing_accounts=(), failing_users=(), remaining_ms=None, users_write_fails=()):
    from src.services.sync import sync_accounts_for_all_providers

    def make(name):
        p = MagicMock()
        if name in failing_accounts:
            p.list_accounts.side_effect = RuntimeError("boom")
        else:
            p.list_accounts.return_value = [{"id": "a-1", "name": "n"}]
        if name in failing_users:
            p.list_users.side_effect = RuntimeError("boom")
        else:
            p.list_users.return_value = []
        p.list_permission_sets.return_value = {}
        return p

    with (
        patch("src.services.sync.get_provider", side_effect=make),
        patch("src.services.sync.sync_accounts", return_value={"added": 0, "updated": 0, "deleted": 0}),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.services.sync.apply_aws_available_roles", return_value={}),
        patch("src.core.audit.emit"),
        caplog.at_level(logging.INFO),
    ):
        if remaining_ms is None:
            sync_accounts_for_all_providers()
        else:
            sync_accounts_for_all_providers(remaining_ms=remaining_ms)
    return [
        r.getMessage() for r in caplog.records if r.name == "src.services.sync" and r.getMessage().startswith(TOKEN)
    ]


def test_all_listings_ok_emits_no_summary(caplog):
    assert _run(caplog) == []


def test_one_failed_account_listing_emits_exactly_one_line(caplog):
    assert _run(caplog, failing_accounts={_enabled()[0]}) == [f"{TOKEN} providers=1"]


def test_user_listing_failure_counts(caplog):
    assert _run(caplog, failing_users={_enabled()[0]}) == [f"{TOKEN} providers=1"]


def test_two_failed_providers_still_emit_one_line_with_the_count(caplog):
    names = _enabled()
    assert _run(caplog, failing_accounts={names[0]}, failing_users={names[1]}) == [f"{TOKEN} providers=2"]


def test_both_stages_failing_on_one_provider_count_once(caplog):
    n = _enabled()[0]
    assert _run(caplog, failing_accounts={n}, failing_users={n}) == [f"{TOKEN} providers=1"]


def test_deadline_skip_does_not_emit_the_summary(caplog):
    assert _run(caplog, remaining_ms=lambda: 1_000) == []
