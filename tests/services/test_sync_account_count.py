import logging
from unittest.mock import MagicMock, patch

import pytest

from src.services.providers.errors import ProviderOperationFailed

PROVIDERS = ("tencent", "alicloud", "aws", "aws-gov")


@pytest.fixture(autouse=True)
def _gov_on_oci_off(monkeypatch):
    """Real flag state: aws-gov syncs (PROVIDERS lists it), oci is dark so it never enters the loop."""
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setenv("FLAG_PROVIDER_OCI", "false")
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "false")


def _provider(accounts):
    provider = MagicMock()
    provider.list_accounts.return_value = accounts
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = {}
    return provider


def _accounts(n, prefix="acct"):
    return [{"id": f"{prefix}-{i:04d}", "name": f"Secret Name {i}"} for i in range(n)]


def _run_sync(providers, caplog, sync_accounts_side_effect=None):
    from src.services.sync import sync_accounts_for_all_providers

    with (
        patch("src.services.sync.get_provider", side_effect=lambda name: providers.get(name, _provider([]))),
        patch(
            "src.services.sync.sync_accounts",
            side_effect=sync_accounts_side_effect,
            return_value={"added": 0, "updated": 0, "deleted": 0},
        ),
        patch("src.services.sync.sync_users", return_value={"upserted": 0, "deleted": 0}),
        patch("src.services.sync.sync_aws_permission_sets", return_value={}),
        patch("src.services.sync.apply_aws_available_roles", return_value={}),
        patch("src.core.audit.emit"),
        caplog.at_level(logging.INFO),
    ):
        sync_accounts_for_all_providers()
    return [r.getMessage() for r in caplog.records if r.name == "src.services.sync"]


def _count_lines(messages, provider):
    return [m for m in messages if m.startswith("sync.account_count") and f"provider={provider} " in m]


def test_299_accounts_logs_count_without_warning(caplog):
    providers = {"tencent": _provider(_accounts(299))}
    messages = _run_sync(providers, caplog)
    assert "sync.account_count provider=tencent rows=299" in messages
    assert not [m for m in messages if m.startswith("sync.account_count_high")]


def test_300_accounts_with_the_projection_off_logs_the_high_warning(caplog):
    providers = {"tencent": _provider(_accounts(300))}
    messages = _run_sync(providers, caplog)
    assert "sync.account_count provider=tencent rows=300" in messages
    assert "sync.account_count_high provider=tencent rows=300 limit=300" in messages


def test_any_provider_can_trigger_the_warning(caplog):
    providers = {name: _provider(_accounts(3)) for name in PROVIDERS}
    providers["aws-gov"] = _provider(_accounts(301))
    messages = _run_sync(providers, caplog)
    assert "sync.account_count_high provider=aws-gov rows=301 limit=300" in messages
    for name in ("tencent", "alicloud", "aws"):
        assert "sync.account_count provider=%s rows=3" % name in messages
        assert not [m for m in messages if m.startswith("sync.account_count_high provider=%s " % name)]


def test_list_accounts_failure_logs_no_count(caplog):
    providers = {name: _provider(_accounts(5)) for name in PROVIDERS}
    providers["aws-gov"].list_accounts.side_effect = ProviderOperationFailed(
        "aws-gov", "list_accounts", "ClientError", "AccessDeniedException"
    )
    messages = _run_sync(providers, caplog)
    assert _count_lines(messages, "aws-gov") == []
    assert _count_lines(messages, "tencent")


def test_sync_accounts_failure_after_a_fetch_logs_no_count(caplog):
    providers = {name: _provider(_accounts(5)) for name in PROVIDERS}

    def sync_accounts(provider_name, accounts):
        if provider_name == "aws-gov":
            raise RuntimeError("sync blew up")
        return {"added": 0, "updated": 0, "deleted": 0}

    messages = _run_sync(providers, caplog, sync_accounts_side_effect=sync_accounts)
    assert _count_lines(messages, "aws-gov") == []
    assert _count_lines(messages, "tencent")


def test_empty_fetch_logs_no_count(caplog):
    providers = {"tencent": _provider([])}
    messages = _run_sync(providers, caplog)
    assert _count_lines(messages, "tencent") == []


def test_count_lines_contain_no_account_ids_or_names(caplog):
    providers = {"tencent": _provider(_accounts(300, prefix="secretacct"))}
    messages = _run_sync(providers, caplog)
    count_lines = [m for m in messages if m.startswith("sync.account_count")]
    assert len(count_lines) == 2
    for line in count_lines:
        assert "secretacct" not in line
        assert "Secret" not in line


def test_300_accounts_with_the_projection_on_logs_no_high_warning(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "true")
    with patch("src.services.sync._publish_picker_projection"):
        messages = _run_sync({"aws": _provider(_accounts(300))}, caplog)
    assert "sync.account_count provider=aws rows=300" in messages
    assert not [m for m in messages if m.startswith("sync.account_count_high")]


def test_300_accounts_with_the_projection_killed_logs_the_high_warning(caplog, monkeypatch):
    from src.core import flags

    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == "slack.account_search_projection")
    messages = _run_sync({"aws": _provider(_accounts(300))}, caplog)
    assert "sync.account_count_high provider=aws rows=300 limit=300" in messages
