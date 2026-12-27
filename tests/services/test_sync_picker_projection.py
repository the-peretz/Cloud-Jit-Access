import logging
from unittest.mock import MagicMock, patch

import pytest

from src.services.dynamo import AccountIdCollision


@pytest.fixture(autouse=True)
def _no_pool_and_no_excluded_prefix_config():
    """Sync now reads the sandbox pool key, the excluded-prefix list and the account rows; keep these tests off DynamoDB."""
    with (
        patch("src.services.sync.get_config_value", return_value=None),
        patch("src.services.sync.get_accounts_by_provider", return_value=[]),
    ):
        yield


COUNTS = {"added": 0, "updated": 0, "deleted": 0}
USERS = {"upserted": 0, "deleted": 0}


def _provider(account_ids=()):
    provider = MagicMock()
    provider.list_accounts.return_value = [{"account_id": a} for a in account_ids]
    provider.list_users.return_value = []
    provider.list_permission_sets.return_value = {}
    return provider


@pytest.fixture
def set_flag(monkeypatch):
    def set_value(value: bool):
        monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION", "true" if value else "false")

    return set_value


def _run(providers, *, sync_accounts_error=None, sync_users_error=None, disabled=(), publish_error=None):
    """Run the real per-provider sync loop with the store, audit and publisher seams mocked."""
    from src.services.sync import sync_accounts_for_all_providers

    with (
        patch("src.services.sync.get_provider", side_effect=providers.__getitem__),
        patch("src.services.sync.sync_accounts", side_effect=sync_accounts_error, return_value=COUNTS),
        patch("src.services.sync.sync_users", side_effect=sync_users_error, return_value=USERS),
        patch("src.services.sync.apply_aws_available_roles", return_value={"updated": 0}),
        patch(
            "src.services.sync.is_enabled_entry",
            side_effect=lambda entry: entry.id in providers and entry.id not in disabled,
        ),
        patch("src.services.sync.publish_picker_projection", side_effect=publish_error) as publish,
        patch("src.services.sync.note_publication_skipped") as skipped,
        patch("src.core.audit.emit") as emit,
    ):
        sync_accounts_for_all_providers()
    return {"publish": publish, "skipped": skipped, "emit": emit}


def test_flag_off_never_calls_the_publisher_and_logs_nothing_new(set_flag, caplog):
    set_flag(False)
    providers = {"tencent": _provider(["1", "2"]), "aws": _provider(["3"])}
    with caplog.at_level(logging.INFO):
        mocks = _run(providers)
    mocks["publish"].assert_not_called()
    mocks["skipped"].assert_not_called()
    assert "picker_projection" not in caplog.text


def test_flag_on_publishes_the_reconciled_ids(set_flag):
    set_flag(True)
    mocks = _run({"tencent": _provider(["1", "2"])})
    mocks["publish"].assert_called_once_with("tencent", ["1", "2"])
    mocks["skipped"].assert_not_called()


def test_empty_fetch_is_skipped_empty(set_flag):
    set_flag(True)
    mocks = _run({"tencent": _provider([])})
    mocks["skipped"].assert_called_once_with("tencent", "empty")
    mocks["publish"].assert_not_called()


def test_sync_accounts_raising_is_skipped_stage_failed(set_flag):
    set_flag(True)
    mocks = _run({"tencent": _provider(["1"])}, sync_accounts_error=RuntimeError("boom"))
    mocks["skipped"].assert_called_once_with("tencent", "stage_failed")
    mocks["publish"].assert_not_called()


def test_list_accounts_raising_is_skipped_stage_failed(set_flag):
    set_flag(True)
    provider = _provider(["1"])
    provider.list_accounts.side_effect = RuntimeError("fetch failed")
    mocks = _run({"tencent": provider})
    mocks["skipped"].assert_called_once_with("tencent", "stage_failed")
    mocks["publish"].assert_not_called()


def test_account_id_collision_is_skipped_stage_failed(set_flag):
    set_flag(True)
    collision = AccountIdCollision("tencent", (("1", "a"),))
    mocks = _run({"tencent": _provider(["1"])}, sync_accounts_error=collision)
    mocks["skipped"].assert_called_once_with("tencent", "stage_failed")
    mocks["publish"].assert_not_called()


def test_permission_set_stage_raising_is_skipped_for_aws_only(set_flag):
    set_flag(True)
    aws = _provider(["1"])
    aws.list_permission_sets.side_effect = RuntimeError("sso down")
    tencent = _provider(["2"])
    tencent.list_permission_sets.side_effect = RuntimeError("must never be reached for tencent")
    mocks = _run({"aws": aws, "tencent": tencent})
    mocks["skipped"].assert_called_once_with("aws", "stage_failed")
    mocks["publish"].assert_called_once_with("tencent", ["2"])


def test_empty_permission_sets_still_publishes(set_flag):
    set_flag(True)
    mocks = _run({"aws": _provider(["1", "2"])})
    mocks["publish"].assert_called_once_with("aws", ["1", "2"])
    mocks["skipped"].assert_not_called()


def test_user_sync_failure_does_not_block(set_flag):
    set_flag(True)
    mocks = _run({"tencent": _provider(["1"])}, sync_users_error=RuntimeError("users down"))
    mocks["publish"].assert_called_once_with("tencent", ["1"])
    mocks["skipped"].assert_not_called()


def test_a_disabled_provider_is_neither_published_nor_noted(set_flag):
    set_flag(True)
    providers = {"tencent": _provider([]), "aws": _provider(["1"])}
    mocks = _run(providers, disabled=("tencent",))
    mocks["publish"].assert_called_once_with("aws", ["1"])
    mocks["skipped"].assert_not_called()


def test_publisher_raising_does_not_change_the_audit_events(set_flag, caplog):
    providers = {"tencent": _provider(["1"]), "aws": _provider(["2"])}

    set_flag(False)
    off = _run(providers)

    set_flag(True)
    with caplog.at_level(logging.ERROR):
        on = _run(
            {"tencent": _provider(["1"]), "aws": _provider(["2"])},
            publish_error=RuntimeError("account 555555555555 leaked"),
        )
    assert on["emit"].call_args_list == off["emit"].call_args_list
    assert [call.args[0] for call in on["emit"].call_args_list] == ["sync.completed", "sync.completed"]
    assert "RuntimeError" in caplog.text
    assert "555555555555" not in caplog.text
