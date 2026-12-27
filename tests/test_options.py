import logging
from unittest.mock import MagicMock, patch

import pytest

from src.handlers.options import handle_account_options


def _account(
    account_id="100012345678",
    account_name="Production-Main",
    cloud_provider="tencent",
    available_roles=None,
):
    if available_roles is None:
        available_roles = [
            {"name": "AdminPermissions", "time_limited": False},
        ]
    return {
        "account_id": account_id,
        "account_name": account_name,
        "cloud_provider": cloud_provider,
        "available_roles": available_roles,
    }


def test_handle_account_options_returns_matches():
    ack = MagicMock()
    body = {
        "value": "Prod",
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }
    mock_accounts = [_account()]
    with patch("src.handlers.options.iter_provider_account_matches", return_value=mock_accounts):
        handle_account_options(ack, body)
    options = ack.call_args[1]["options"]
    assert len(options) == 1
    assert options[0]["value"] == "100012345678"
    assert options[0]["text"]["text"] == "Production-Main (100012345678)"


def test_handle_account_options_alicloud_appends_id():
    ack = MagicMock()
    body = {
        "value": "prod",
        "view": {"private_metadata": '{"cloud_provider": "alicloud"}'},
    }
    mock_accounts = [
        _account(
            account_id="1234567890123456",
            account_name="prod-acct",
            cloud_provider="alicloud",
            available_roles=[{"name": "AdminAccess", "time_limited": False}],
        )
    ]
    with patch("src.handlers.options.iter_provider_account_matches", return_value=mock_accounts):
        handle_account_options(ack, body)
    options = ack.call_args[1]["options"]
    assert options[0]["value"] == "1234567890123456"
    assert options[0]["text"]["text"] == "prod-acct (1234567890123456)"


def test_handle_account_options_empty_query():
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }
    mock_accounts = [
        _account(),
        _account(account_id="100087654321", account_name="Dev-Sandbox"),
    ]
    with patch("src.handlers.options.iter_provider_account_matches", return_value=mock_accounts):
        handle_account_options(ack, body)
    assert len(ack.call_args[1]["options"]) == 2


def test_handle_account_options_filters_invalid_catalogs_before_slack_cap():
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }
    invalid_accounts = [
        {
            "account_id": f"secret-invalid-{index}",
            "account_name": f"secret-name-{index}",
            "cloud_provider": "tencent",
        }
        for index in range(100)
    ]
    valid_accounts = [
        _account(account_id="valid-1", account_name="Valid One"),
        _account(account_id="valid-2", account_name="Valid Two"),
    ]

    with patch(
        "src.handlers.options.iter_provider_account_matches",
        return_value=invalid_accounts + valid_accounts,
    ):
        handle_account_options(ack, body)

    assert [option["value"] for option in ack.call_args.kwargs["options"]] == [
        "valid-1",
        "valid-2",
    ]


def test_handle_account_options_filters_empty_malformed_and_duplicate_catalogs():
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": '{"cloud_provider": "alicloud"}'},
    }
    duplicate_roles = [
        {"name": "AdminAccess", "time_limited": False},
        {"name": "AdminAccess", "time_limited": False},
    ]
    accounts = [
        _account(
            account_id="missing",
            cloud_provider="alicloud",
            available_roles=[],
        ),
        _account(
            account_id="malformed",
            cloud_provider="alicloud",
            available_roles=[{"name": "AdminAccess", "time_limited": "false"}],
        ),
        _account(
            account_id="duplicate",
            cloud_provider="alicloud",
            available_roles=duplicate_roles,
        ),
        _account(
            account_id="valid",
            account_name="Valid Alicloud",
            cloud_provider="alicloud",
            available_roles=[{"name": "ReadAccess", "time_limited": False}],
        ),
    ]

    with patch("src.handlers.options.iter_provider_account_matches", return_value=accounts):
        handle_account_options(ack, body)

    assert [option["value"] for option in ack.call_args.kwargs["options"]] == ["valid"]


def test_handle_account_options_logs_only_sanitized_invalid_catalog_diagnostics(caplog):
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }
    secret_id = "account-id-must-not-be-logged"
    secret_name = "account-name-must-not-be-logged"
    invalid_account = {
        "account_id": secret_id,
        "account_name": secret_name,
        "cloud_provider": "tencent",
        "available_roles": [],
    }

    with (
        caplog.at_level(logging.WARNING, logger="src.handlers.options"),
        patch(
            "src.handlers.options.iter_provider_account_matches",
            return_value=[invalid_account],
        ),
    ):
        handle_account_options(ack, body)

    assert "invalid account options" in caplog.text
    assert "missing_roles=1" in caplog.text
    assert secret_id not in caplog.text
    assert secret_name not in caplog.text


def test_handle_account_options_empty_search_skips_poison_display_rows():
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }
    missing_name = _account(account_id="missing-name")
    missing_name.pop("account_name")
    missing_id = _account(account_name="Missing ID")
    missing_id.pop("account_id")
    accounts = [
        missing_name,
        _account(account_id=123, account_name="Numeric ID"),
        missing_id,
        _account(account_id="numeric-name", account_name=123),
        _account(account_id="valid-after-poison", account_name="Valid After Poison"),
    ]

    with patch("src.handlers.options.iter_provider_account_matches", return_value=accounts):
        handle_account_options(ack, body)

    assert [option["value"] for option in ack.call_args.kwargs["options"]] == ["valid-after-poison"]


@pytest.mark.parametrize(
    ("cloud_provider", "account", "reason"),
    [
        ("tencent", _account(account_id=" "), "invalid_account_id"),
        ("tencent", _account(account_id="x" * 76), "account_id_too_long"),
        ("tencent", _account(account_name=" "), "invalid_account_name"),
        ("tencent", _account(account_name="x" * 76), "account_label_too_long"),
        (
            "tencent",
            _account(account_id="1" * 12, account_name="n" * 61),
            "account_label_too_long",
        ),
        (
            "alicloud",
            _account(
                account_id="i" * 40,
                account_name="n" * 40,
                cloud_provider="alicloud",
                available_roles=[{"name": "ReadAccess", "time_limited": False}],
            ),
            "account_label_too_long",
        ),
    ],
)
def test_handle_account_options_enforces_slack_option_display_limits(
    caplog,
    cloud_provider,
    account,
    reason,
):
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": f'{{"cloud_provider": "{cloud_provider}"}}'},
    }

    with (
        caplog.at_level(logging.WARNING, logger="src.handlers.options"),
        patch(
            "src.handlers.options.iter_provider_account_matches",
            return_value=[account],
        ),
    ):
        handle_account_options(ack, body)

    assert ack.call_args.kwargs["options"] == []
    assert f"{reason}=1" in caplog.text


def test_handle_account_options_filters_poison_rows_before_slack_cap():
    ack = MagicMock()
    body = {
        "value": "",
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }
    poison_rows = [_account(account_id=f"poison-{index}", account_name=123) for index in range(100)]
    valid_rows = [_account(account_id=f"valid-{index}", account_name=f"Valid {index}") for index in range(101)]

    with patch(
        "src.handlers.options.iter_provider_account_matches",
        return_value=poison_rows + valid_rows,
    ):
        handle_account_options(ack, body)

    options = ack.call_args.kwargs["options"]
    assert len(options) == 100
    assert [option["value"] for option in options] == [f"valid-{index}" for index in range(100)]


def test_handle_account_options_normalizes_malformed_search_value():
    ack = MagicMock()
    body = {
        "value": 123,
        "view": {"private_metadata": '{"cloud_provider": "tencent"}'},
    }

    with patch(
        "src.handlers.options.iter_provider_account_matches",
        return_value=[_account()],
    ) as get_accounts:
        handle_account_options(ack, body)

    assert get_accounts.call_count == 1
    assert get_accounts.call_args.args[:2] == ("tencent", None)
    assert len(ack.call_args.kwargs["options"]) == 1
