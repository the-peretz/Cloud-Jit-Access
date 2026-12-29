from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.services.providers.alicloud import AlicloudProvider
from src.services.providers.errors import ProviderOperationFailed


class CodedError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@pytest.fixture
def provider():
    return AlicloudProvider()


@pytest.fixture
def sso():
    client = MagicMock()
    with (
        patch.object(AlicloudProvider, "_get_client", return_value=client),
        patch.object(AlicloudProvider, "_get_directory_id", return_value="d-1"),
    ):
        yield client


@pytest.fixture
def rm():
    client = MagicMock()
    with patch.object(AlicloudProvider, "_get_rm_client", return_value=client):
        yield client


def _users(n, truncated=False, token=None):
    users = [SimpleNamespace(email=f"u{i}@x.test", user_name=f"u{i}", user_id=f"id{i}") for i in range(n)]
    return SimpleNamespace(body=SimpleNamespace(users=users, is_truncated=truncated, next_token=token))


def _page(accounts, total):
    body = SimpleNamespace(
        accounts=SimpleNamespace(account=[SimpleNamespace(account_id=a, display_name=n) for a, n in accounts]),
        total_count=total,
    )
    return SimpleNamespace(body=body)


def _rd(master_id="999"):
    rd = SimpleNamespace(master_account_id=master_id)
    return SimpleNamespace(body=SimpleNamespace(resource_directory=rd))


def test_list_users_error_raises_with_code(sso, provider):
    sso.list_users.side_effect = CodedError("Throttling.User")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert (ei.value.provider, ei.value.operation) == ("alicloud", "list_users")
    assert ei.value.error_class == "CodedError"
    assert ei.value.error_code == "Throttling.User"


def test_list_users_error_without_code_has_none(sso, provider):
    sso.list_users.side_effect = RuntimeError("nope")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert ei.value.error_code is None


def test_list_users_page_cap_raises(sso, provider):
    sso.list_users.side_effect = lambda req: _users(0, truncated=True, token=f"t{sso.list_users.call_count}")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert ei.value.error_code == "pagination_limit"
    assert sso.list_users.call_count == 200


def test_list_users_complete_multi_page(sso, provider):
    sso.list_users.side_effect = [_users(2, True, "t"), _users(1)]
    assert len(provider.list_users()) == 3


def test_list_accounts_error_raises_with_code(rm, provider):
    rm.list_accounts.side_effect = CodedError("Throttling")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.provider, ei.value.operation, ei.value.error_code) == ("alicloud", "list_accounts", "Throttling")


def test_list_accounts_empty_page_before_total_raises_short_page(rm, provider):
    rm.list_accounts.side_effect = [_page([("1", "A")], 3), _page([], 3)]
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("ShortPage", "short_page")
    rm.get_resource_directory.assert_not_called()


def test_list_accounts_no_member_accounts_raises(rm, provider):
    rm.list_accounts.return_value = _page([], 0)
    rm.get_resource_directory.return_value = _rd()
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("EmptyMemberList", "empty_member_list")
    rm.get_resource_directory.assert_not_called()


@pytest.mark.parametrize("total", [None, True, "3"])
def test_list_accounts_bad_total_raises(rm, provider, total):
    rm.list_accounts.return_value = _page([("1", "A")], total)
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("MalformedResponse", "malformed_response")


def test_list_accounts_page_cap_raises(rm, provider):
    rm.list_accounts.return_value = _page([("1", "A")], 10_000)
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert ei.value.error_code == "pagination_limit"
    assert rm.list_accounts.call_count == 200


@pytest.mark.parametrize("second_total", [3, 10])
def test_list_accounts_total_changing_mid_walk_raises(rm, provider, second_total):
    rm.list_accounts.side_effect = [_page([("1", "A"), ("2", "B")], 5), _page([("3", "C")], second_total)]
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("ListingChanged", "listing_changed")


def test_list_accounts_more_rows_than_total_raises(rm, provider):
    rm.list_accounts.return_value = _page([("1", "A"), ("2", "B"), ("3", "C")], 2)
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert ei.value.error_code == "listing_changed"


def test_get_resource_directory_failure_raises_runtime_error_class(rm, provider):
    rm.list_accounts.return_value = _page([("1", "A")], 1)
    rm.get_resource_directory.side_effect = RuntimeError("x")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert ei.value.error_class == "RuntimeError"


def test_missing_master_raises_management_account_code(rm, provider):
    rm.list_accounts.return_value = _page([("1", "A")], 1)
    rm.get_resource_directory.return_value = _rd(master_id="")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("MissingManagementAccount", "missing_management_account")


def _raises_code(provider, code):
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert (ei.value.provider, ei.value.operation) == ("alicloud", "list_users")
    assert ei.value.error_code == code


def test_list_users_missing_truncated_flag_raises(sso, provider):
    page = _users(2)
    del page.body.is_truncated
    sso.list_users.return_value = page
    _raises_code(provider, "malformed_response")


def test_list_users_none_truncated_flag_raises(sso, provider):
    sso.list_users.return_value = _users(2, truncated=None)
    _raises_code(provider, "malformed_response")


@pytest.mark.parametrize("token", [None, ""])
def test_list_users_truncated_without_next_token_raises(sso, provider, token):
    sso.list_users.return_value = _users(2, truncated=True, token=token)
    _raises_code(provider, "malformed_response")


def test_list_users_repeated_next_token_raises(sso, provider):
    sso.list_users.side_effect = [_users(1, True, "t"), _users(1, True, "t")]
    _raises_code(provider, "repeated_token")


def test_list_users_false_with_token_ends_walk(sso, provider):
    sso.list_users.return_value = _users(2, truncated=False, token="stale")
    assert len(provider.list_users()) == 2
