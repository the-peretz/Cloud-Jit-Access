from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.services.providers.errors import ProviderOperationFailed
from src.services.providers.tencent import TencentProvider


@pytest.fixture
def client():
    client = MagicMock()
    with (
        patch("src.services.providers.tencent._get_ssm_secret", return_value="zone"),
        patch.object(TencentProvider, "_get_org_client", return_value=client),
    ):
        yield client


@pytest.fixture
def provider():
    return TencentProvider()


def _member(n):
    return SimpleNamespace(MemberUin=1000 + n, Name=f"acct-{n}")


def _page(items, total):
    return SimpleNamespace(Items=[_member(i) for i in range(items)], Total=total)


def test_list_users_sdk_error_raises_with_code(client, provider):
    client.ListUsers.side_effect = TencentCloudSDKException("InternalError", "boom")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert (ei.value.provider, ei.value.operation) == ("tencent", "list_users")
    assert ei.value.error_class == "TencentCloudSDKException"
    assert ei.value.error_code == "InternalError"


def test_list_users_credential_failure_surfaces_sdk_code(client, provider):
    client.ListUsers.side_effect = TencentCloudSDKException("AuthFailure.SecretIdNotFound", "x")
    with patch("src.services.providers.tencent.invalidate_ssm_secrets", return_value=False):
        with pytest.raises(ProviderOperationFailed) as ei:
            provider.list_users()
    assert ei.value.error_code == "AuthFailure.SecretIdNotFound"


def test_list_users_non_sdk_error_raises(client, provider):
    client.ListUsers.side_effect = RuntimeError("nope")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert ei.value.error_class == "RuntimeError"
    assert ei.value.error_code is None


def test_list_users_page_cap_raises(client, provider):
    client.ListUsers.return_value = SimpleNamespace(Users=[], NextToken="same")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_users()
    assert ei.value.error_code == "pagination_limit"
    assert client.ListUsers.call_count == 200


def test_list_accounts_sdk_error_raises_with_code(client, provider):
    client.DescribeOrganizationMembers.side_effect = TencentCloudSDKException("InternalError", "boom")
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.provider, ei.value.operation) == ("tencent", "list_accounts")
    assert ei.value.error_code == "InternalError"


def test_list_accounts_empty_page_before_total_raises_short_page(client, provider):
    client.DescribeOrganizationMembers.side_effect = [_page(2, 5), _page(0, 5)]
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("ShortPage", "short_page")
    assert client.DescribeOrganizationMembers.call_count == 2


def test_list_accounts_empty_org_returns_empty_list(client, provider):
    client.DescribeOrganizationMembers.return_value = _page(0, 0)
    assert provider.list_accounts() == []


@pytest.mark.parametrize("total", [None, True, "3"])
def test_list_accounts_missing_or_malformed_total_raises(client, provider, total):
    client.DescribeOrganizationMembers.return_value = SimpleNamespace(Items=[_member(0)], Total=total)
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("MalformedResponse", "malformed_response")


def test_list_accounts_page_cap_raises(client, provider):
    client.DescribeOrganizationMembers.return_value = _page(1, 10**6)
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert ei.value.error_code == "pagination_limit"
    assert client.DescribeOrganizationMembers.call_count == 200


def test_list_accounts_complete_multi_page(client, provider):
    client.DescribeOrganizationMembers.side_effect = [_page(2, 3), _page(1, 3)]
    assert len(provider.list_accounts()) == 3


@pytest.mark.parametrize("second_total", [3, 10])
def test_list_accounts_total_changing_mid_walk_raises(client, provider, second_total):
    client.DescribeOrganizationMembers.side_effect = [_page(2, 5), _page(1, second_total)]
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert (ei.value.error_class, ei.value.error_code) == ("ListingChanged", "listing_changed")


def test_list_accounts_walk_ending_with_fewer_rows_than_total_raises(client, provider):
    client.DescribeOrganizationMembers.side_effect = [_page(2, 5), _page(0, 5)]
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert ei.value.error_code == "short_page"


def test_list_accounts_more_rows_than_total_raises(client, provider):
    client.DescribeOrganizationMembers.return_value = _page(3, 2)
    with pytest.raises(ProviderOperationFailed) as ei:
        provider.list_accounts()
    assert ei.value.error_code == "listing_changed"
