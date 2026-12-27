from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.services.providers.alicloud import _ROLE_CATALOG_MAX_PAGES, AlicloudProvider
from src.services.providers.errors import ProviderOperationFailed
from src.services.providers.tencent import _ROLE_CATALOG_MAX_PAGES as TENCENT_MAX_PAGES
from src.services.providers.tencent import TencentProvider


def _tencent_page(items, next_token=""):
    return SimpleNamespace(
        RoleConfigurations=[
            SimpleNamespace(RoleConfigurationName=name, RoleConfigurationId=config_id) for name, config_id in items
        ],
        NextToken=next_token,
    )


def _alicloud_page(items, next_token=None, is_truncated=None):
    return SimpleNamespace(
        body=SimpleNamespace(
            access_configurations=[
                SimpleNamespace(access_configuration_name=name, access_configuration_id=config_id)
                for name, config_id in items
            ],
            next_token=next_token,
            is_truncated=bool(next_token) if is_truncated is None else is_truncated,
        )
    )


class AlicloudError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _tencent_provider(monkeypatch, client):
    provider = TencentProvider()
    monkeypatch.setattr(provider, "_get_org_client", lambda: client)
    monkeypatch.setattr(provider, "_get_zone_id", lambda: "zone-1")
    return provider


def _alicloud_provider(monkeypatch, client):
    provider = AlicloudProvider()
    monkeypatch.setattr(provider, "_get_client", lambda: client)
    monkeypatch.setattr(provider, "_get_directory_id", lambda: "directory-1")
    return provider


def test_tencent_returns_name_to_id_map(monkeypatch):
    client = MagicMock()
    client.ListRoleConfigurations.return_value = _tencent_page(
        [("ReadOnly", "rc-eojbmpl58u2g"), ("Billing", "rc-evfsrphmld6b"), ("AdminPermissions", "rc-vhgh1dcm7ggx")]
    )
    provider = _tencent_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {
        "ReadOnly": "rc-eojbmpl58u2g",
        "Billing": "rc-evfsrphmld6b",
        "AdminPermissions": "rc-vhgh1dcm7ggx",
    }


def test_tencent_paginates_until_falsy_token(monkeypatch):
    client = MagicMock()
    client.ListRoleConfigurations.side_effect = [
        _tencent_page([("ReadOnly", "rc-1")], next_token="t2"),
        _tencent_page([("Billing", "rc-2")], next_token=""),
    ]
    provider = _tencent_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {"ReadOnly": "rc-1", "Billing": "rc-2"}
    assert client.ListRoleConfigurations.call_count == 2
    first_req, second_req = (c.args[0] for c in client.ListRoleConfigurations.call_args_list)
    assert first_req.ZoneId == "zone-1"
    assert first_req.MaxResults == 50
    assert second_req.NextToken == "t2"
    assert second_req.ZoneId == "zone-1"


def test_tencent_empty_cloud_list_returns_empty_dict(monkeypatch):
    client = MagicMock()
    client.ListRoleConfigurations.return_value = _tencent_page([], next_token="")
    provider = _tencent_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {}


def test_tencent_sdk_error_raises_provider_operation_failed(monkeypatch):
    client = MagicMock()
    client.ListRoleConfigurations.side_effect = TencentCloudSDKException(code="AuthFailure.UnauthorizedOperation")
    provider = _tencent_provider(monkeypatch, client)

    with pytest.raises(ProviderOperationFailed) as exc_info:
        provider.list_role_catalog()
    assert exc_info.value.provider == "tencent"
    assert exc_info.value.operation == "list_role_catalog"
    assert exc_info.value.error_class == "TencentCloudSDKException"
    assert exc_info.value.error_code == "AuthFailure.UnauthorizedOperation"


def test_tencent_non_sdk_error_raises_with_null_code(monkeypatch):
    client = MagicMock()
    client.ListRoleConfigurations.side_effect = ConnectionError("network down")
    provider = _tencent_provider(monkeypatch, client)

    with pytest.raises(ProviderOperationFailed) as exc_info:
        provider.list_role_catalog()
    assert exc_info.value.error_class == "ConnectionError"
    assert exc_info.value.error_code is None


def test_alicloud_returns_name_to_id_map(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.return_value = _alicloud_page(
        [
            ("AdminAccess", "ac-example0000000000000"),
            ("BillingAdmin", "ac-example1111111111111"),
            ("ReadAccess", "ac-example2222222222222"),
        ]
    )
    provider = _alicloud_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {
        "AdminAccess": "ac-example0000000000000",
        "BillingAdmin": "ac-example1111111111111",
        "ReadAccess": "ac-example2222222222222",
    }


def test_alicloud_paginates_until_falsy_token(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.side_effect = [
        _alicloud_page([("AdminAccess", "ac-1")], next_token="n2"),
        _alicloud_page([("ReadAccess", "ac-2")], next_token=None),
    ]
    provider = _alicloud_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {"AdminAccess": "ac-1", "ReadAccess": "ac-2"}
    assert client.list_access_configurations.call_count == 2
    first_req, second_req = (c.args[0] for c in client.list_access_configurations.call_args_list)
    assert first_req.directory_id == "directory-1"
    assert first_req.max_results == 100
    assert second_req.next_token == "n2"
    assert second_req.directory_id == "directory-1"


def test_alicloud_empty_cloud_list_returns_empty_dict(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.return_value = _alicloud_page([], next_token=None)
    provider = _alicloud_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {}


def test_alicloud_sdk_error_raises_provider_operation_failed(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.side_effect = AlicloudError("Forbidden")
    provider = _alicloud_provider(monkeypatch, client)

    with pytest.raises(ProviderOperationFailed) as exc_info:
        provider.list_role_catalog()
    assert exc_info.value.provider == "alicloud"
    assert exc_info.value.operation == "list_role_catalog"
    assert exc_info.value.error_class == "AlicloudError"
    assert exc_info.value.error_code == "Forbidden"


def test_alicloud_error_without_code_raises_with_null_code(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.side_effect = RuntimeError("boom")
    provider = _alicloud_provider(monkeypatch, client)

    with pytest.raises(ProviderOperationFailed) as exc_info:
        provider.list_role_catalog()
    assert exc_info.value.error_class == "RuntimeError"
    assert exc_info.value.error_code is None


def test_alicloud_stops_when_not_truncated_even_with_a_token(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.return_value = _alicloud_page(
        [("AdminAccess", "ac-1")], next_token="stale-token", is_truncated=False
    )
    provider = _alicloud_provider(monkeypatch, client)

    assert provider.list_role_catalog() == {"AdminAccess": "ac-1"}
    assert client.list_access_configurations.call_count == 1


def test_alicloud_raises_at_page_cap_when_token_never_ends(monkeypatch):
    client = MagicMock()
    client.list_access_configurations.return_value = _alicloud_page(
        [("AdminAccess", "ac-1")], next_token="forever", is_truncated=True
    )
    provider = _alicloud_provider(monkeypatch, client)

    with pytest.raises(ProviderOperationFailed) as exc_info:
        provider.list_role_catalog()
    assert exc_info.value.provider == "alicloud"
    assert exc_info.value.operation == "list_role_catalog"
    assert exc_info.value.error_class == "PaginationLimit"
    assert exc_info.value.error_code == "pagination_limit"
    assert client.list_access_configurations.call_count == _ROLE_CATALOG_MAX_PAGES


def test_tencent_raises_at_page_cap_when_token_never_ends(monkeypatch):
    client = MagicMock()
    client.ListRoleConfigurations.return_value = _tencent_page([("ReadOnly", "rc-1")], next_token="forever")
    provider = _tencent_provider(monkeypatch, client)

    with pytest.raises(ProviderOperationFailed) as exc_info:
        provider.list_role_catalog()
    assert exc_info.value.provider == "tencent"
    assert exc_info.value.operation == "list_role_catalog"
    assert exc_info.value.error_class == "PaginationLimit"
    assert exc_info.value.error_code == "pagination_limit"
    assert client.ListRoleConfigurations.call_count == TENCENT_MAX_PAGES
