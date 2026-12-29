"""AlicloudProvider.list_accounts must include the Resource Directory management account.

Resource Manager ListAccounts returns MEMBER accounts only, so the management account
is added from GetResourceDirectory.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.services.providers.alicloud import AlicloudProvider
from src.services.providers.errors import ProviderOperationFailed

MASTER_ID = "9000000010067262"
MASTER_LABEL = "Resource Directory Management Account"


def _page(accounts, total):
    body = SimpleNamespace(
        accounts=SimpleNamespace(account=[SimpleNamespace(account_id=a, display_name=n) for a, n in accounts]),
        total_count=total,
    )
    return SimpleNamespace(body=body)


def _rd(master_id=MASTER_ID, name="devops@acme.example"):
    rd = SimpleNamespace(master_account_id=master_id, master_account_name=name)
    return SimpleNamespace(body=SimpleNamespace(resource_directory=rd))


def _list(client):
    provider = AlicloudProvider()
    with patch.object(provider, "_get_rm_client", return_value=client):
        return provider.list_accounts()


def test_management_account_appended_with_fixed_label():
    client = MagicMock()
    client.list_accounts.return_value = _page([("111", "Prod")], 1)
    client.get_resource_directory.return_value = _rd()

    assert _list(client) == [
        {"account_id": "111", "account_name": "Prod"},
        {"account_id": MASTER_ID, "account_name": MASTER_LABEL},
    ]


def test_management_account_already_listed_is_not_duplicated():
    client = MagicMock()
    client.list_accounts.return_value = _page([(MASTER_ID, "Listed Name"), ("111", "Prod")], 2)
    client.get_resource_directory.return_value = _rd()

    result = _list(client)

    assert [a["account_id"] for a in result] == [MASTER_ID, "111"]
    assert result[0]["account_name"] == "Listed Name"


def test_pagination_still_works_with_master_appended_once():
    client = MagicMock()
    client.list_accounts.side_effect = [_page([("1", "A"), ("2", "B")], 3), _page([("3", "C")], 3)]
    client.get_resource_directory.return_value = _rd()

    result = _list(client)

    assert [a["account_id"] for a in result] == ["1", "2", "3", MASTER_ID]
    assert client.get_resource_directory.call_count == 1


def test_get_resource_directory_failure_raises(caplog):
    client = MagicMock()
    client.list_accounts.return_value = _page([("111", "Prod")], 1)
    client.get_resource_directory.side_effect = RuntimeError("throttled")

    with caplog.at_level("ERROR"):
        with pytest.raises(ProviderOperationFailed):
            _list(client)
    assert "throttled" in caplog.text


@pytest.mark.parametrize("missing", [None, "", "   "])
def test_missing_or_blank_master_id_raises(missing):
    client = MagicMock()
    client.list_accounts.return_value = _page([("111", "Prod")], 1)
    client.get_resource_directory.return_value = _rd(master_id=missing)

    with pytest.raises(ProviderOperationFailed):
        _list(client)


def test_missing_resource_directory_body_raises():
    client = MagicMock()
    client.list_accounts.return_value = _page([("111", "Prod")], 1)
    client.get_resource_directory.return_value = SimpleNamespace(body=SimpleNamespace(resource_directory=None))

    with pytest.raises(ProviderOperationFailed):
        _list(client)
