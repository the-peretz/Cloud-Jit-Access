from unittest.mock import patch

import pytest


def _row(account_id, hours):
    return {
        "account_id": account_id,
        "cloud_provider": "oci",
        "available_roles": [{"name": "Admin", "time_limited": True, "duration_hours": hours}],
    }


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
@patch("src.api.routers.accounts.get_accounts_by_provider")
def test_accounts_router_clamps_oci_duration(mock_get, oci_flag_state, make_client):
    mock_get.return_value = [_row("TEST", 20), _row("DEFAULT", 20)]
    client = make_client(email="alice@acme.example")

    items = client.get("/v1/roles?provider=oci").json()["items"]
    assert [(i["name"], i["duration_hours"]) for i in items] == [("Admin", 12)]


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("account,expected", [("TEST", 12), ("DEFAULT", 12), (None, 12)])
@patch("src.api.routers.accounts.requestable_permissions", return_value=["Admin"])
@patch("src.api.routers.accounts.get_accounts_by_provider")
def test_account_scoped_roles_use_the_flat_ceiling(mock_get, _perms, account, expected, oci_flag_state, make_client):
    mock_get.return_value = [_row("TEST", 20), _row("DEFAULT", 20)]
    client = make_client(email="alice@acme.example")

    url = "/v1/roles?provider=oci" + (f"&account={account}" if account else "")
    items = client.get(url).json()["items"]
    assert [(i["name"], i["duration_hours"]) for i in items] == [("Admin", expected)]
