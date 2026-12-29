from unittest.mock import patch

import pytest

from tests.support.azure_roles import ROLES


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on")], indirect=True)
def test_roles_route_clamps_azure(azure_flag_state, make_client):
    config = {
        "azure_dev_role_ids": {"Reader": ROLES["Reader"]},
        "azure_dev_role_limits": {"Reader": {"max_hours": 12}},
    }
    account = {
        "account_id": "sub-a",
        "cloud_provider": "azure-dev",
        "available_roles": [
            {"name": "Reader", "time_limited": True, "duration_hours": 99},
            {"name": "Unknown", "time_limited": True, "duration_hours": 1},
        ],
    }
    with (
        patch("src.core.azure_config.get_config_value", side_effect=config.get),
        patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[account]),
    ):
        client = make_client(email="alice@acme.example")
        items = client.get("/v1/roles?provider=azure-dev").json()["items"]
    assert [(i["name"], i["duration_hours"]) for i in items] == [("Reader", 12)]
