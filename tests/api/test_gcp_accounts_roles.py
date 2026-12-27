"""Google Cloud's duration ceiling is enforced on the console summary and on the validated catalog."""

from unittest.mock import patch

import pytest

from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

IDS = {"Writer": "roles/writer", "Admin": "roles/admin", "Owner": "roles/owner", "Bare": "roles/x"}
LIMITS = {
    "Writer": {"max_hours": 9, "elevated": False},
    "Admin": {"max_hours": 4, "elevated": True},
    "Owner": {"max_hours": 4, "elevated": True},
}


@pytest.fixture(autouse=True)
def gcp_config():
    values = {"gcp_role_ids": IDS, "gcp_role_limits": LIMITS}
    with patch("src.core.gcp_config.get_config_value", side_effect=lambda k, **_: values.get(k)):
        yield


def _account(*roles):
    return {"account_id": "proj-a", "cloud_provider": "gcp", "available_roles": list(roles)}


def _role(name, hours=99, time_limited=True):
    return {"name": name, "time_limited": time_limited, "duration_hours": hours}


def test_a_hand_edited_row_cannot_exceed_max_hours():
    roles = validate_account_role_catalog(_account(_role("Admin", 99)), "gcp")
    assert roles[0]["duration_hours"] == 4


def test_a_shorter_row_keeps_its_duration():
    assert validate_account_role_catalog(_account(_role("Writer", 2)), "gcp")[0]["duration_hours"] == 2


def test_a_permanent_gcp_role_is_refused():
    with pytest.raises(RoleCatalogValidationError):
        validate_account_role_catalog(
            _account(_role("Writer", time_limited=False)), "gcp", refuse_permanent_roles=False
        )


def test_legacy_and_unlisted_roles_are_dropped():
    roles = validate_account_role_catalog(_account(_role("Owner", 2), _role("Bare", 2), _role("Writer", 2)), "gcp")
    assert [r["name"] for r in roles] == ["Writer"]


@patch("src.api.routers.accounts.get_accounts_by_provider")
@pytest.mark.parametrize("gcp_flag_state", ["on"], indirect=True)
def test_accounts_router_clamps_gcp_duration(mock_get, gcp_flag_state, make_client):
    mock_get.return_value = [
        {"account_id": "proj-a", "cloud_provider": "gcp", "available_roles": [_role("Admin", 99), _role("Owner", 1)]}
    ]
    client = make_client(email="alice@acme.example")
    items = client.get("/v1/roles?provider=gcp").json()["items"]
    assert [(i["name"], i["duration_hours"]) for i in items] == [("Admin", 4)]
