"""A SCIM-deleted user leaves a tombstone: gone for SCIM, still 'inactive' for API-key mint."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api.scim import store
from src.security import api_key_authority
from src.security.directory_ingress import create_scim_app
from tests.api.scim.test_users_contract import AUTH, JUMPCLOUD_CREATE_USER, SCIM_RECORD

EMAIL = "dana@acme.example"


@pytest.fixture
def client(scim_tables):
    with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
        yield TestClient(create_scim_app())


@pytest.fixture(autouse=True)
def _quiet():
    with (
        patch("src.api.scim.routers.users.emit"),
        patch("src.api.scim.routers.users.enqueue_scim_deprovision"),
    ):
        yield


def _create(client):
    return client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]


def test_delete_leaves_a_tombstone_that_mint_reads_as_inactive(client):
    scim_id = _create(client)
    assert api_key_authority._scim_refuses(EMAIL) is False  # present and active
    assert client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH).status_code == 204
    assert store.get_user_by_email(EMAIL) is None
    assert api_key_authority._scim_refuses(EMAIL) is True
    assert api_key_authority._scim_refuses("Dana@Acme.example ") is True


def test_an_unknown_email_is_still_absent_and_allowed(client):
    assert api_key_authority._scim_refuses("never@acme.example") is False


def test_a_recreated_user_is_present_and_active_again(client):
    scim_id = _create(client)
    client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
    _create(client)
    assert api_key_authority._scim_refuses(EMAIL) is False


def test_scim_still_sees_a_deleted_user_exactly_as_before(client):
    scim_id = _create(client)
    client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
    assert client.get(f"/scim/v2/Users/{scim_id}", headers=AUTH).status_code == 404
    listing = client.get("/scim/v2/Users", headers=AUTH).json()
    assert listing["totalResults"] == 0 and listing["Resources"] == []
    filtered = client.get(f'/scim/v2/Users?filter=userName eq "{EMAIL}"', headers=AUTH).json()
    assert filtered["totalResults"] == 0


def test_a_tombstone_is_not_addressable_as_a_user(client, scim_tables):
    scim_id = _create(client)
    client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
    import boto3

    ids = [
        i["scim_id"]
        for i in boto3.resource("dynamodb", region_name="us-east-1").Table("CloudAccess-ScimUsers").scan()["Items"]
    ]
    assert len(ids) == 1 and ids[0].startswith("tombstone#")
    assert client.get(f"/scim/v2/Users/{ids[0]}", headers=AUTH).status_code == 404
    assert client.delete(f"/scim/v2/Users/{ids[0]}", headers=AUTH).status_code == 404


def test_a_failed_tombstone_write_never_fails_the_delete(client, caplog):
    scim_id = _create(client)
    with patch("src.api.scim.routers.users.store.write_user_tombstone", side_effect=RuntimeError("ddb")):
        with caplog.at_level("ERROR"):
            response = client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
    assert response.status_code == 204
    assert "tombstone" in caplog.text
