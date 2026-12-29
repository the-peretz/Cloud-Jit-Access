import pytest

from src.services.providers.azure_identity import for_provider
from tests.support.azure_roles import ROLES

READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
SUB = "01234567-1234-1234-1234-123456789abc"
RID = "01234567-1234-1234-1234-123456789abd"


@pytest.fixture
def config(monkeypatch):
    values = {}
    monkeypatch.setattr("src.services.providers.azure_identity.get_config_value", values.get)
    return values


def test_snapshot_uses_the_source_email_and_the_tenants_own_role_ids(config):
    config["azure_dev_role_ids"] = {"Reader": READER}
    snap = for_provider("azure-dev").resolve_snapshot("A@Acme.example", SUB, "Reader")
    assert (snap["provider_principal_id"], snap["provider_permission_id"]) == ("a@acme.example", READER)
    assert for_provider("azure-primary").resolve_snapshot("a@acme.example", SUB, "Reader")["success"] is False


@pytest.mark.parametrize("email", ["a@example.net", "a@gmail.com"])
def test_snapshot_refuses_another_source_domain(email, config):
    config["azure_dev_role_ids"] = {"Reader": READER}
    assert for_provider("azure-dev").resolve_snapshot(email, SUB, "Reader")["success"] is False


@pytest.mark.parametrize("name,role_id", ROLES.items())
def test_snapshot_preserves_builtin_role(config, name, role_id):
    config["azure_dev_role_ids"] = {name: role_id}
    snap = for_provider("azure-dev").resolve_snapshot("a@acme.example", SUB, name)
    assert snap["success"] and snap["provider_permission_id"] == role_id


@pytest.mark.parametrize("name,role_id", [("Reader", OWNER), ("Owner", READER), ("owner", OWNER), ("Reader", SUB)])
def test_snapshot_refuses_mismatched_builtin(config, name, role_id):
    config["azure_dev_role_ids"] = {name: role_id}
    assert for_provider("azure-dev").resolve_snapshot("a@acme.example", SUB, name)["success"] is False


def test_payloads_name_their_tenant():
    p = for_provider("azure-research").add_payload(
        account_id=SUB, principal_id="a@acme.example", permission_id=READER, request_id=RID, expires_epoch=5
    )
    assert p == {
        "provider_id": "azure-research",
        "subscription_id": SUB,
        "role_definition_id": READER,
        "email": "a@acme.example",
        "request_id": RID,
        "expires_epoch": 5,
    }

    identity = for_provider("azure-research")
    del p["expires_epoch"]
    assert (
        identity.remove_payload(account_id=SUB, principal_id="a@acme.example", permission_id=READER, request_id=RID)
        == p
    )
    assert identity.accounts_payload() == {"provider_id": "azure-research"}
    assert identity.assignments_payload([SUB]) == {"provider_id": "azure-research", "subscription_ids": [SUB]}
    assert identity.verify_user("a@acme.example") is True
    assert identity.needs_baseline(None) is False
    assert identity.REPORTS_REMOVAL_OUTCOME is False
