import json

import pytest

from src.core.azure import TENANT_IDS
from src.lanes.azure.settings import SettingsMissing, TenantSettings, load_tenant, tenant_map_problems

DEV = {
    "tenant_id": TENANT_IDS["azure-dev"],
    "user_domain": "example.net",
    "client_id": "11111111-1111-1111-1111-111111111111",
}


@pytest.mark.parametrize("raw", ["not json", "[]", "null"])
def test_unparseable(raw, monkeypatch):
    monkeypatch.setenv("AZURE_TENANTS", raw)
    assert tenant_map_problems() == ["unparseable"]
    with pytest.raises(SettingsMissing):
        load_tenant("azure-dev")


@pytest.mark.parametrize("bad", [None, {}, {"tenant_id": "bad"}, {"client_id": "bad"}, {"user_domain": " "}])
def test_malformed(bad, monkeypatch):
    entry = {**DEV, **bad} if bad else bad
    monkeypatch.setenv("AZURE_TENANTS", json.dumps({"azure-dev": entry}))
    assert tenant_map_problems() == ["malformed:azure-dev"]
    with pytest.raises(SettingsMissing):
        load_tenant("azure-dev")


def test_missing_and_unknown(monkeypatch):
    monkeypatch.setenv("AZURE_TENANTS", json.dumps({"other": DEV}))
    assert tenant_map_problems() == ["unknown_provider:other"]
    with pytest.raises(SettingsMissing):
        load_tenant("other")
    monkeypatch.setenv("AZURE_TENANTS", "{}")
    assert tenant_map_problems() == []
    with pytest.raises(SettingsMissing):
        load_tenant("azure-dev")


def test_two_entries_sharing_a_tenant_are_refused(monkeypatch):
    monkeypatch.setenv("AZURE_TENANTS", json.dumps({"azure-dev": DEV, "azure-research": DEV}))
    assert "duplicate_tenant" in tenant_map_problems()
    for provider in ("azure-dev", "azure-research"):
        with pytest.raises(SettingsMissing):
            load_tenant(provider)


def test_swapped_tenant_ids_are_refused_per_call(monkeypatch):
    monkeypatch.setenv("AZURE_TENANTS", json.dumps({"azure-dev": DEV}))
    assert load_tenant("azure-dev") == TenantSettings("azure-dev", **DEV)
    swapped = {"azure-dev": {**DEV, "tenant_id": TENANT_IDS["azure-primary"]}, "azure-primary": DEV}
    monkeypatch.setenv("AZURE_TENANTS", json.dumps(swapped))
    assert "tenant_mismatch:azure-dev" in tenant_map_problems()
    with pytest.raises(SettingsMissing):
        load_tenant("azure-dev")
