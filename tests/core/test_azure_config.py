from types import SimpleNamespace

import pytest

from src.core import azure_config


@pytest.fixture
def config(monkeypatch):
    values = {}
    monkeypatch.setattr(azure_config, "get_config_value", values.get)
    return values


def test_role_config_reads_the_entrys_own_keys(config):
    config["azure_dev_role_ids"] = {"Reader": "reader-id"}
    config["azure_dev_role_limits"] = {"Reader": {"max_hours": 8}}
    config["azure_primary_role_ids"] = {"Contributor": "contributor-id"}
    config["azure_primary_role_limits"] = {"Contributor": {"max_hours": 1}}
    assert azure_config.azure_role_config(SimpleNamespace(key="azure_dev")) == (
        {"Reader": "reader-id"},
        {"Reader": {"max_hours": 8}},
    )


def test_role_config_defaults_each_missing_or_malformed_value(config):
    entry = SimpleNamespace(key="azure_dev")
    assert azure_config.azure_role_config(entry) == ({}, {})
    config.update(azure_dev_role_ids=[], azure_dev_role_limits="broken")
    assert azure_config.azure_role_config(entry) == ({}, {})


def test_role_config_propagates_read_failure(monkeypatch):
    def unreadable(key):
        raise RuntimeError("read failed")

    monkeypatch.setattr(azure_config, "get_config_value", unreadable)
    with pytest.raises(RuntimeError, match="read failed"):
        azure_config.azure_role_config(SimpleNamespace(key="azure_dev"))
