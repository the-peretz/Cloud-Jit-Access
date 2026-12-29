"""Provider metadata compatibility exports and feature-flag readers."""

import os

from src.core.flags import is_enabled
from src.core.provider_catalog import (
    AWS_GOV_FLAG,
    AZURE_PRIMARY_FLAG,
    AZURE_DEV_FLAG,
    AZURE_RESEARCH_FLAG,
    GCP_FLAG,
    OCI_FLAG,
    ProviderEntry,
    UnknownProvider,
    _PROVIDERS,
    access_key_entries,
    agent_vend_hub_role_env_name,
    all_providers,
    config_key,
    direct_env_name,
    get,
    permission_config_key,
    registered_ids,
    ssm_env_name,
    users_table_logical_name,
    verify_config_key,
)

__all__ = [
    "AWS_GOV_FLAG",
    "AZURE_PRIMARY_FLAG",
    "AZURE_DEV_FLAG",
    "AZURE_RESEARCH_FLAG",
    "GCP_FLAG",
    "OCI_FLAG",
    "ProviderEntry",
    "UnknownProvider",
    "access_key_entries",
    "agent_vend_hub_role_env_name",
    "all_providers",
    "config_key",
    "direct_env_name",
    "enabled_ids",
    "enabled_providers",
    "get",
    "is_enabled_entry",
    "permission_config_key",
    "registered_ids",
    "ssm_env_name",
    "users_table_logical_name",
    "verify_config_key",
]

_AWS_GOV_FLAG_NAME = "provider.aws_gov"


def _aws_gov_enabled() -> bool:
    return is_enabled(_AWS_GOV_FLAG_NAME)


_OCI_FLAG_NAME = "provider.oci"


def _oci_enabled() -> bool:
    return is_enabled(_OCI_FLAG_NAME)


_GCP_FLAG_NAME = "provider.gcp"


def _gcp_enabled() -> bool:
    return is_enabled(_GCP_FLAG_NAME)


_AZURE_PRIMARY_FLAG_NAME = "provider.azure_primary"


def _azure_primary_enabled() -> bool:
    return is_enabled(_AZURE_PRIMARY_FLAG_NAME)


_AZURE_DEV_FLAG_NAME = "provider.azure_dev"


def _azure_dev_enabled() -> bool:
    return is_enabled(_AZURE_DEV_FLAG_NAME)


_AZURE_RESEARCH_FLAG_NAME = "provider.azure_research"


def _azure_research_enabled() -> bool:
    return is_enabled(_AZURE_RESEARCH_FLAG_NAME)


_FLAG_READERS = {
    AWS_GOV_FLAG: _aws_gov_enabled,
    OCI_FLAG: _oci_enabled,
    AZURE_PRIMARY_FLAG: _azure_primary_enabled,
    AZURE_DEV_FLAG: _azure_dev_enabled,
    AZURE_RESEARCH_FLAG: _azure_research_enabled,
    GCP_FLAG: _gcp_enabled,
}


def is_enabled_entry(entry: ProviderEntry) -> bool:
    if entry.flag is not None:
        return _FLAG_READERS[entry.flag]()
    # Intake only. Cleanup still resolves providers from the full catalog.
    return entry.id in os.getenv("JIT_PROVIDERS", "").split(",")


def enabled_providers() -> tuple[ProviderEntry, ...]:
    return tuple(entry for entry in _PROVIDERS if is_enabled_entry(entry))


def enabled_ids() -> tuple[str, ...]:
    return tuple(entry.id for entry in enabled_providers())
