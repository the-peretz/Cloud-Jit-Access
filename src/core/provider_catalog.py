"""Flag-free provider metadata and naming helpers."""

from __future__ import annotations

from dataclasses import dataclass

AWS_GOV_FLAG = "provider.aws_gov"
OCI_FLAG = "provider.oci"
GCP_FLAG = "provider.gcp"

#: The rule-only provider the AWS sandbox lease rule names (spec C6). It is evaluated as
#: ``evaluate_request(email, "aws-sandbox", "*", "lease")`` and is deliberately NOT a registered provider,
#: so nothing that enumerates providers (pickers, ``SUPPORTED_CLOUD_PROVIDERS``) ever lists it. The rules
#: authoring validator accepts exactly these ids in addition to ``*`` and the registered providers.
SANDBOX_RULE_PROVIDER = "aws-sandbox"
RULE_ONLY_PROVIDERS = frozenset({SANDBOX_RULE_PROVIDER})


@dataclass(frozen=True)
class ProviderEntry:
    id: str
    key: str
    display_name: str
    family: str
    partition: str | None
    default_region: str | None
    credentials: str
    flag: str | None
    catalog_execution: bool
    lane: str | None = None
    #: False when each grant is its own cloud object (no twin can cover or hold another's delete).
    shared_membership: bool = True
    users_sync: bool = True


_PROVIDERS = (
    ProviderEntry("tencent", "tencent", "Tencent Cloud", "tencent", None, None, "static_key", None, True),
    ProviderEntry("alicloud", "alicloud", "Alicloud", "alicloud", None, None, "static_key", None, True),
    ProviderEntry("aws", "aws", "AWS", "aws", "aws", None, "host_assume_role", None, True),
    ProviderEntry(
        "aws-gov",
        "aws_gov",
        "AWS GovCloud",
        "aws",
        "aws-us-gov",
        "us-gov-west-1",
        "access_key_assume_role",
        AWS_GOV_FLAG,
        True,
    ),
    ProviderEntry("oci", "oci", "Oracle Cloud", "oci", None, None, "static_key", OCI_FLAG, True, lane="oci"),
    ProviderEntry(
        "gcp",
        "gcp",
        "Google Cloud",
        "gcp",
        None,
        None,
        "workload_identity",
        GCP_FLAG,
        True,
        lane="gcp",
        shared_membership=False,
        users_sync=False,
    ),
)
_BY_ID = {entry.id: entry for entry in _PROVIDERS}


class UnknownProvider(ValueError):
    """An unregistered cloud provider id."""

    def __init__(self, provider_id: str) -> None:
        super().__init__(f"Unknown cloud provider: {provider_id}")


def all_providers() -> tuple[ProviderEntry, ...]:
    return _PROVIDERS


def get(provider_id: str) -> ProviderEntry:
    try:
        return _BY_ID[provider_id]
    except KeyError:
        raise UnknownProvider(provider_id) from None


def shares_membership(provider_id: str) -> bool:
    """Whether grants of this provider share one cloud membership; an unknown id counts as shared."""
    entry = _BY_ID.get(provider_id)
    return True if entry is None else entry.shared_membership


def registered_ids() -> tuple[str, ...]:
    return tuple(entry.id for entry in _PROVIDERS)


def config_key(entry: ProviderEntry, suffix: str) -> str:
    return f"{entry.key}_{suffix}"


def users_table_logical_name(entry: ProviderEntry) -> str:
    return f"{entry.key}_users"


def ssm_env_name(entry: ProviderEntry, suffix: str) -> str:
    return f"SSM_{entry.key.upper()}_{suffix}"


def direct_env_name(entry: ProviderEntry, suffix: str) -> str:
    return f"{entry.key.upper()}_{suffix}"


def agent_vend_hub_role_env_name(entry: ProviderEntry) -> str:
    return f"{entry.key.upper()}_AGENT_VEND_HUB_ROLE_ARN"


def permission_config_key(entry: ProviderEntry) -> str:
    if entry.family == "tencent":
        return "role_config_ids"
    if entry.family == "alicloud":
        return "alicloud_access_config_ids"
    if entry.family == "oci":
        return "oci_group_ids"
    if entry.family == "gcp":
        return "gcp_role_ids"
    return config_key(entry, "permission_set_ids")


def verify_config_key(entry: ProviderEntry) -> str:
    if entry.family == "aws":
        return config_key(entry, "verify_assignments")
    if entry.family == "oci":
        # Nothing writes this key: OCI never verifies via the AWS assignment check.
        return "oci_verify_assignments"
    if entry.family == "gcp":
        # Nothing writes this key: GCP never verifies via the AWS assignment check.
        return "gcp_verify_assignments"
    return "aws_verify_assignments"


def access_key_entries() -> tuple[ProviderEntry, ...]:
    return tuple(entry for entry in _PROVIDERS if entry.credentials == "access_key_assume_role")
