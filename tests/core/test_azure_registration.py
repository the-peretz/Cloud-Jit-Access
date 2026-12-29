import pytest

from src.core.provider_catalog import all_providers, get, permission_config_key, verify_config_key
from src.core.provider_registry import enabled_ids


def test_azure_entries_shape_and_order():
    ids = [e.id for e in all_providers()]
    assert ids[-3:] == ["azure-primary", "azure-dev", "azure-research"]
    e = get("azure-dev")
    assert (
        e.key,
        e.display_name,
        e.family,
        e.lane,
        e.shared_membership,
        e.users_sync,
        e.group,
        e.group_label,
        e.flag,
    ) == (
        "azure_dev",
        "Azure · Dev",
        "azure",
        "azure",
        True,
        False,
        "Azure",
        "Dev",
        "provider.azure_dev",
    )
    assert permission_config_key(e) == "azure_dev_role_ids"
    assert verify_config_key(e) == "azure_dev_verify_assignments"


@pytest.mark.parametrize(
    "azure_flag_state",
    [
        (pid, state)
        for pid in ("azure-primary", "azure-dev", "azure-research")
        for state in ("on", "killed", "never_enabled")
    ],
    indirect=True,
)
def test_each_tenant_has_its_own_flag(azure_flag_state):
    pid, state = azure_flag_state
    assert [i for i in enabled_ids() if i.startswith("azure-")] == ([pid] if state == "on" else [])
