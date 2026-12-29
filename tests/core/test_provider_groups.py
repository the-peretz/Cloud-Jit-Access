import pytest

from src.core import provider_catalog as catalog
from src.core.provider_registry import enabled_providers


def test_azure_collapses_to_one_choice_where_its_first_member_sits():
    entries = [catalog.get(pid) for pid in ("aws", "azure-primary", "tencent", "azure-dev", "azure-research")]
    assert catalog.top_level_choices(entries) == [
        ("aws", "AWS"),
        ("group:azure", "Azure"),
        ("tencent", "Tencent Cloud"),
    ]


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_aws_and_govcloud_stay_separate(aws_gov_flag_state):
    assert {"aws", "aws-gov"} <= {value for value, _ in catalog.top_level_choices(enabled_providers())}


def test_group_members_in_catalog_order():
    entries = catalog.all_providers()
    assert [entry.id for entry in catalog.group_members(entries, "group:azure")] == [
        "azure-primary",
        "azure-dev",
        "azure-research",
    ]
    assert catalog.group_members(entries, "group:nope") == ()


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on"), ("azure-dev", "killed")], indirect=True)
def test_group_uses_only_enabled_members(azure_flag_state):
    entries = enabled_providers()
    enabled = azure_flag_state[1] == "on"
    assert (("group:azure", "Azure") in catalog.top_level_choices(entries)) == enabled
    assert catalog.group_members(entries, "group:azure") == ((catalog.get("azure-dev"),) if enabled else ())
