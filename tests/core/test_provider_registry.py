from dataclasses import FrozenInstanceError

import pytest

from src.core import provider_registry as registry


def test_registry_rows_match_spec_table():
    assert [
        (
            p.id,
            p.key,
            p.display_name,
            p.family,
            p.partition,
            p.default_region,
            p.credentials,
            p.flag,
            p.catalog_execution,
        )
        for p in registry.all_providers()
    ] == [
        ("tencent", "tencent", "Tencent Cloud", "tencent", None, None, "static_key", None, True),
        ("alicloud", "alicloud", "Alicloud", "alicloud", None, None, "static_key", None, True),
        ("aws", "aws", "AWS", "aws", "aws", None, "host_assume_role", None, True),
        (
            "aws-gov",
            "aws_gov",
            "AWS GovCloud",
            "aws",
            "aws-us-gov",
            "us-gov-west-1",
            "access_key_assume_role",
            "provider.aws_gov",
            True,
        ),
        ("oci", "oci", "Oracle Cloud", "oci", None, None, "static_key", "provider.oci", True),
        ("gcp", "gcp", "Google Cloud", "gcp", None, None, "workload_identity", "provider.gcp", True),
        (
            "azure-primary",
            "azure_primary",
            "Azure · Primary",
            "azure",
            None,
            None,
            "web_identity_federation",
            "provider.azure_primary",
            True,
        ),
        (
            "azure-dev",
            "azure_dev",
            "Azure · Dev",
            "azure",
            None,
            None,
            "web_identity_federation",
            "provider.azure_dev",
            True,
        ),
        (
            "azure-research",
            "azure_research",
            "Azure · Research",
            "azure",
            None,
            None,
            "web_identity_federation",
            "provider.azure_research",
            True,
        ),
    ]
    assert all((p.group, p.group_label) == (None, None) for p in registry.all_providers() if p.family != "azure")
    with pytest.raises(FrozenInstanceError):
        registry.get("aws").key = "changed"


def test_aws_entry_resolves_to_todays_names():
    aws = registry.get("aws")
    assert [
        registry.config_key(aws, suffix)
        for suffix in (
            "org_role_arn",
            "sso_instance_arn",
            "identity_store_id",
            "permission_set_ids",
            "verify_assignments",
        )
    ] == [
        "aws_org_role_arn",
        "aws_sso_instance_arn",
        "aws_identity_store_id",
        "aws_permission_set_ids",
        "aws_verify_assignments",
    ]
    assert registry.users_table_logical_name(aws) == "aws_users"
    assert registry.permission_config_key(aws) == "aws_permission_set_ids"
    assert registry.verify_config_key(aws) == "aws_verify_assignments"


def test_aws_gov_names():
    gov = registry.get("aws-gov")
    assert [
        registry.config_key(gov, suffix)
        for suffix in (
            "org_role_arn",
            "sso_instance_arn",
            "identity_store_id",
            "permission_set_ids",
            "verify_assignments",
            "region",
        )
    ] == [
        "aws_gov_org_role_arn",
        "aws_gov_sso_instance_arn",
        "aws_gov_identity_store_id",
        "aws_gov_permission_set_ids",
        "aws_gov_verify_assignments",
        "aws_gov_region",
    ]
    assert registry.users_table_logical_name(gov) == "aws_gov_users"
    assert registry.ssm_env_name(gov, "ACCESS_KEY_ID") == "SSM_AWS_GOV_ACCESS_KEY_ID"
    assert registry.direct_env_name(gov, "ACCESS_KEY_ID") == "AWS_GOV_ACCESS_KEY_ID"
    assert registry.agent_vend_hub_role_env_name(gov) == "AWS_GOV_AGENT_VEND_HUB_ROLE_ARN"
    assert registry.permission_config_key(gov) == "aws_gov_permission_set_ids"
    assert registry.verify_config_key(gov) == "aws_gov_verify_assignments"


def test_non_aws_verify_key_stays_the_legacy_global():
    assert registry.verify_config_key(registry.get("tencent")) == "aws_verify_assignments"
    assert registry.verify_config_key(registry.get("alicloud")) == "aws_verify_assignments"


@pytest.mark.parametrize("provider_id", ["github", "nope"])
def test_unknown_id_raises_unknown_provider_with_legacy_message(provider_id):
    with pytest.raises(ValueError) as caught:
        registry.get(provider_id)
    assert isinstance(caught.value, registry.UnknownProvider)
    assert str(caught.value) == f"Unknown cloud provider: {provider_id}"


def test_enabled_providers_hides_aws_gov_when_flag_off(monkeypatch):
    monkeypatch.delenv("FLAG_PROVIDER_AWS_GOV", raising=False)
    assert registry.enabled_ids() == ("tencent", "alicloud", "aws")


def test_enabled_providers_shows_aws_gov_when_flag_on(monkeypatch):
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    assert "aws-gov" in registry.enabled_ids()


def test_kill_subtracts_aws_gov(monkeypatch):
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr("src.core.flags._killed", lambda name: True)
    assert "aws-gov" not in registry.enabled_ids()


def test_every_flagged_entry_has_an_explicit_reader():
    assert all(entry.flag in registry._FLAG_READERS for entry in registry.all_providers() if entry.flag)


def test_aws_gov_flag_name_matches_catalog_and_every_entry_has_a_reader():
    from src.core import provider_catalog

    assert registry._AWS_GOV_FLAG_NAME == provider_catalog.AWS_GOV_FLAG
    assert all(entry.flag in registry._FLAG_READERS for entry in provider_catalog.all_providers() if entry.flag)


def test_registry_imports_only_stdlib_and_flags():
    import ast
    import sys
    from pathlib import Path

    tree = ast.parse(Path(registry.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".", maxsplit=1)[0] in sys.stdlib_module_names
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            allowed = (
                (node.level == 0 and module.split(".", maxsplit=1)[0] in sys.stdlib_module_names)
                or (node.level == 0 and module == "src.core.flags")
                or (node.level == 0 and module == "src.core.provider_catalog")
                or (node.level == 0 and module == "__future__")
            )
            assert allowed, f"disallowed import: {ast.unparse(node)}"


def test_catalog_imports_only_stdlib():
    import ast
    import sys
    from pathlib import Path

    from src.core import provider_catalog

    tree = ast.parse(Path(provider_catalog.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".", maxsplit=1)[0] in sys.stdlib_module_names
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            assert node.level == 0 and (
                module == "__future__" or module.split(".", maxsplit=1)[0] in sys.stdlib_module_names
            ), f"disallowed import: {ast.unparse(node)}"


def test_enabled_list_is_computed_per_call(monkeypatch):
    monkeypatch.delenv("FLAG_PROVIDER_AWS_GOV", raising=False)
    assert "aws-gov" not in registry.enabled_ids()
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    assert "aws-gov" in registry.enabled_ids()


def test_aws_gov_name_helpers_and_access_key_entries():
    gov = registry.get("aws-gov")
    assert registry.registered_ids() == (
        "tencent",
        "alicloud",
        "aws",
        "aws-gov",
        "oci",
        "gcp",
        "azure-primary",
        "azure-dev",
        "azure-research",
    )
    assert registry.access_key_entries() == (gov,)
    assert registry.ssm_env_name(gov, "SECRET_ACCESS_KEY") == "SSM_AWS_GOV_SECRET_ACCESS_KEY"
