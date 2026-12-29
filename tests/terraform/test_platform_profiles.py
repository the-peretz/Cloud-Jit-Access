import json
import re

import pytest

from ._hcl import TERRAFORM_DIR, no_comments, tf_text, variable_block


@pytest.mark.parametrize("name", ["conservative", "recommended"])
def test_profile_contract(name):
    values = json.loads((TERRAFORM_DIR / "profiles" / f"{name}.example.json").read_text())
    declarations = no_comments(tf_text("variables.tf"))
    assert values
    for key, value in values.items():
        assert re.search(r"type\s*=\s*bool\b", variable_block(declarations, key))
        assert isinstance(value, bool)
    for lane in ["oci", "gcp"]:
        assert not values.get(f"flag_provider_{lane}") or values.get(f"provision_{lane}_lane")
    assert not any(
        values.get(key)
        for key in [
            "flag_github_jit_workers_enabled",
            "flag_github_jit_accept_requests",
            "flag_github_jit_grant_enabled",
            "flag_sync_provider_role_catalogs",
            "flag_sandbox_leases",
        ]
    )
    assert values["flag_requests_refuse_recent_identical_grant"] == (name == "recommended")


def test_wizard_variable_types_and_prerequisites():
    declarations = no_comments(tf_text("variables.tf") + "\n" + tf_text("runtime.tf"))
    for lane in ("gcp", "oci"):
        flag = variable_block(declarations, "flag_provider_" + lane)
        assert f"!var.flag_provider_{lane} || var.provision_{lane}_lane" in flag
        assert re.search(r"type\s*=\s*bool", variable_block(declarations, "provision_" + lane + "_lane"))
    assert re.search(r"type\s*=\s*set\(string\)", variable_block(declarations, "jit_providers"))
    assert re.search(r"type\s*=\s*map\(string\)", variable_block(declarations, "provider_settings"))
    github = variable_block(declarations, "flag_github_jit_workers_enabled")
    assert "var.github_organizations" in github and "var.image_digest" in github
    orgs = variable_block(declarations, "github_organizations")
    for field in ("organization_id", "login", "app_id", "installation_id", "private_key_secret_arn"):
        assert re.search(rf"\b{field}\s*=\s*string", orgs)
    azure = variable_block(declarations, "provision_azure_lane")
    for key in ("primary", "dev", "research"):
        assert f"var.flag_provider_azure_{key}" in azure
    assert "var.azure_source_domains" in azure and "var.azure_tenants" in azure
