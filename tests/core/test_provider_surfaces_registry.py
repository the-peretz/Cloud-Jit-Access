import ast
from pathlib import Path
from unittest.mock import patch

import pytest
from src.core import flags
from mcp.server.mcpserver.exceptions import ToolError

from src.core import provider_registry
from src.core.provider_registry import all_providers


def test_flag_off_views_are_byte_identical_to_base():
    with patch.dict(provider_registry._FLAG_READERS, {provider_registry.AWS_GOV_FLAG: lambda: False}):
        from src.handlers.commands import system_options
        from src.api.routers.accounts import _validated_providers
        from src.api.mcp_tools import mcp_requestable_providers

        assert system_options() == [
            {"text": {"type": "plain_text", "text": "Tencent Cloud"}, "value": "tencent"},
            {"text": {"type": "plain_text", "text": "Alicloud"}, "value": "alicloud"},
            {"text": {"type": "plain_text", "text": "AWS"}, "value": "aws"},
        ]
        assert _validated_providers(None) == ("tencent", "alicloud", "aws")
        assert mcp_requestable_providers() == frozenset({"tencent", "alicloud", "aws"})


def test_flag_on_request_surfaces_offer_aws_gov(monkeypatch):
    monkeypatch.setitem(provider_registry._FLAG_READERS, provider_registry.AWS_GOV_FLAG, lambda: True)
    from src.handlers.commands import system_options
    from src.api.routers.accounts import SUPPORTED_PROVIDERS
    from src.api.mcp_tools import _validated_provider

    assert system_options()[-1] == {"text": {"type": "plain_text", "text": "AWS GovCloud"}, "value": "aws-gov"}
    assert _validated_provider("aws-gov") == "aws-gov"
    assert SUPPORTED_PROVIDERS == (
        "tencent",
        "alicloud",
        "aws",
        "aws-gov",
        "oci",
        "gcp",
        "azure-primary",
        "azure-dev",
        "azure-research",
        "github",
    )
    assert (
        "aws-gov" in __import__("src.api.mcp_tools", fromlist=["mcp_requestable_providers"]).mcp_requestable_providers()
    )
    from src.api.routers.accounts import _validated_providers

    assert _validated_providers(None) == ("tencent", "alicloud", "aws", "aws-gov")


def test_github_intake_uses_a_separate_repository_catalog(monkeypatch):
    from src.api.routers.accounts import _validated_providers
    from src.handlers import commands, github_jit

    monkeypatch.setattr(flags, "_killed", lambda name: False)
    monkeypatch.delenv("GITHUB_CATALOG_TABLE", raising=False)
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
    assert not commands._github_enabled()
    monkeypatch.setenv("GITHUB_CATALOG_TABLE", "test-repositories")
    assert commands._github_enabled()
    assert _validated_providers("github") == ()
    assert "github" not in _validated_providers(None)
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "false")
    assert not commands._github_enabled()
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
    monkeypatch.setattr(github_jit, "SUBMIT_SEAM_BOUND", False)
    assert not commands._github_enabled()


def test_kill_after_import_hides_aws_gov_from_request_surfaces(monkeypatch):
    from src.handlers.commands import system_options
    from src.api.routers.accounts import _validated_providers
    from src.api.mcp_tools import _validated_provider, mcp_requestable_providers

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    assert system_options()[-1]["value"] == "aws-gov"
    monkeypatch.setattr(flags, "_killed", lambda name: True)
    assert all(option["value"] != "aws-gov" for option in system_options())
    assert "aws-gov" not in _validated_providers(None)
    assert "aws-gov" not in mcp_requestable_providers()
    with pytest.raises(ToolError, match="AWS GovCloud is currently unavailable"):
        _validated_provider("aws-gov")


def test_admin_validation_accepts_aws_gov_in_both_flag_states():
    from src.api.routers.rules import RuleWrite
    from src.api.routers.workflows import WorkflowConditions

    for enabled in (False, True):
        with patch.dict(provider_registry._FLAG_READERS, {provider_registry.AWS_GOV_FLAG: lambda: enabled}):
            rule = RuleWrite(
                providers=["aws-gov"], accounts=["1"], permissions=["R"], principal={"everyone": True}, action="allow"
            )
            conditions = WorkflowConditions(providers_in=["aws-gov"])
            assert rule.providers == ["aws-gov"] and conditions.providers_in == ["aws-gov"]


def test_mcp_request_access_refused_with_copy():
    with patch.dict(provider_registry._FLAG_READERS, {provider_registry.AWS_GOV_FLAG: lambda: False}):
        from src.api.mcp_tools import _validated_provider

        with pytest.raises(ToolError, match="AWS GovCloud is currently unavailable"):
            _validated_provider("aws-gov")


def test_permission_key_map_is_single_sourced():
    from unittest.mock import patch
    from src.core.provider_registry import permission_config_key
    from src.handlers.modals import _get_configured_permissions
    from src.core.config import configured_permission_names

    assert [permission_config_key(entry) for entry in all_providers()] == [
        "role_config_ids",
        "alicloud_access_config_ids",
        "aws_permission_set_ids",
        "aws_gov_permission_set_ids",
        "oci_group_ids",
        "gcp_role_ids",
        "azure_primary_role_ids",
        "azure_dev_role_ids",
        "azure_research_role_ids",
    ]
    with (
        patch("src.handlers.modals.get_config_value", return_value={"R": True}),
        patch("src.core.config.get_config_value", return_value={"R": True}),
    ):
        assert _get_configured_permissions("aws-gov") == configured_permission_names("aws-gov") == {"R"}


def test_protected_keys_include_every_permission_vocabulary():
    from src.security.policy_authority import PROTECTED_CONFIG_KEYS
    from src.core.provider_registry import permission_config_key

    assert {permission_config_key(entry) for entry in all_providers()} <= PROTECTED_CONFIG_KEYS


def test_notifications_display_aws_gov():
    from src.services.notifications import format_account_label, format_provider_name

    assert format_provider_name("aws-gov") == "AWS GovCloud"
    assert format_account_label("Pilot", "123", "aws-gov") == "Pilot (123)"


def test_aws_only_rule_does_not_allow_aws_gov():
    from src.core.policies import evaluate_ruleset

    result = evaluate_ruleset(
        {
            "default_action": "deny",
            "rules": [
                {
                    "rule_id": "aws-only",
                    "enabled": True,
                    "action": "allow",
                    "providers": ["aws"],
                    "accounts": ["*"],
                    "permissions": ["*"],
                }
            ],
        },
        email="alice@example.com",
        group_ids=set(),
        live_group_ids=set(),
        provider="aws-gov",
        account_id="123",
        permission="ReadOnly",
    )
    assert result.action == "deny"


def test_isolated_azure_lane_matches_the_catalog():
    from src.core.azure import AZURE_PROVIDERS

    assert AZURE_PROVIDERS == {entry.id for entry in all_providers() if entry.lane == "azure"}


def test_straggler_grep_is_clean():
    root = Path(__file__).resolve().parents[2] / "src"
    registered_ids = {entry.id for entry in all_providers()}
    found = []
    for path in root.rglob("*.py"):
        if path.name == "provider_registry.py" or "github_jit" in path.parts:
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            collection = node
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "frozenset":
                collection = node.args[0] if node.args else None
            if isinstance(collection, (ast.List, ast.Tuple, ast.Set)):
                values = [elt.value for elt in collection.elts if isinstance(elt, ast.Constant)]
                if sum(value in registered_ids for value in values) >= 2:
                    found.append(str(path.relative_to(root.parent)))
    assert not found
