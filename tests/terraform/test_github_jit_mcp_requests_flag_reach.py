"""The github_jit.mcp_requests flag belongs to the slack boundary only."""

import re

from src.core.manifest import all_manifests
from tests.terraform._hcl import env_block, tf_text

FLAG = "github_jit.mcp_requests"
VARIABLE = "flag_github_jit_mcp_requests"
READERS = {"src.app_identity_boundary"}
FUNCTIONS = {
    "src.app": ("lambda.tf", "main"),
    "src.api.handler": ("api_v1.tf", "api"),
    "src.app_revoke": ("lambda.tf", "revoke"),
    "src.app_identity_boundary": ("trusted_authority.tf", "slack_boundary"),
    "src.app_vend": ("agent_vending.tf", "agent_vend"),
    "src.app_grant_worker": ("grant_worker.tf", "grant_worker"),
    "deploy_hook": ("deploy_hook.tf", "deploy_hook"),
    # GitHub JIT functions have no manifest in all_manifests, but must not
    # project this flag either.
    "github_broker_grant": ("github_jit.tf", "github_broker_grant"),
    "github_broker_revoke": ("github_jit.tf", "github_broker_revoke"),
    "github_broker_sync": ("github_jit.tf", "github_broker_sync"),
    "github_sync": ("github_jit.tf", "github_sync"),
    "github_authority": ("github_jit.tf", "github_authority"),
    "github_grant_worker": ("github_jit.tf", "github_grant_worker"),
    "github_revoke_worker": ("github_jit.tf", "github_revoke_worker"),
    "github_reconcile": ("github_jit.tf", "github_reconcile"),
}


def test_github_jit_mcp_requests_flag_reaches_the_boundary_only():
    for module, manifest in all_manifests().items():
        if module in READERS:
            assert FLAG in manifest.flags_read, module
        else:
            assert FLAG not in manifest.flags_read, module

    for module, (filename, resource) in FUNCTIONS.items():
        env = env_block(tf_text(filename), resource)
        if module in READERS:
            assert re.search(
                rf"^\s*FLAG_GITHUB_JIT_MCP_REQUESTS\s*=\s*tostring\(var\.{VARIABLE}\)\s*$",
                env,
                re.MULTILINE,
            )
        else:
            assert "FLAG_GITHUB_JIT_MCP_REQUESTS" not in env
