"""The multi-org flag belongs to the boundary, the authority and the grant worker.

Revoke, expiry, reconcile and sync never read it: turning it off must stop NEW
non-primary grants and leave every outstanding lease on its way out.
"""

import ast
import re
from pathlib import Path

from src.core.manifest import all_manifests
from tests.terraform._hcl import env_block, tf_text

FLAG = "github_jit.multi_org_picker"
VARIABLE = "flag_github_jit_multi_org_picker"
READERS = {"src.app_identity_boundary"}
PROJECTED = {"src.app_identity_boundary", "github_authority", "github_grant_worker"}
FUNCTIONS = {
    "src.app": ("lambda.tf", "main"),
    "src.api.handler": ("api_v1.tf", "api"),
    "src.app_revoke": ("lambda.tf", "revoke"),
    "src.app_identity_boundary": ("trusted_authority.tf", "slack_boundary"),
    "src.app_vend": ("agent_vending.tf", "agent_vend"),
    "src.app_grant_worker": ("grant_worker.tf", "grant_worker"),
    "deploy_hook": ("deploy_hook.tf", "deploy_hook"),
    "github_broker_grant": ("github_jit.tf", "github_broker_grant"),
    "github_broker_revoke": ("github_jit.tf", "github_broker_revoke"),
    "github_broker_sync": ("github_jit.tf", "github_broker_sync"),
    "github_sync": ("github_jit.tf", "github_sync"),
    "github_authority": ("github_jit.tf", "github_authority"),
    "github_grant_worker": ("github_jit.tf", "github_grant_worker"),
    "github_revoke_worker": ("github_jit.tf", "github_revoke_worker"),
    "github_reconcile": ("github_jit.tf", "github_reconcile"),
}
ROOT = Path(__file__).resolve().parents[2]


def test_the_multi_org_flag_is_projected_onto_exactly_its_readers():
    for module, manifest in all_manifests().items():
        if module in READERS:
            assert FLAG in manifest.flags_read, module
        else:
            assert FLAG not in manifest.flags_read, module

    for key, (filename, resource) in FUNCTIONS.items():
        env = env_block(tf_text(filename), resource)
        if key in PROJECTED:
            assert re.search(
                rf"^\s*FLAG_GITHUB_JIT_MULTI_ORG_PICKER\s*=\s*tostring\(var\.{VARIABLE}\)\s*$",
                env,
                re.MULTILINE,
            ), key
        else:
            assert "FLAG_GITHUB_JIT_MULTI_ORG_PICKER" not in env, key


def test_the_revoke_worker_never_reads_the_multi_org_flag():
    """AST scan, so a docstring or comment naming the flag is not a read."""
    for rel in ("src/app_github_revoke.py", "src/github_jit/revoke.py", "src/github_jit/reconcile.py"):
        tree = ast.parse((ROOT / rel).read_text())
        literals = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not any("multi_org_picker" in value.lower() for value in literals if value.count(" ") == 0), rel
        assert "multi_org_picker" not in {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}, rel
