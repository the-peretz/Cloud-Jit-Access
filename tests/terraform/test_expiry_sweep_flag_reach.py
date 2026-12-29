"""The expiry invariant sweep is declared and projected by the revoke Lambda alone.

Main and API handle interactive requests, the boundary only forwards them, and
the grant and vending workers never run revoke's expiry sweep. Deploy-hook and
GitHub JIT functions have separate responsibilities and never run it either.
"""

import re

from src.core.manifest import all_manifests
from tests.terraform._hcl import env_block, tf_text

FLAG = "revoke.expiry_sweep"
VARIABLE = "flag_revoke_expiry_sweep"
ENV_FLAG = "FLAG_REVOKE_EXPIRY_SWEEP"
READERS = {"src.app_revoke"}
FUNCTIONS = {
    "src.app": ("lambda.tf", "main"),
    "src.api.handler": ("api_v1.tf", "api"),
    "src.app_revoke": ("lambda.tf", "revoke"),
    "src.app_identity_boundary": ("trusted_authority.tf", "slack_boundary"),
    "src.app_vend": ("agent_vending.tf", "agent_vend"),
    "src.app_grant_worker": ("grant_worker.tf", "grant_worker"),
    "deploy_hook": ("deploy_hook.tf", "deploy_hook"),
    # GitHub JIT functions have no manifest in all_manifests and never run
    # revoke's expiry sweep.
    "github_broker_grant": ("github_jit.tf", "github_broker_grant"),
    "github_broker_revoke": ("github_jit.tf", "github_broker_revoke"),
    "github_broker_sync": ("github_jit.tf", "github_broker_sync"),
    "github_sync": ("github_jit.tf", "github_sync"),
    "github_authority": ("github_jit.tf", "github_authority"),
    "github_grant_worker": ("github_jit.tf", "github_grant_worker"),
    "github_revoke_worker": ("github_jit.tf", "github_revoke_worker"),
    "github_reconcile": ("github_jit.tf", "github_reconcile"),
}


def test_revoke_declares_the_sweep_flag():
    manifests = all_manifests()
    # Only revoke executes the sweep branch; every other manifest stays dark.
    for module, manifest in manifests.items():
        assert (FLAG in manifest.flags_read) == (module in READERS), module

    # Revoke must receive the exact explicit Terraform projection.
    env = env_block(tf_text("lambda.tf"), "revoke")
    assert re.search(
        rf"^\s*{ENV_FLAG}\s*=\s*tostring\(var\.{VARIABLE}\)\s*$",
        env,
        re.MULTILINE,
    )


def test_functions_that_never_run_the_sweep_do_not_declare_it():
    manifests = all_manifests()
    for module, (filename, resource) in FUNCTIONS.items():
        env = env_block(tf_text(filename), resource)
        if module in READERS:
            assert ENV_FLAG in env
        else:
            if module in manifests:
                # Interactive handlers, the forwarding boundary, and grant or
                # vending workers do not execute revoke's sweep branch.
                assert FLAG not in manifests[module].flags_read, module
            assert ENV_FLAG not in env, module
