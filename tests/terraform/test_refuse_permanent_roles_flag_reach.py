import re

from src.core.manifest import all_manifests
from tests.terraform._hcl import env_block, tf_text

FLAG = "grants.refuse_permanent_roles"
VARIABLE = "flag_grants_refuse_permanent_roles"
READERS = {"src.app", "src.api.handler"}
FUNCTIONS = {
    "src.app": ("lambda.tf", "main"),
    "src.api.handler": ("api_v1.tf", "api"),
    "src.app_revoke": ("lambda.tf", "revoke"),
    "src.app_identity_boundary": ("trusted_authority.tf", "slack_boundary"),
    "src.app_vend": ("agent_vending.tf", "agent_vend"),
    "src.app_grant_worker": ("grant_worker.tf", "grant_worker"),
    "github_broker_grant": ("github_jit.tf", "github_broker_grant"),
    "github_broker_revoke": ("github_jit.tf", "github_broker_revoke"),
    "github_broker_sync": ("github_jit.tf", "github_broker_sync"),
    "github_sync": ("github_jit.tf", "github_sync"),
    "github_authority": ("github_jit.tf", "github_authority"),
    "github_grant_worker": ("github_jit.tf", "github_grant_worker"),
    "github_revoke_worker": ("github_jit.tf", "github_revoke_worker"),
    "github_reconcile": ("github_jit.tf", "github_reconcile"),
}


def test_main_and_api_declare_and_project_the_flag():
    manifests = all_manifests()
    for module, manifest in manifests.items():
        if module in READERS:
            assert FLAG in manifest.flags_read
        else:
            assert FLAG not in manifest.flags_read

    for module, (filename, resource) in FUNCTIONS.items():
        environment = env_block(tf_text(filename), resource)
        if module in READERS:
            assert re.search(
                rf"^\s*FLAG_GRANTS_REFUSE_PERMANENT_ROLES\s*=\s*tostring\(var\.{VARIABLE}\)\s*$",
                environment,
                re.MULTILINE,
            ), module
        else:
            assert "FLAG_GRANTS_REFUSE_PERMANENT_ROLES" not in environment, module


def test_revoke_boundary_grant_worker_vend_and_github_functions_do_not():
    manifests = all_manifests()
    for module in READERS:
        assert FLAG in manifests[module].flags_read
    for module, (filename, resource) in FUNCTIONS.items():
        if module in READERS:
            continue
        if module in manifests:
            assert FLAG not in manifests[module].flags_read, module
        assert "FLAG_GRANTS_REFUSE_PERMANENT_ROLES" not in env_block(tf_text(filename), resource), module
