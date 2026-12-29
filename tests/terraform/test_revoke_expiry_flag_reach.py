"""Terraform projections must match the expiry hardening readers.

Only revoke reads verify_close; revoke, main, and api read the provider flags.
The boundary forwards requests and never reads these flags itself.
"""

import re

from src.core.manifest import all_manifests
from tests.terraform._hcl import env_block, tf_text

FLAGS = {
    "revoke.expiry_retry": ("flag_revoke_expiry_retry", {"src.app_revoke"}),
    "revoke.expiry_verify_close": ("flag_revoke_expiry_verify_close", {"src.app_revoke"}),
    "revoke.tencent_absent_codes": (
        "flag_revoke_tencent_absent_codes",
        {"src.app_revoke", "src.app", "src.api.handler"},
    ),
    "revoke.alicloud_exact_absent_codes": (
        "flag_revoke_alicloud_exact_absent_codes",
        {"src.app_revoke", "src.app", "src.api.handler"},
    ),
    "revoke.aws_confirm_deletion": (
        "flag_revoke_aws_confirm_deletion",
        {"src.app_revoke", "src.app", "src.api.handler"},
    ),
}
ENVIRONMENTS = {
    "src.app_revoke": ("lambda.tf", "revoke"),
    "src.app": ("lambda.tf", "main"),
    "src.api.handler": ("api_v1.tf", "api"),
    "src.app_identity_boundary": ("trusted_authority.tf", "slack_boundary"),
    "src.app_vend": ("agent_vending.tf", "agent_vend"),
    "src.app_grant_worker": ("grant_worker.tf", "grant_worker"),
    "deploy_hook": ("deploy_hook.tf", "deploy_hook"),
    # The GitHub JIT functions have dedicated manifests elsewhere; these
    # Lambdas are still non-readers and must not project these flags.
    "github_broker_grant": ("github_jit.tf", "github_broker_grant"),
    "github_broker_revoke": ("github_jit.tf", "github_broker_revoke"),
    "github_broker_sync": ("github_jit.tf", "github_broker_sync"),
    "github_sync": ("github_jit.tf", "github_sync"),
    "github_authority": ("github_jit.tf", "github_authority"),
    "github_grant_worker": ("github_jit.tf", "github_grant_worker"),
    "github_revoke_worker": ("github_jit.tf", "github_revoke_worker"),
    "github_reconcile": ("github_jit.tf", "github_reconcile"),
}


def test_revoke_expiry_flags_reach_only_the_declared_functions():
    manifests = all_manifests()
    for flag, (_, readers) in FLAGS.items():
        # The reader set is exact: boundary, grant-worker, vend, and GitHub
        # entrypoints must not declare these flags in their manifests.
        for module in manifests:
            if module in readers:
                assert flag in manifests[module].flags_read, (flag, module)
            else:
                assert flag not in manifests[module].flags_read, (flag, module)

        # Only the functions whose manifests read a flag may project it.
        for module, (filename, resource) in ENVIRONMENTS.items():
            env = env_block(tf_text(filename), resource)
            if module in readers:
                suffix = flag.upper().replace(".", "_")
                variable = FLAGS[flag][0]
                assert re.search(
                    rf"^\s*FLAG_{suffix}\s*=\s*tostring\(var\.{variable}\)\s*$",
                    env,
                    re.MULTILINE,
                ), (flag, module)
            else:
                assert f"FLAG_{flag.upper().replace('.', '_')}" not in env, (flag, module)
