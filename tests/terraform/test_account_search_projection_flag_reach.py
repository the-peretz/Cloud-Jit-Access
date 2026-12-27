"""The F3 account-search projection flag is read by main (the Slack picker
reader only) and by revoke (the sync publisher, the writer, run by its
sync_accounts action). Every other shared-image function must stay
unprojected, or the flag is dead configuration on a function that never reads it.
"""

import re
from datetime import date

from src.core.flags import FLAGS
from src.core.manifest import all_manifests
from tests.terraform._hcl import env_block, tf_text, variable_block

FLAG = "slack.account_search_projection"
ENV_VAR = "FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION"
VARIABLE = "flag_slack_account_search_projection"
READERS = {"src.app", "src.app_revoke"}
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


def test_main_and_revoke_declare_the_flag_and_nothing_else_does():
    manifests = all_manifests()
    assert READERS <= manifests.keys()
    for module, manifest in manifests.items():
        if module in READERS:
            assert FLAG in manifest.flags_read, module
        else:
            assert FLAG not in manifest.flags_read, module


def test_main_and_revoke_project_the_flag_and_nothing_else_does():
    for module, (filename, resource) in FUNCTIONS.items():
        environment = env_block(tf_text(filename), resource)
        if module in READERS:
            assert re.search(
                rf"^\s*{ENV_VAR}\s*=\s*tostring\(var\.{VARIABLE}\)\s*$",
                environment,
                re.MULTILINE,
            ), module
        else:
            assert ENV_VAR not in environment, module


def test_the_variable_is_a_bool_defaulting_to_false():
    body = variable_block(tf_text("variables.tf"), VARIABLE)
    assert re.search(r"^\s*type\s*=\s*bool\s*$", body, re.MULTILINE), body
    assert re.search(r"^\s*default\s*=\s*false\s*$", body, re.MULTILINE), body


def test_the_registry_entry_is_a_dark_rollout_flag_with_the_spec_description():
    flag = FLAGS[FLAG]
    assert flag.name == FLAG
    assert flag.tier == "rollout"
    assert flag.default is False
    assert flag.owner == "platform"
    assert flag.added == date(2026, 10, 11)
    assert flag.remove_by is None
    assert "500 ms budget" in flag.description
    assert "OFF is byte-identical to today" in flag.description
    assert "ON also enables the sync publisher" in flag.description
    assert "\n" not in flag.description
