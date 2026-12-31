"""Settings the code reads from the config table are ones an operator can supply.

Every literal (or module constant) key passed to a config reader in ``src`` must be
accepted by Terraform's ``provider_settings``, written by Terraform itself, or listed
below with the reason an operator never has to supply it. A new key fails here until
one of those is true.
"""

import ast
import re
from pathlib import Path

from scripts import doctor

ROOT = Path(__file__).parents[1]
TERRAFORM = ROOT / "infrastructure" / "terraform"
READERS = {"get_config_value", "_configured_strings", "_number_config", "read_config"}

#: Optional, with a default in code, or owned by the running application.
NOT_OPERATOR_INPUT = {
    "admin_emails": "protected policy authority, seeded from initial_access",
    "admin_users": "protected policy authority, seeded from initial_access",
    "auto_approve": "protected policy authority",
    "available_permissions": "legacy fallback for the synced role catalogs",
    "aws_excluded_permission_set_prefixes": "optional, has a default",
    "aws_excluded_permission_set_substrings": "optional, has a default",
    "aws_verify_assignments": "optional check, off when absent",
    "ops_admin_health": "written by the application",
    "sandbox_freeze_usd": "optional, has a default",
    "sandbox_notice_usd": "optional, has a default",
}
NOT_OPERATOR_SUFFIX = {"verify_assignments"}


def _accepted() -> set[str]:
    block = (TERRAFORM / "variables.tf").read_text().split('variable "provider_settings"', 1)[1]
    listed = re.search(r"contains\(\[(.*?)\], key\)", block, re.DOTALL).group(1)
    return set(re.findall(r'"(\w+)"', listed))


def _terraform_written() -> set[str]:
    runtime = (TERRAFORM / "runtime.tf").read_text()
    block = runtime.split("operator_settings = merge(", 1)[1].split("admin_emails =", 1)[0]
    return set(re.findall(r"\b(\w+)\s*=(?!=)", block))


def _read_by_code() -> tuple[set[str], set[str]]:
    trees = [ast.parse(path.read_text()) for path in (ROOT / "src").rglob("*.py")]
    constants = {}
    for tree in trees:
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id.endswith("_KEY"):
                        constants.setdefault(target.id, set()).add(node.value.value)
    keys, suffixes = set(), set()
    for node in (node for tree in trees for node in ast.walk(tree)):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        name = getattr(node.func, "id", getattr(node.func, "attr", None))
        if name == "config_key" and len(node.args) == 2 and isinstance(node.args[1], ast.Constant):
            suffixes.add(node.args[1].value)
        if name not in READERS:
            continue
        key = node.args[0]
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            keys.add(key.value)
        elif isinstance(key, ast.Name):
            keys |= constants.get(key.id, set())
    return keys, suffixes


def test_every_setting_the_code_reads_can_be_supplied():
    keys, suffixes = _read_by_code()
    # The scan itself must keep seeing literal and constant keys.
    assert {"gcp_excluded_folder_ids", "sandbox_keep_permission_set_arns", "sandbox_pool_roles"} <= keys
    accepted = _accepted() | _terraform_written()

    assert keys - accepted - NOT_OPERATOR_INPUT.keys() == set()
    for suffix in suffixes - NOT_OPERATOR_SUFFIX:
        assert any(key.endswith("_" + suffix) for key in accepted), suffix


def test_the_preflight_accepts_exactly_what_terraform_accepts():
    assert doctor.SETTINGS == _accepted()


def test_the_console_draft_only_emits_accepted_settings():
    console = (ROOT / "web" / "src" / "lib" / "platformConfig.ts").read_text()
    fields = set(re.findall(r'\["(\w+)", [^\n]*"(?:setting|list|mapping)"\]', console))
    assert {"sandbox_keep_permission_set_arns", "gcp_excluded_folder_ids"} <= fields
    assert fields <= _accepted()
