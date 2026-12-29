"""Check that encrypted GitHub log groups follow the lifecycle of their functions."""

import re

from tests.terraform._hcl import block, no_comments, tf_text

# Function (and log group) resource names Task 12 adds. The other GitHub groups
# (authority, revoke_worker, reconcile) were declared before this task.
NEW_GROUPS = (
    "github_sync",
    "github_grant_worker",
    "github_broker_grant",
    "github_broker_revoke",
    "github_broker_sync",
)


def _text() -> str:
    return no_comments(tf_text("github_jit.tf"))


def _count(body: str) -> str:
    match = re.search(r"(?m)^\s*count\s*=\s*(.+)$", body)
    assert match, "block has a count"
    return match.group(1).strip()


def _function_names() -> set[str]:
    return set(re.findall(r'resource\s+"aws_lambda_function"\s+"(github_\w+)"', _text()))


def _import_blocks() -> list[str]:
    text = _text()
    blocks = []
    for m in re.finditer(r"(?m)^import\s*\{", text):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        blocks.append(text[m.start() : i])
    return blocks


def test_every_github_function_has_a_declared_log_group_with_30_day_retention_and_the_logs_key():
    text = _text()
    functions = _function_names()
    assert set(NEW_GROUPS) <= functions
    for name in sorted(functions):
        assert re.search(rf'resource\s+"aws_cloudwatch_log_group"\s+"{name}"', text), f"{name} has no log group"
        group = block(text, "aws_cloudwatch_log_group", name)
        slug = name.replace("_", "-")
        assert re.search(rf'name\s*=\s*"/aws/lambda/\$\{{var\.project_name\}}-{slug}"', group)
        assert re.search(r"retention_in_days\s*=\s*30\b", group)
        assert re.search(r"kms_key_id\s*=\s*aws_kms_key\.logs\.arn\b", group)


def test_each_github_log_group_has_the_same_count_condition_as_its_function():
    text = _text()
    for name in NEW_GROUPS:
        group = block(text, "aws_cloudwatch_log_group", name)
        function = block(text, "aws_lambda_function", name)
        assert _count(group) == _count(function), name


def test_log_groups_are_in_state_so_no_import_block_remains_for_them():
    # The I deploy (3dd56b46) imported all five; a leftover block fails a flag off->on cycle
    # ("Cannot import non-existent remote object").
    assert _import_blocks() == []
    text = _text()
    for name in NEW_GROUPS:
        group = block(text, "aws_cloudwatch_log_group", name)
        assert re.search(r"retention_in_days\s*=\s*30\b", group)
        assert re.search(r"kms_key_id\s*=\s*aws_kms_key\.logs\.arn\b", group)
