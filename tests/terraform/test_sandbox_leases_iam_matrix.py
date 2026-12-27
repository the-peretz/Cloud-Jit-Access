"""The sandbox lease table, its environment variable and its IAM matrix (Plan 2, Task 1).

Table `CloudAccess-SandboxLeases` is single-table with four GSIs and a TTL. The
matrix below is pinned EXACTLY, aggregated over every inline policy on each
function's role, and `dynamodb:Scan` appears on the table nowhere: the store
never scans (`src/services/sandbox_lease_store.py`), so a Scan grant could only
ever be a mistake.

Every grant is its OWN policy resource holding one statement. That is not
tidiness: `scripts/plan_policy.py` compares whole statements, so widening an
existing statement counts as REMOVING it and refuses a deploy that moves
image_digest (PR #93's failure). A new resource is a pure addition. The plan
policy itself is exercised against this shape in
`test_sandbox_leases_iam_additive.py`.

| function                                        | actions on the table                                      |
|-------------------------------------------------|-----------------------------------------------------------|
| api, revoke                                     | GetItem, Query, PutItem, UpdateItem, ConditionCheckItem   |
| main, grant_worker, agent_vend, slack_boundary  | GetItem                                                   |

`slack_boundary` is in the matrix because it runs the sandbox gate on Slack
modals. Every row names the table and `<table>/index/*` (a GSI Query is
authorised against the index ARN; GetItem is never served by an index, so the
index ARN adds nothing for the four read-only roles).
"""

import re

import pytest

from src.core.manifest import all_manifests
from tests.terraform._hcl import all_tf_text, block, env_block, env_names, no_comments, policy_statements, tf_text

TABLE_REF = "aws_dynamodb_table.sandbox_leases"
TABLE_NAME = "CloudAccess-SandboxLeases"
ENV_VAR = "SANDBOX_LEASES_TABLE"
READ_WRITE = {
    "dynamodb:GetItem",
    "dynamodb:Query",
    "dynamodb:PutItem",
    "dynamodb:UpdateItem",
    "dynamodb:ConditionCheckItem",
}
READ_ONLY = {"dynamodb:GetItem"}

#: terraform function resource -> (file, dotted entrypoint, actions on the table)
FUNCTIONS = {
    "api": ("api_v1.tf", "src.api.handler", READ_WRITE),
    "revoke": ("lambda.tf", "src.app_revoke", READ_WRITE),
    "main": ("lambda.tf", "src.app", READ_ONLY),
    "grant_worker": ("grant_worker.tf", "src.app_grant_worker", READ_ONLY),
    "agent_vend": ("agent_vending.tf", "src.app_vend", READ_ONLY),
    "slack_boundary": ("trusted_authority.tf", "src.app_identity_boundary", READ_ONLY),
}

#: Files that may mention the table at all: its definition and the six functions' wiring.
FILES_MENTIONING_THE_TABLE = {
    "dynamodb.tf",
    "iam.tf",
    "lambda.tf",
    "api_v1.tf",
    "grant_worker.tf",
    "agent_vending.tf",
    "trusted_authority.tf",
}


def _role_of(function_name: str) -> str:
    filename = FUNCTIONS[function_name][0]
    body = block(no_comments(tf_text(filename)), "aws_lambda_function", function_name)
    match = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)\.arn", body, re.MULTILINE)
    assert match, f"{function_name} declares no `role = aws_iam_role.<x>.arn`"
    return match.group(1)


def _policies_attached_to(role: str) -> list[tuple[str, str]]:
    """(policy resource name, body) of every inline policy on one role, across ALL files."""
    found = []
    for text in all_tf_text().values():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", name)
            if re.search(rf"^\s*role\s*=\s*aws_iam_role\.{re.escape(role)}\.(?:id|name)\b", body, re.MULTILINE):
                found.append((name, body))
    return found


def _table_statements(role: str) -> list[tuple[str, str, list[str]]]:
    """(policy name, statement, all statements of that policy) for every statement naming the table."""
    found = []
    for name, body in _policies_attached_to(role):
        statements = policy_statements(body)
        found += [(name, s, statements) for s in statements if TABLE_REF in s]
    return found


def _actions(statement: str) -> set[str]:
    match = re.search(r"Action\s*=\s*(\[.*?\]|\"[^\"]*\")", statement, re.DOTALL)
    assert match, f"statement has no Action: {statement}"
    return set(re.findall(r'"([\w*]+:[\w*]+|\*)"', match.group(1)))


def _resources(statement: str) -> list[str]:
    match = re.search(r"Resource\s*=\s*(\[.*?\]|[^\n]+)", statement, re.DOTALL)
    assert match, f"statement has no Resource: {statement}"
    return [r.strip() for r in re.sub(r"[\[\]]", "", match.group(1)).split(",") if r.strip()]


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_role_holds_exactly_the_matrix_actions_on_the_table(function_name):
    role = _role_of(function_name)
    statements = _table_statements(role)

    granted: set[str] = set()
    for _policy, statement, _all in statements:
        granted |= _actions(statement)

    assert granted == FUNCTIONS[function_name][2], f"{function_name} ({role}): {sorted(granted)}"


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_grant_is_one_statement_in_its_own_policy_resource(function_name):
    """Added as a NEW resource so the plan policy sees an addition, never a widened statement."""
    role = _role_of(function_name)
    statements = _table_statements(role)

    assert len(statements) == 1, f"{function_name} ({role}): {len(statements)} statements name the table"
    policy, _statement, policy_statements_ = statements[0]
    assert len(policy_statements_) == 1, f"policy {policy} must hold nothing but the sandbox lease grant"
    assert "sandbox_lease" in policy, f"policy {policy} is not named for the sandbox lease table"


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_grant_names_the_table_and_nothing_else(function_name):
    role = _role_of(function_name)
    ((_policy, statement, _all),) = _table_statements(role)

    assert _resources(statement) == [f"{TABLE_REF}.arn", f'"${{{TABLE_REF}.arn}}/index/*"']
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert not re.search(r"\bCondition\s*=", statement)


def _names_the_table(statement: str) -> bool:
    """By reference OR by literal name/ARN: a Scan grant written as
    `arn:aws:dynamodb:...:table/CloudAccess-SandboxLeases` must not slip past."""
    return TABLE_REF in statement or TABLE_NAME in statement


def test_the_table_is_recognised_by_literal_name_as_well_as_by_reference():
    assert _names_the_table("Resource = aws_dynamodb_table.sandbox_leases.arn")
    assert _names_the_table('Resource = "arn:aws:dynamodb:us-east-1:1:table/CloudAccess-SandboxLeases"')
    assert not _names_the_table("Resource = aws_dynamodb_table.accounts.arn")


def test_no_scan_on_the_table_anywhere():
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            for statement in policy_statements(block(stripped, "aws_iam_role_policy", name)):
                if not _names_the_table(statement):
                    continue
                actions = _actions(statement)
                assert "dynamodb:Scan" not in actions, f"{filename}:{name} grants Scan on the sandbox lease table"
                assert not any(a in {"dynamodb:*", "*"} for a in actions), f"{filename}:{name} grants a wildcard"


def test_no_wildcard_resource_grant_reaches_the_table():
    """A `Resource = "*"` or `table/*` dynamodb grant would reach the new table and
    dodge the statement scan above. None exists today; keep it that way."""
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            for statement in policy_statements(block(stripped, "aws_iam_role_policy", name)):
                if not any(a.startswith("dynamodb:") or a == "*" for a in _actions(statement)):
                    continue
                assert not re.search(r'Resource\s*=\s*"\*"', statement), f"{filename}:{name} grants dynamodb on *"
                assert "table/*" not in statement and "table/CloudAccess-*" not in statement, (
                    f"{filename}:{name} grants dynamodb on a table wildcard"
                )


def test_only_the_matrix_roles_name_the_table():
    allowed_roles = {_role_of(name) for name in FUNCTIONS}
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", name)
            if not _names_the_table(body):
                continue
            role = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)\.", body, re.MULTILINE).group(1)
            assert role in allowed_roles, f"{filename}:{name} grants the sandbox lease table to {role}"


def test_no_other_resource_type_references_the_table_for_access():
    """Policies attached some other way (aws_iam_policy, attachments, ci_iam) would dodge
    the per-role scan. Strip the table's own body, every inline role policy and the
    six environment assignments: nothing may still name the table."""
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        if TABLE_REF not in stripped:
            continue
        assert filename in FILES_MENTIONING_THE_TABLE, f"{filename} mentions the sandbox lease table"
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            stripped = stripped.replace(block(stripped, "aws_iam_role_policy", name), "")
        stripped = re.sub(rf"^\s*{ENV_VAR}\s*=\s*{re.escape(TABLE_REF)}\.name\s*$", "", stripped, flags=re.MULTILINE)
        assert TABLE_REF not in stripped, f"{filename} names the sandbox lease table outside a role policy or env var"


def test_the_table_definition():
    body = block(no_comments(tf_text("dynamodb.tf")), "aws_dynamodb_table", "sandbox_leases")

    assert re.search(r'^\s*name\s*=\s*"CloudAccess-SandboxLeases"', body, re.MULTILINE)
    assert re.search(r'^\s*billing_mode\s*=\s*"PAY_PER_REQUEST"', body, re.MULTILINE)
    assert re.search(r'^\s*hash_key\s*=\s*"pk"', body, re.MULTILINE)
    top_level = re.sub(r"global_secondary_index\s*\{.*?\n  \}", "", body, flags=re.DOTALL)
    assert not re.search(r"^\s*range_key\s*=", top_level, re.MULTILINE)
    assert re.search(r"point_in_time_recovery\s*\{\s*enabled\s*=\s*true\s*\}", body)
    assert re.search(r"server_side_encryption\s*\{\s*enabled\s*=\s*true\s*\}", body)
    assert re.search(r'ttl\s*\{\s*attribute_name\s*=\s*"ttl"\s*enabled\s*=\s*true\s*\}', body)

    attributes = dict(re.findall(r'attribute\s*\{\s*name\s*=\s*"(\w+)"\s*type\s*=\s*"(\w)"\s*\}', body))
    assert attributes == {
        "pk": "S",
        "kind": "S",
        "status": "S",
        "created_at": "S",
        "isb_lease_id": "S",
        "pending_notice": "S",
    }

    indexes = {}
    for gsi in re.findall(r"global_secondary_index\s*\{(.*?)\n  \}", body, re.DOTALL):
        name = re.search(r'name\s*=\s*"([\w-]+)"', gsi).group(1)
        hash_key = re.search(r'hash_key\s*=\s*"(\w+)"', gsi).group(1)
        range_key = re.search(r'range_key\s*=\s*"(\w+)"', gsi)
        projection = re.search(r'projection_type\s*=\s*"(\w+)"', gsi).group(1)
        indexes[name] = (hash_key, range_key.group(1) if range_key else None, projection)
    assert indexes == {
        "kind-status-index": ("kind", "status", "ALL"),
        "kind-created-index": ("kind", "created_at", "ALL"),
        "isb-lease-index": ("isb_lease_id", None, "ALL"),
        "pending-notice-index": ("pending_notice", None, "ALL"),
    }


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_function_sets_the_table_env_var_from_the_resource(function_name):
    filename = FUNCTIONS[function_name][0]

    assert ENV_VAR in env_names(tf_text(filename), function_name)
    assert re.search(
        rf"^\s*{ENV_VAR}\s*=\s*{re.escape(TABLE_REF)}\.name\s*$",
        env_block(tf_text(filename), function_name),
        re.MULTILINE,
    )


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_entrypoint_manifest_requires_the_table_env_var(function_name):
    dotted = FUNCTIONS[function_name][1]

    assert ENV_VAR in all_manifests()[dotted].required_env


def test_no_function_outside_the_matrix_sets_the_env_var():
    """The GitHub JIT workers and every other function must not carry it: an env
    var on a function whose closure never reads it is a lie to the next reviewer."""
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', stripped):
            if name in FUNCTIONS or "environment {" not in block(stripped, "aws_lambda_function", name):
                continue
            assert ENV_VAR not in env_names(text, name), f"{filename}:{name} sets {ENV_VAR}"
