"""The lane baseline table, its IAM and its env var (GCP plan Task 10).

| role         | actions on the table |
|--------------|----------------------|
| grant_worker | GetItem, PutItem     |
| revoke       | GetItem, DeleteItem  |

Each grant is its OWN policy resource holding ONE statement (scripts/plan_policy.py counts a widened statement as a
removal), and only these two functions see the variable.
"""

import re

import pytest

from src.core.manifest import all_manifests
from tests.terraform._hcl import all_tf_text, block, env_block, env_names, no_comments, policy_statements, tf_text

TABLE_REF = "aws_dynamodb_table.lane_baselines"
ENV_VAR = "LANE_BASELINES_TABLE"

#: terraform function -> (file, dotted entrypoint, role, policy resource, actions)
FUNCTIONS = {
    "grant_worker": (
        "grant_worker.tf",
        "src.app_grant_worker",
        "grant_worker_exec",
        "grant_worker_lane_baselines",
        {"dynamodb:GetItem", "dynamodb:PutItem"},
    ),
    "revoke": (
        "lambda.tf",
        "src.app_revoke",
        "revoke_exec",
        "revoke_lane_baselines",
        {"dynamodb:GetItem", "dynamodb:DeleteItem"},
    ),
}


def _actions(statement: str) -> set[str]:
    match = re.search(r"Action\s*=\s*(\[.*?\]|\"[^\"]*\")", statement, re.DOTALL)
    assert match, statement
    return set(re.findall(r'"([\w*]+:[\w*]+|\*)"', match.group(1)))


def test_the_table_definition():
    body = block(no_comments(tf_text("dynamodb.tf")), "aws_dynamodb_table", "lane_baselines")

    assert re.search(r'^\s*name\s*=\s*"CloudAccess-LaneBaselines"', body, re.MULTILINE)
    assert re.search(r'^\s*billing_mode\s*=\s*"PAY_PER_REQUEST"', body, re.MULTILINE)
    assert re.search(r'^\s*hash_key\s*=\s*"request_id"', body, re.MULTILINE)
    assert not re.search(r"^\s*range_key\s*=", body, re.MULTILINE)
    assert re.findall(r'attribute\s*\{\s*name\s*=\s*"(\w+)"\s*type\s*=\s*"(\w)"\s*\}', body) == [("request_id", "S")]
    assert re.search(r'ttl\s*\{[^}]*attribute_name\s*=\s*"expires_at_epoch"[^}]*enabled\s*=\s*true', body, re.DOTALL)


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_grant_is_one_statement_in_its_own_policy_resource(function_name):
    _file, _dotted, role, policy, actions = FUNCTIONS[function_name]
    body = block(no_comments(all_text()), "aws_iam_role_policy", policy)

    assert re.search(rf"^\s*role\s*=\s*aws_iam_role\.{role}\.id\b", body, re.MULTILINE)
    (statement,) = policy_statements(body)
    assert _actions(statement) == actions
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert not re.search(r"\bCondition\s*=", statement)
    assert re.search(rf"Resource\s*=\s*{re.escape(TABLE_REF)}\.arn\s*$", statement.strip(), re.MULTILINE)


def all_text() -> str:
    return "\n".join(all_tf_text().values())


def test_no_other_role_policy_names_the_table():
    allowed = {policy for *_rest, policy, _a in FUNCTIONS.values()}
    stripped = no_comments(all_text())
    for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
        body = block(stripped, "aws_iam_role_policy", name)
        if TABLE_REF in body or "CloudAccess-LaneBaselines" in body:
            assert name in allowed, f"{name} grants the baseline table"


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_function_sets_the_env_var_from_the_resource(function_name):
    filename = FUNCTIONS[function_name][0]

    assert ENV_VAR in env_names(tf_text(filename), function_name)
    assert re.search(
        rf"^\s*{ENV_VAR}\s*=\s*{re.escape(TABLE_REF)}\.name\s*$",
        env_block(tf_text(filename), function_name),
        re.MULTILINE,
    )


def test_no_other_function_gets_the_env_var():
    for filename, text in all_tf_text().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', no_comments(text)):
            if function in FUNCTIONS:
                continue
            assert ENV_VAR not in block(no_comments(text), "aws_lambda_function", function), f"{filename}:{function}"


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_entrypoint_manifest_requires_the_env_var(function_name):
    assert ENV_VAR in all_manifests()[FUNCTIONS[function_name][1]].required_env


def test_only_those_two_manifests_require_it():
    assert {d for d, m in all_manifests().items() if ENV_VAR in m.required_env} == {v[1] for v in FUNCTIONS.values()}
