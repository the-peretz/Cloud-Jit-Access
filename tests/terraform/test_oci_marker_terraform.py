"""The de-provision marker table, its IAM and its environment variable (Oracle Cloud lane, Task 6).

| role                      | action on the marker table |
|---------------------------|----------------------------|
| grant_worker, main, api   | ConditionCheckItem         |
| revoke                    | PutItem                    |

Every grant is its OWN policy resource holding ONE statement, so ``scripts/plan_policy.py`` sees an addition and
never a widened statement. The grant worker also gets ``UpdateItem`` on ``access_requests`` (the stamp and the fenced
``-> granted`` transaction write the row from the worker), in a second separate resource beside its existing
``GetItem`` statement.
"""

import re
from pathlib import Path

import pytest

from src.core.manifest import all_manifests
from tests.terraform._hcl import all_tf_text, block, env_block, env_names, no_comments, policy_statements, tf_text

TABLE_REF = "aws_dynamodb_table.deprovision_markers"
TABLE_NAME = "CloudAccess-DeprovisionMarkers"
ENV_VAR = "DEPROVISION_MARKERS_TABLE"

#: terraform function -> (file, dotted entrypoint, role, the one action on the marker table)
FUNCTIONS = {
    "grant_worker": ("grant_worker.tf", "src.app_grant_worker", "grant_worker_exec", "dynamodb:ConditionCheckItem"),
    "main": ("lambda.tf", "src.app", "lambda_exec", "dynamodb:ConditionCheckItem"),
    "api": ("api_v1.tf", "src.api.handler", "api_role", "dynamodb:ConditionCheckItem"),
    "revoke": ("lambda.tf", "src.app_revoke", "revoke_exec", "dynamodb:PutItem"),
}


def _policies_attached_to(role: str) -> list[tuple[str, str]]:
    found = []
    for text in all_tf_text().values():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", name)
            if re.search(
                rf"^\s*role\s*=\s*aws_iam_role\.{re.escape(role)}(?:\[0\])?\.(?:id|name)\b", body, re.MULTILINE
            ):
                found.append((name, body))
    return found


def _statements_naming(role: str, needle: str) -> list[tuple[str, str, list[str]]]:
    found = []
    for name, body in _policies_attached_to(role):
        statements = policy_statements(body)
        found += [(name, s, statements) for s in statements if needle in s]
    return found


def _actions(statement: str) -> set[str]:
    match = re.search(r"Action\s*=\s*(\[.*?\]|\"[^\"]*\")", statement, re.DOTALL)
    assert match, f"statement has no Action: {statement}"
    return set(re.findall(r'"([\w*]+:[\w*]+|\*)"', match.group(1)))


def test_the_table_definition():
    body = block(no_comments(tf_text("dynamodb.tf")), "aws_dynamodb_table", "deprovision_markers")

    assert re.search(r'^\s*name\s*=\s*"CloudAccess-DeprovisionMarkers"', body, re.MULTILINE)
    assert re.search(r'^\s*billing_mode\s*=\s*"PAY_PER_REQUEST"', body, re.MULTILINE)
    assert re.search(r'^\s*hash_key\s*=\s*"email"', body, re.MULTILINE)
    assert not re.search(r"^\s*range_key\s*=", body, re.MULTILINE)
    assert re.findall(r'attribute\s*\{\s*name\s*=\s*"(\w+)"\s*type\s*=\s*"(\w)"\s*\}', body) == [("email", "S")]


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_role_holds_exactly_one_action_on_the_marker_table(function_name):
    _file, _dotted, role, action = FUNCTIONS[function_name]
    statements = _statements_naming(role, TABLE_REF)

    assert [_actions(s) for _p, s, _all in statements] == [{action}], f"{function_name} ({role})"


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_grant_is_one_statement_in_its_own_policy_resource(function_name):
    role = FUNCTIONS[function_name][2]
    ((policy, statement, siblings),) = _statements_naming(role, TABLE_REF)

    assert siblings == [statement], f"policy {policy} must hold nothing but the marker grant"
    assert "deprovision_marker" in policy
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert not re.search(r"\bCondition\s*=", statement)
    assert re.search(rf"Resource\s*=\s*{re.escape(TABLE_REF)}\.arn\s*$", statement.strip(), re.MULTILINE)


def test_no_other_role_names_the_marker_table():
    allowed = {role for _f, _d, role, _a in FUNCTIONS.values()}
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", name)
            if TABLE_REF not in body and TABLE_NAME not in body:
                continue
            role = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)\.", body, re.MULTILINE).group(1)
            assert role in allowed, f"{filename}:{name} grants the marker table to {role}"


def test_no_other_role_can_condition_check_or_put_the_table_by_wildcard():
    """A wildcard dynamodb grant would reach the table and dodge the per-statement scans above."""
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            for statement in policy_statements(block(stripped, "aws_iam_role_policy", name)):
                actions = _actions(statement)
                if not any(a.startswith("dynamodb:") or a == "*" for a in actions):
                    continue
                assert not re.search(r'Resource\s*=\s*"\*"', statement), f"{filename}:{name} grants dynamodb on *"
                assert "table/*" not in statement and "table/CloudAccess-*" not in statement, f"{filename}:{name}"


def test_nothing_outside_role_policies_env_and_the_table_itself_names_the_marker_table():
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        if TABLE_REF not in stripped:
            continue
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            stripped = stripped.replace(block(stripped, "aws_iam_role_policy", name), "")
        stripped = re.sub(rf"^\s*{ENV_VAR}\s*=\s*{re.escape(TABLE_REF)}\.name\s*$", "", stripped, flags=re.MULTILINE)
        assert TABLE_REF not in stripped, f"{filename} names the marker table outside a role policy or env var"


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
    configured = {
        name for name, (filename, *_rest) in FUNCTIONS.items() if ENV_VAR in env_names(tf_text(filename), name)
    }
    assert configured == set(FUNCTIONS)
    for filename, text in all_tf_text().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', no_comments(text)):
            if function in FUNCTIONS:
                continue
            body = block(no_comments(text), "aws_lambda_function", function)
            assert ENV_VAR not in body, f"{filename}:{function} must not see the marker table"


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_entrypoint_manifest_requires_the_env_var(function_name):
    dotted = FUNCTIONS[function_name][1]

    assert ENV_VAR in all_manifests()[dotted].required_env


def test_the_env_var_is_not_declared_not_derivable():
    """It becomes derivable once Task 7 imports the store; a NOT_DERIVABLE entry would then fail."""
    source = (Path(__file__).parent / "test_entrypoint_manifests.py").read_text()
    not_derivable = source.split("NOT_DERIVABLE = {", maxsplit=1)[1].split("\n}\n", maxsplit=1)[0]

    assert ENV_VAR not in not_derivable


def test_the_grant_worker_updates_access_requests_in_its_own_statement_and_keeps_its_get():
    role = "grant_worker_exec"
    statements = _statements_naming(role, "aws_dynamodb_table.access_requests.arn")

    by_actions = {frozenset(_actions(s)): (policy, siblings) for policy, s, siblings in statements}
    # Query is the status-index read for the existing-assignment check, again in a statement of its own.
    assert set(by_actions) == {
        frozenset({"dynamodb:GetItem"}),
        frozenset({"dynamodb:UpdateItem"}),
        frozenset({"dynamodb:Query"}),
    }
    policy, siblings = by_actions[frozenset({"dynamodb:UpdateItem"})]
    assert len(siblings) == 1, f"policy {policy} must hold nothing but the UpdateItem grant"
    assert policy != "grant_worker_exec"
