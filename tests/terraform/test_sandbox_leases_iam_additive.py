"""The sandbox lease grants are PURE ADDITIONS to the release plan policy.

`scripts/plan_policy.py` (`_rule_expand_contract`) refuses a deploy that moves
image_digest in the same plan as the removal of an IAM statement, and it
compares WHOLE statements: widening an existing statement is a removal of the
old one (PR #93's failure). This task grants six roles access to a new table,
so the shape must be six new `aws_iam_role_policy` resources and nothing else.

The plan JSON below is hand-built, with no AWS call and no `terraform plan`
(CLAUDE.md: a laptop plan needs the live image digest). Its policy documents are
DERIVED from the real HCL of each new policy, so the fixture cannot drift from
the terraform it stands for, and it is run through the real `evaluate` and the
real CLI. The negative controls are what make the positive case mean something:
a brand-new resource can never trip the rule, so the same grant delivered the
wrong way (a widened statement, a deleted policy) must be refused.
"""

import json
import re
import subprocess
import sys

import pytest

from scripts.plan_policy import evaluate
from tests.terraform._hcl import REPO_ROOT, block, no_comments, policy_statements, tf_text
from tests.terraform.test_sandbox_leases_iam_matrix import (
    FUNCTIONS,
    TABLE_REF,
    _actions,
    _policies_attached_to,
    _role_of,
)

TABLE_ARN = "arn:aws:dynamodb:us-east-1:111122223333:table/CloudAccess-SandboxLeases"
OLD_DIGEST = "sha256:" + "1" * 64
NEW_DIGEST = "sha256:" + "2" * 64
IMAGE = "111122223333.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot@"


def _new_policy(function_name: str) -> tuple[str, dict]:
    """(policy resource name, the policy document it renders), from the real HCL."""
    role = _role_of(function_name)
    (match,) = [
        (name, body)
        for name, body in _policies_attached_to(role)
        if any(TABLE_REF in s for s in policy_statements(body))
    ]
    name, body = match
    (statement,) = policy_statements(body)
    resources = [TABLE_ARN]
    if "/index/*" in statement:
        resources.append(f"{TABLE_ARN}/index/*")
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": sorted(_actions(statement)), "Resource": resources}],
    }
    return name, document


def _change(address, type_, actions, before=None, after=None, name=None):
    return {
        "address": address,
        "type": type_,
        "name": name or address.split(".")[-1],
        "mode": "managed",
        "change": {"actions": actions, "before": before, "after": after},
    }


def _lambda_moves_digest():
    return [
        _change(
            f"aws_lambda_function.{name}",
            "aws_lambda_function",
            ["update"],
            before={"image_uri": IMAGE + OLD_DIGEST},
            after={"image_uri": IMAGE + NEW_DIGEST},
        )
        for name in FUNCTIONS
    ]


def _plan(extra):
    return {
        "format_version": "1.2",
        "resource_changes": [
            _change(
                "aws_dynamodb_table.sandbox_leases",
                "aws_dynamodb_table",
                ["create"],
                after={"name": "CloudAccess-SandboxLeases"},
            ),
            # The aliases are CodeDeploy's: a plan must never change them.
            *[
                _change(f"aws_lambda_alias.{name}_live", "aws_lambda_alias", ["no-op"], before={}, after={})
                for name in ("main", "api", "slack_boundary")
            ],
            *_lambda_moves_digest(),
            *extra,
        ],
        "configuration": {"root_module": {"resources": []}},
    }


def _creates():
    changes = []
    for function_name in sorted(FUNCTIONS):
        name, document = _new_policy(function_name)
        changes.append(
            _change(
                f"aws_iam_role_policy.{name}",
                "aws_iam_role_policy",
                ["create"],
                after={"policy": json.dumps(document), "role": _role_of(function_name)},
            )
        )
    return changes


def _rules(plan):
    return {v.rule for v in evaluate(plan)}


def _run_cli(plan, tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    return subprocess.run(
        [sys.executable, "-m", "scripts.plan_policy", "--plan-json", str(path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_each_function_gets_a_distinct_new_policy_resource():
    names = [_new_policy(function_name)[0] for function_name in FUNCTIONS]

    assert len(set(names)) == len(names) == 6


def test_the_derived_documents_carry_exactly_the_matrix_actions():
    """Guards the fixture itself: a derivation that read nothing would pass anything."""
    for function_name, (_file, _dotted, actions) in FUNCTIONS.items():
        document = _new_policy(function_name)[1]
        (statement,) = document["Statement"]
        assert set(statement["Action"]) == actions
        assert "dynamodb:Scan" not in statement["Action"]


def test_six_new_policies_beside_a_digest_move_pass_the_release_policy():
    plan = _plan(_creates())

    assert evaluate(plan) == []


def test_the_release_policy_cli_is_clean_for_the_new_shape(tmp_path):
    result = _run_cli(_plan(_creates()), tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "plan policy: clean" in result.stdout


def test_widening_an_existing_statement_instead_is_refused():
    """The negative control. The same access delivered by editing a role's existing
    statement is a removal of that statement, and the policy must refuse it."""
    before = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": ["arn:aws:dynamodb:::table/Old"]}
        ],
    }
    after = json.loads(json.dumps(before))
    after["Statement"][0]["Resource"].append(TABLE_ARN)
    widened = _change(
        "aws_iam_role_policy.grant_worker_exec",
        "aws_iam_role_policy",
        ["update"],
        before={"policy": json.dumps(before)},
        after={"policy": json.dumps(after)},
    )

    assert "expand_contract" in _rules(_plan([widened]))


def test_the_refusal_is_visible_through_the_cli(tmp_path):
    before = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "x:y", "Resource": "a"}]}
    after = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "x:y", "Resource": ["a", "b"]}]}
    widened = _change(
        "aws_iam_role_policy.revoke_exec",
        "aws_iam_role_policy",
        ["update"],
        before={"policy": json.dumps(before)},
        after={"policy": json.dumps(after)},
    )

    result = _run_cli(_plan([widened]), tmp_path)

    assert result.returncode == 1
    assert "expand_contract: aws_iam_role_policy.revoke_exec" in result.stdout


def test_deleting_a_policy_beside_the_digest_move_is_refused():
    deleted = _change(
        "aws_iam_role_policy.api_policy",
        "aws_iam_role_policy",
        ["delete"],
        before={"policy": json.dumps({"Statement": []})},
    )

    assert "expand_contract" in _rules(_plan([*_creates(), deleted]))


def test_a_changing_alias_is_refused():
    """The invariant from CLAUDE.md: a plan must never show aws_lambda_alias.*_live changing."""
    plan = _plan(_creates())
    plan["resource_changes"].append(
        _change("aws_lambda_alias.main_live", "aws_lambda_alias", ["delete", "create"], before={}, after={})
    )

    assert "stateful_destroy" in _rules(plan)


def test_the_real_terraform_declares_no_alias_change_of_its_own():
    """The new policies attach to roles, never to an alias or a function version."""
    for function_name in FUNCTIONS:
        name, _document = _new_policy(function_name)
        filename = next(
            f
            for f in ("iam.tf", "lambda.tf", "api_v1.tf", "grant_worker.tf", "agent_vending.tf", "trusted_authority.tf")
            if re.search(rf'resource\s+"aws_iam_role_policy"\s+"{name}"', tf_text(f))
        )
        body = block(no_comments(tf_text(filename)), "aws_iam_role_policy", name)
        assert "aws_lambda_alias" not in body
        assert "aws_lambda_function" not in body


@pytest.mark.parametrize("function_name", sorted(FUNCTIONS))
def test_the_fixture_policy_is_the_only_new_statement_for_its_role(function_name):
    """A second table statement on the role would be a second addition the fixture does not model."""
    role = _role_of(function_name)
    table_statements = [
        s for _name, body in _policies_attached_to(role) for s in policy_statements(body) if TABLE_REF in s
    ]

    assert len(table_statements) == 1
