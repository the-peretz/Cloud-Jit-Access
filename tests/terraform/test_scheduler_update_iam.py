"""Plan 2 Task 2 fix round 2: `scheduler:UpdateSchedule` for the re-cap of a reused revocation schedule.

`update_revocation_schedule` (src/services/scheduler.py) replaces a live schedule in place, so the roles that
run `approve` need `scheduler:UpdateSchedule` beside the `CreateSchedule` they already hold. Every grant is a
NEW standalone `aws_iam_role_policy`, never a widened statement: scripts/plan_policy.py counts a widened
statement as a removal and refuses a deploy that moves image_digest.

The three roles are exactly those that hold `scheduler:CreateSchedule` today and whose entrypoints reach
`core/approvals.py` (main, api, revoke). The Slack boundary's closure reaches approvals too, but its role holds
no scheduler permission at all and this change does not give it one.
"""

import re

import pytest

from scripts.plan_policy import evaluate
from tests.terraform._hcl import all_tf_text, block, no_comments, policy_statements, tf_text

UPDATE_POLICIES = {
    "lambda_exec_scheduler_update": ("iam.tf", "aws_iam_role.lambda_exec"),
    "api_scheduler_update": ("iam.tf", "aws_iam_role.api_role"),
    "revoke_scheduler_update": ("grant_worker.tf", "aws_iam_role.revoke_exec"),
}
GROUP_ARN = 'Resource="arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"'
UPDATE_STATEMENT = 'Effect="Allow"Action=["scheduler:UpdateSchedule"]' + GROUP_ARN
CREATE_STATEMENT = (
    'Effect="Allow"Action=["scheduler:CreateSchedule","scheduler:DeleteSchedule","scheduler:GetSchedule"]' + GROUP_ARN
)
PASS_ROLE = 'Effect="Allow"Action=["iam:PassRole"]Resource=aws_iam_role.scheduler_role.arn'
#: The policy that already holds the create grant (and the PassRole an update needs) for each role.
CREATE_POLICY = {
    "aws_iam_role.lambda_exec": ("iam.tf", "lambda_exec_policy"),
    "aws_iam_role.api_role": ("iam.tf", "api_policy"),
    "aws_iam_role.revoke_exec": ("grant_worker.tf", "revoke_exec"),
}


def _statements(filename, resource_name):
    body = block(no_comments(tf_text(filename)), "aws_iam_role_policy", resource_name)
    return [re.sub(r"\s+", "", s) for s in policy_statements(body)]


def _body(filename, resource_name):
    return block(no_comments(tf_text(filename)), "aws_iam_role_policy", resource_name)


@pytest.mark.parametrize("name", sorted(UPDATE_POLICIES))
def test_each_update_grant_is_its_own_resource_with_exactly_one_scoped_statement(name):
    filename, _role = UPDATE_POLICIES[name]
    assert _statements(filename, name) == [UPDATE_STATEMENT]


@pytest.mark.parametrize("name", sorted(UPDATE_POLICIES))
def test_each_update_grant_is_attached_to_the_role_that_runs_approve(name):
    filename, role = UPDATE_POLICIES[name]
    assert re.search(rf"role\s*=\s*{re.escape(role)}\.id", _body(filename, name))


@pytest.mark.parametrize("role", sorted(CREATE_POLICY))
def test_the_create_and_passrole_statements_beside_it_are_untouched(role):
    """UpdateSchedule needs the same PassRole as CreateSchedule on Target.RoleArn: already held, not edited."""
    statements = _statements(*CREATE_POLICY[role])
    assert CREATE_STATEMENT in statements
    assert PASS_ROLE in statements
    assert not any("UpdateSchedule" in s for s in statements), (
        "UpdateSchedule must be a NEW resource, not a widened statement"
    )


def test_no_other_policy_grants_update_schedule():
    holders = []
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for match in re.finditer(r'resource "aws_iam_role_policy" "([^"]+)"', stripped):
            if "scheduler:UpdateSchedule" in block(stripped, "aws_iam_role_policy", match.group(1)):
                holders.append(match.group(1))
    assert sorted(holders) == sorted(UPDATE_POLICIES)


def test_the_policy_names_do_not_collide_with_existing_ones():
    names = []
    for text in all_tf_text().values():
        names += re.findall(r'resource "aws_iam_role_policy" "([^"]+)"', no_comments(text))
    assert len(names) == len(set(names))


def _digest_move():
    image = "900000001001.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot@sha256:"
    return {
        "address": "aws_lambda_function.main",
        "type": "aws_lambda_function",
        "name": "main",
        "mode": "managed",
        "change": {
            "actions": ["update"],
            "before": {"image_uri": image + "1" * 64},
            "after": {"image_uri": image + "2" * 64},
        },
    }


def _create(address, after):
    resource_type, name = address.split(".")
    return {
        "address": address,
        "type": resource_type,
        "name": name,
        "mode": "managed",
        "change": {"actions": ["create"], "before": None, "after": after},
    }


def test_creating_the_update_policies_beside_a_digest_move_trips_no_release_rule():
    plan = {
        "resource_changes": [
            _digest_move(),
            *[_create(f"aws_iam_role_policy.{name}", {"name": name, "policy": "{}"}) for name in UPDATE_POLICIES],
        ]
    }
    violations = [v for v in evaluate(plan, legacy_image_uri="warn") if v.address.endswith("scheduler_update")]
    assert violations == []


def test_widening_the_create_statement_instead_is_still_refused():
    """The control: the shape this change avoids really is refused, so the test above is not vacuous."""
    old = '{"Effect":"Allow","Action":["scheduler:CreateSchedule"],"Resource":"g"}'
    widened = '{"Effect":"Allow","Action":["scheduler:CreateSchedule","scheduler:UpdateSchedule"],"Resource":"g"}'
    policy = {
        "address": "aws_iam_role_policy.revoke_exec",
        "type": "aws_iam_role_policy",
        "name": "revoke_exec",
        "mode": "managed",
        "change": {
            "actions": ["update"],
            "before": {"policy": '{"Version":"2012-10-17","Statement":[' + old + "]}"},
            "after": {"policy": '{"Version":"2012-10-17","Statement":[' + widened + "]}"},
        },
    }
    violations = evaluate({"resource_changes": [_digest_move(), policy]}, legacy_image_uri="warn")
    assert ("expand_contract", "aws_iam_role_policy.revoke_exec") in {(v.rule, v.address) for v in violations}
