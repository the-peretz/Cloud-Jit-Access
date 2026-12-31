"""Every role that Scans ``scim_groups`` also holds ``BatchGetItem`` on it.

Eligibility resolves the live group set by key (``dynamo.batch_get_scim_group_ids``). moto does not enforce
IAM and ``eligible_permissions`` returns ``[]`` on any exception, so a role that scans the table but cannot
BatchGetItem it would show up only as empty pickers in production.

The grant is a NEW standalone policy per role, never a widened statement: scripts/plan_policy.py counts a
widened statement as a removal and refuses a release that moves ``image_digest`` (see
test_isb_client_terraform.py's pinned pre-existing statements). The ``Scan`` grants stay: the SCIM listing
routes still use them, and removing one is an expand/contract change.
"""

import re

from tests.terraform._hcl import all_tf_text, no_comments, policy_statements

SCIM_GROUPS = "aws_dynamodb_table.scim_groups.arn"
_POLICY = re.compile(r'resource\s+"aws_iam_role_policy"\s+"(\w+)"\s*\{')
_ROLE = re.compile(r"\brole\s*=\s*(aws_iam_role\.\w+)\.id")


def _policies() -> list[tuple[str, str, str, list[str]]]:
    """(file, policy name, role, statements) for every aws_iam_role_policy with a Statement list."""
    found = []
    for filename, text in all_tf_text().items():
        body = no_comments(text)
        starts = [(m.group(1), m.start()) for m in _POLICY.finditer(body)]
        for index, (name, start) in enumerate(starts):
            end = starts[index + 1][1] if index + 1 < len(starts) else len(body)
            chunk = body[start:end]
            role = _ROLE.search(chunk)
            if not role or not re.search(r"Statement\s*=\s*\[", chunk):
                continue
            found.append((filename, name, role.group(1), policy_statements(chunk)))
    return found


def _roles_that_scan_scim_groups() -> dict[str, list[str]]:
    roles: dict[str, list[str]] = {}
    for _, name, role, statements in _policies():
        if any(SCIM_GROUPS in s and '"dynamodb:Scan"' in s for s in statements):
            roles.setdefault(role, []).append(name)
    return roles


def _roles_that_batch_get_scim_groups() -> set[str]:
    return {
        role
        for _, _, role, statements in _policies()
        if any(SCIM_GROUPS in s and '"dynamodb:BatchGetItem"' in s for s in statements)
    }


def test_the_enumeration_finds_every_known_scan_holder():
    assert _roles_that_scan_scim_groups() == {
        "aws_iam_role.lambda_exec": ["lambda_exec_policy"],
        "aws_iam_role.api_role": ["api_policy"],
        "aws_iam_role.revoke_exec": ["revoke_exec"],
        "aws_iam_role.slack_boundary_exec": ["slack_boundary_exec"],
        "aws_iam_role.github_authority_exec": ["github_authority_exec"],
    }


def test_every_role_that_scans_scim_groups_also_grants_batch_get():
    missing = set(_roles_that_scan_scim_groups()) - _roles_that_batch_get_scim_groups()
    assert not missing, sorted(missing)


def test_the_batch_get_grants_are_read_only_and_scoped_to_the_table():
    for _, name, _, statements in _policies():
        if not name.endswith("_scim_groups_batch_get"):
            continue
        assert len(statements) == 1, name
        flat = re.sub(r"\s+", "", statements[0])
        assert flat == 'Effect="Allow"Action=["dynamodb:BatchGetItem"]Resource=aws_dynamodb_table.scim_groups.arn', name


def test_the_scan_grants_are_still_there():
    assert len(_roles_that_scan_scim_groups()) == 5


def test_the_boundary_may_batch_get_the_users_the_group_routes_read():
    holders = {
        role
        for _, _, role, statements in _policies()
        if any("aws_dynamodb_table.scim_users.arn" in s and '"dynamodb:BatchGetItem"' in s for s in statements)
    }
    assert holders == {"aws_iam_role.slack_boundary_exec"}
