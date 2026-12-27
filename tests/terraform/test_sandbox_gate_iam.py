"""The sandbox gate reads the ACCOUNT row (a consistent GetItem) before the grant
worker assigns a role and before agent-vend mints credentials.

Nothing else pins this: the entrypoint-manifest test checks the ACCOUNTS_TABLE
env var only. Dropping the grant from either role in an IAM tidy-up would leave
CI green while every aws worker grant (AccessDenied -> Transient -> internal_error)
and every aws agent vend failed closed in production.

Both roles stay READ-ONLY on the catalog: neither may write the accounts table.
"""

import re

import pytest

from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments, policy_statements, tf_text

ACCOUNTS_ARN = "aws_dynamodb_table.accounts.arn"
WRITE_ACTIONS = {
    "dynamodb:PutItem",
    "dynamodb:UpdateItem",
    "dynamodb:DeleteItem",
    "dynamodb:BatchWriteItem",
    "dynamodb:*",
}


def _policy(filename: str, resource_name: str) -> str:
    return _block(no_comments(tf_text(filename)), "aws_iam_role_policy", resource_name)


@pytest.mark.parametrize(
    "filename,resource_name",
    [("grant_worker.tf", "grant_worker_exec"), ("agent_vending.tf", "agent_vend_exec")],
)
def test_the_role_can_get_item_on_the_accounts_table_and_nothing_more(filename, resource_name):
    # ANY statement may carry the grant; the one-resource shape is pinned below.
    statements = [s for s in policy_statements(_policy(filename, resource_name)) if ACCOUNTS_ARN in s]

    assert statements, f"{resource_name} has no statement naming {ACCOUNTS_ARN}: the sandbox gate read is denied"
    granted: set[str] = set()
    for statement in statements:
        granted.update(re.findall(r'"(dynamodb:[\w*]+)"', statement))

    assert "dynamodb:GetItem" in granted, f"{resource_name} must grant dynamodb:GetItem on the accounts table"
    assert not granted & WRITE_ACTIONS, f"{resource_name} must never write the accounts table: {sorted(granted)}"


@pytest.mark.parametrize(
    "filename,resource_name",
    [("grant_worker.tf", "grant_worker_exec"), ("agent_vending.tf", "agent_vend_exec")],
)
def test_the_accounts_grant_is_its_own_statement_naming_no_other_resource(filename, resource_name):
    """Widening an existing statement's Resource list is a REMOVAL of the old
    statement to scripts/plan_policy.py, which refused PR #93's deploy. The
    accounts GetItem must be a separate statement so the old ones stay intact."""
    statements = [s for s in policy_statements(_policy(filename, resource_name)) if ACCOUNTS_ARN in s]

    assert len(statements) == 1, f"{resource_name}: exactly one statement should name {ACCOUNTS_ARN}"
    arns = re.findall(r"aws_dynamodb_table\.\w+\.arn", statements[0])
    assert arns == [ACCOUNTS_ARN], f"{resource_name}: the accounts grant shares a statement with {arns}"
    assert re.findall(r'"([\w:*]+:[\w*]+)"', statements[0]) == ["dynamodb:GetItem"]
