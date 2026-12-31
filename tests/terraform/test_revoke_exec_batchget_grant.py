"""F3 PR 1: the publisher's consistent read needs dynamodb:BatchGetItem on the Accounts table.

The writer runs in the revoke Lambda under aws_iam_role.revoke_exec, which had every
DynamoDB action it needed except BatchGetItem. The grant is one statement, scoped to
the Accounts table ARN only (no index, no other table). Main and every other role get
no new permission. Comments stripped and every assertion bounded to one resource block
(tests/terraform/_hcl.py RULES 1/2).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import all_tf_text, block, no_comments, policy_statements, tf_text

ACTION = "dynamodb:BatchGetItem"


def _revoke_statements() -> list[str]:
    body = no_comments(block(tf_text("grant_worker.tf"), "aws_iam_role_policy", "revoke_exec"))
    return policy_statements(body)


def _list_items(statement: str, key: str) -> list[str]:
    m = re.search(rf"{key}\s*=\s*\[([^\]]*)\]", statement)
    assert m, f"statement has no {key} list: {statement!r}"
    return [item.strip().strip('"') for item in m.group(1).split(",") if item.strip()]


def test_revoke_exec_gets_batchget_on_accounts_only():
    grants = [s for s in _revoke_statements() if ACTION in s]

    assert len(grants) == 1, f"expected exactly one BatchGetItem statement, found {len(grants)}"
    statement = grants[0]
    assert _list_items(statement, "Action") == [ACTION]
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert _list_items(statement, "Resource") == ["aws_dynamodb_table.accounts.arn"]
    assert "/index/" not in statement, "BatchGetItem needs the table ARN only, not an index ARN"


def test_batchget_appears_only_where_it_is_expected_in_the_whole_configuration():
    """The revoke_exec accounts statement, the five scim_groups grants in scim_groups_batch_get.tf, and the
    boundary's scim_users grant in trusted_authority.tf.

    A whole-configuration count, not one file: a grant added to any other role or file fails here even if
    it is written in a file this test does not name. The scim_groups grants are pinned per role by
    test_scim_groups_batch_get.py; this only keeps them out of every other file.
    """
    occurrences = {name: no_comments(text).count(ACTION) for name, text in all_tf_text().items()}
    assert {k: v for k, v in occurrences.items() if v} == {
        "grant_worker.tf": 1,
        "scim_groups_batch_get.tf": 5,
        "trusted_authority.tf": 1,
    }


def test_no_policy_grants_a_dynamodb_wildcard():
    """No dynamodb:* or dynamodb:<Prefix>* action exists in any .tf file at the base, so the count is zero."""
    wildcard = re.compile(r"dynamodb:[A-Za-z]*\*")
    hits = {name: wildcard.findall(no_comments(text)) for name, text in all_tf_text().items()}
    assert not {k: v for k, v in hits.items() if v}, hits


def test_main_role_gets_no_new_grant():
    main_policy = no_comments(block(tf_text("iam.tf"), "aws_iam_role_policy", "lambda_exec_policy"))
    assert ACTION not in main_policy
