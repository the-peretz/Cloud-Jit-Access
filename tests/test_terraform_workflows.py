"""Terraform contract tests for the approval-workflows table.

Parses the .tf sources rather than running terraform, matching
tests/test_terraform_scim.py, whose helpers this file re-uses verbatim rather
than re-deriving.

The failures these catch are the ones that only appear in production: a table
name that disagrees with src/config.py (the Lambda silently reads a different,
empty table -- so the ladder falls through and every workflow is a no-op with
no error anywhere), a missing Scan grant on lambda_exec (core.workflows reads
nothing, same silent no-op), and a GSI that means someone stopped believing
this table is small.
"""

import re
from pathlib import Path

from tests.test_terraform_security import _statements_granting

TERRAFORM_DIR = Path(__file__).parents[1] / "infrastructure" / "terraform"


def _read(name: str) -> str:
    return (TERRAFORM_DIR / name).read_text()


def _table_block(name: str) -> str:
    """One ``aws_dynamodb_table`` body, bounded by ITS OWN closing brace.

    Bounded on purpose: splitting only on the next `resource "aws_dynamodb_table"`
    marker would leak everything in between when this table is not the last
    one in the file -- including the next table group's leading comment block
    -- letting a LATER table's (or a comment's) content satisfy an assertion
    about THIS one. The resource body's own closing brace is unindented
    (`\\n}`), while every nested block inside it (`attribute { ... }`,
    `point_in_time_recovery { ... }`, etc.) closes on an indented `  }`, so
    splitting on the bare `\\n}` stops exactly at this resource's end.
    """
    dynamodb = _read("dynamodb.tf")
    after = dynamodb.split(f'resource "aws_dynamodb_table" "{name}"', maxsplit=1)[1]
    return after.split("\n}", maxsplit=1)[0]


def _iam_policy_block(name: str) -> str:
    """One ``aws_iam_role_policy`` body, bounded by the next resource of any kind.

    SEARCHES admin_write_cutover.tf AS WELL AS iam.tf. Blocker 1's staged
    cutover puts the general API's legacy workflow/config write grants in
    their own count-gated resource in that file, so a lookup that only read
    iam.tf would raise IndexError on ``api_legacy_admin_writes`` -- or, worse,
    a caller might "fix" that by dropping the assertion and lose the pin.
    """
    for filename in ("iam.tf", "admin_write_cutover.tf"):
        text = _read(filename)
        marker = f'resource "aws_iam_role_policy" "{name}"'
        if marker in text:
            return text.split(marker, maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
    raise AssertionError(f"no aws_iam_role_policy named {name!r} in iam.tf or admin_write_cutover.tf")


class TestWorkflowsTable:
    def test_key_schema_is_the_server_generated_workflow_id(self):
        from src.config import TABLE_DEFAULTS

        block = _table_block("workflows")
        assert f'name         = "{TABLE_DEFAULTS["workflows"]}"' in block
        assert 'hash_key     = "workflow_id"' in block

    def test_has_no_gsi(self):
        """Ordering is by `priority` in memory after a full scan, because the
        table is tens of rows. A GSI appearing here means someone stopped
        believing that -- and a priority-keyed index would need every reorder
        to be a consistent multi-row rewrite, which the /order route is not."""
        assert "global_secondary_index" not in _table_block("workflows")

    def test_has_no_ttl(self):
        """A workflow is authored, not expired. A TTL here would silently
        delete access rules."""
        assert "ttl" not in _table_block("workflows")

    def test_has_pitr(self):
        """A workflow row auto-approves access. Losing the table without PITR
        means an admin cannot prove what the rules were at grant time."""
        assert "point_in_time_recovery" in _table_block("workflows")

    def test_has_sse(self):
        assert "server_side_encryption" in _table_block("workflows")

    def test_is_pay_per_request(self):
        assert 'billing_mode = "PAY_PER_REQUEST"' in _table_block("workflows")


class TestTableNameMatchesTheCodeDefault:
    def test_the_resource_name_matches_config(self):
        """The failure this catches is silent: a rename in src/config.py that
        terraform never learns about means the Lambda reads a different, empty
        table -- the ladder falls through, every workflow is a no-op, and
        nothing logs an error."""
        from src.config import TABLE_DEFAULTS, TABLE_MAP

        assert f'name         = "{TABLE_DEFAULTS["workflows"]}"' in _table_block("workflows")
        assert TABLE_MAP["workflows"] == "WORKFLOWS_TABLE"


class TestApiRoleCanAuthorWorkflows:
    def test_api_policy_grants_the_READ_actions_and_the_writes_are_STAGED(self):
        """BLOCKER 1 (WRITE SIDE) SPLIT THIS PIN, IT DID NOT WEAKEN IT.

        It used to assert all four CRUD actions on ``api_policy`` because that
        role was the workflow authoring surface. It no longer is: authoring
        moved to the trusted boundary
        (``src/security/admin_workflows.py``), which writes the PROTECTED
        document and projects the public rows, and the router's four write
        routes now refuse with a named 409.

        The write grants did not simply vanish, which is why this is a split
        rather than a deletion. They live in
        ``aws_iam_role_policy.api_legacy_admin_writes``
        (admin_write_cutover.tf) while ``var.admin_write_cutover_stage < 2``,
        so an operator can grant the boundary, deploy, verify, and only then
        revoke -- Terraform guarantees no ordering between unrelated resources
        in one apply, and a same-apply swap has a window in which NEITHER role
        can write.

        So: the READ half must still be on ``api_policy`` (the console lists
        workflows from this Lambda and the AWS/Tencent/Alicloud submission
        path reads the rows), and the WRITE half must be on the staged
        resource and nowhere else. Asserting both is what keeps the migration
        checkable rather than described.
        """
        policy = _iam_policy_block("api_policy")
        for action in ("dynamodb:GetItem", "dynamodb:Scan"):
            statements = _statements_granting(policy, action)
            assert any("aws_dynamodb_table.workflows.arn" in statement for statement in statements), (
                f"no api_policy statement grants {action} on the workflows table -- the console's "
                "workflow list and the AWS submission path both read it from this role"
            )

        # The write half must NOT be here any more, or stage 2 would destroy
        # the staged resource and revoke nothing.
        for action in ("dynamodb:PutItem", "dynamodb:DeleteItem"):
            offenders = [
                statement
                for statement in _statements_granting(policy, action)
                if "aws_dynamodb_table.workflows.arn" in statement
            ]
            assert not offenders, (
                f"api_policy still grants {action} on workflows; the stage-2 revocation would "
                "then be a no-op because the grant survives outside the staged resource"
            )

        # ...and it must be present on the staged one, or stage 0/1 silently
        # breaks the surface this migration promised not to break.
        staged = _iam_policy_block("api_legacy_admin_writes")
        for action in ("dynamodb:PutItem", "dynamodb:DeleteItem"):
            assert any(
                "aws_dynamodb_table.workflows.arn" in statement for statement in _statements_granting(staged, action)
            ), f"the staged legacy policy does not grant {action} on workflows"

    def test_api_policy_does_not_grant_update_item_on_workflows(self):
        """put_workflow rewrites a whole VALIDATED row, which is what keeps
        the >=1-condition guard unbypassable. A partial UpdateItem could clear
        the last condition -- turning a targeted rule into one that
        auto-approves the entire organization -- without revalidating."""
        policy = _iam_policy_block("api_policy")
        workflow_statements = [
            statement
            for statement in _statements_granting(policy, "dynamodb:UpdateItem")
            if "aws_dynamodb_table.workflows.arn" in statement
        ]
        assert not workflow_statements, "an api_policy statement grants UpdateItem on the workflows table"


class TestMainLambdaCanReadButNotWriteWorkflows:
    def test_lambda_exec_policy_can_scan_workflows(self):
        """The main Lambda evaluates the ladder at submit
        (submission_delivery._resolve_submission_snapshot -> core.workflows),
        which Scans (there is no GSI and no keyed access pattern -- see
        dynamodb.tf). Asserting the table ARN merely appears somewhere in the
        policy would also pass if the grant were narrowed to a keyed action
        such as GetItem, which does not cover core.workflows' actual access
        pattern: without Scan specifically, core.workflows reads nothing, the
        ladder falls through, and every workflow is a silent no-op in
        production while every test stays green."""
        policy = _iam_policy_block("lambda_exec_policy")
        statements = _statements_granting(policy, "dynamodb:Scan")
        assert any("aws_dynamodb_table.workflows.arn" in statement for statement in statements), (
            "no lambda_exec_policy statement grants dynamodb:Scan on the workflows table"
        )

    def test_lambda_exec_policy_never_writes_workflows(self):
        """The Slack bot applies rules; it must never author one."""
        policy = _iam_policy_block("lambda_exec_policy")
        for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"):
            offending = [
                statement
                for statement in _statements_granting(policy, action)
                if "aws_dynamodb_table.workflows.arn" in statement
            ]
            assert not offending, f"a lambda_exec_policy statement grants {action} on the workflows table"


def _workflows_table_assignments(name: str) -> int:
    """Count real ``WORKFLOWS_TABLE = ...`` env assignments in a .tf file.

    Deliberately NOT ``text.count("WORKFLOWS_TABLE")``. That form counts the
    string ANYWHERE, including inside a comment -- and lambda.tf carries two
    comments naming the variable to explain why it is deliberately absent. A
    raw count therefore reported "2 assignments" for a file with zero, so the
    guard passed while asserting the opposite of the shipped configuration.
    Anchoring on the assignment operator makes this a fact about the config
    rather than a fact about the prose around it.
    """
    return len(re.findall(r"^\s*WORKFLOWS_TABLE\s*=", _read(name), flags=re.MULTILINE))


class TestTableIsWiredIntoEveryFunction:
    def test_only_the_api_function_receives_the_table_name(self):
        """The API function reads and writes the table through api_v1.tf and
        carries the env var explicitly.

        Main and revoke deliberately do NOT: ``src/config.py``'s
        ``TABLE_DEFAULTS["workflows"]`` already resolves the same
        "CloudAccess-Workflows" name this HCL creates, so the variable would
        buy nothing there -- while costing a version publish on
        ``aws_lambda_function.main``, which carries ``publish = true`` with
        Provisioned Concurrency pinned to its ``live`` alias. That would put
        ``main`` in the terraform plan, the exact condition CLAUDE.md tells
        the operator to abort the apply on. Pinning the ABSENCE is what keeps
        a future "wire it everywhere for consistency" edit from silently
        reintroducing that hazard.

        The fallback-goes-stale risk this originally guarded against is real,
        and is already covered where it belongs:
        ``TestTableNameMatchesTheCodeDefault`` above fails the build if the
        HCL name and ``TABLE_DEFAULTS["workflows"]`` ever diverge. That is the
        assertion main and revoke actually depend on now.
        """
        assert _workflows_table_assignments("api_v1.tf") == 1
        assert _workflows_table_assignments("lambda.tf") == 0
