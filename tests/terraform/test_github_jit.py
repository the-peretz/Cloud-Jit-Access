"""Terraform invariants for the GitHub JIT protected storage layer (plan
Task 4; design sections 3 and 4).

The boundary these tests defend: "DynamoDB GitHub authority and entitlement
tables are separate from public-writable request/projection tables. Public
handlers cannot write authorization, baseline, expiry, lease, revocation, or
identity-mapping state" (design section 3).

Text/regex assertions over the HCL, following the established pattern in
tests/test_terraform_security.py and tests/terraform/test_grant_worker_terraform.py
-- they run offline with no AWS credentials, which is the only way any of
this is verifiable here. The negative IAM tests below are the point of the
whole task, not a formality: they are written as ABSENCE-across-every-file
and SET-EQUALITY checks rather than denylists, so a newly added grant that
nobody reviewed fails them.
"""

import re
from fnmatch import fnmatchcase

import pytest

from src.config import TABLE_DEFAULTS, TABLE_MAP
from src.github_jit.team_entitlement_store import DUE_INDEX_NAME, SUBJECT_INDEX_NAME
from tests.terraform._hcl import TERRAFORM_DIR
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments as _no_comments
from tests.test_terraform_security import _statements_granting

#: Every store table this task introduces, by Terraform resource name.
GITHUB_TABLES = (
    "github_authority",
    "github_entitlements",
    "github_catalog",
    "github_authority_audit",
    "github_team_entitlements",
)

#: The internet-facing execution roles. Neither may touch any GitHub table.
PUBLIC_ROLE_POLICIES = (
    ("iam.tf", "lambda_exec_policy"),
    ("iam.tf", "lambda_exec_worker_invoke"),
    ("iam.tf", "api_policy"),
    ("iam.tf", "api_worker_invoke"),
)


def _github_jit_tf() -> str:
    return (TERRAFORM_DIR / "github_jit.tf").read_text()


def _trusted_authority_tf() -> str:
    return (TERRAFORM_DIR / "trusted_authority.tf").read_text()


def _table_block(name: str) -> str:
    return _block(_github_jit_tf(), "aws_dynamodb_table", name)


def _policy_block(name: str) -> str:
    return _block(_github_jit_tf(), "aws_iam_role_policy", name)


def _named_policy(file_name: str, name: str) -> str:
    return _block((TERRAFORM_DIR / file_name).read_text(), "aws_iam_role_policy", name)


# ---------------------------------------------------------------------------
# The tables exist, are durable, and are wired to src/config.py
# ---------------------------------------------------------------------------


def test_every_github_table_exists_in_its_own_file():
    """Separate FILE as well as separate tables: dynamodb.tf holds the
    public-writable request/projection tables, and mixing the authority
    tables in there is how a future edit accidentally grants the public
    roles access to them alongside a neighbouring table."""
    dynamodb_tf = (TERRAFORM_DIR / "dynamodb.tf").read_text()
    for table in GITHUB_TABLES:
        assert f'resource "aws_dynamodb_table" "{table}"' in _github_jit_tf()
        assert table not in dynamodb_tf


def test_durable_authority_tables_have_pitr_and_deletion_protection():
    """Decision 7. The authority/entitlement records are the only proof of
    what access was authorized and what baseline must be restored; losing
    the table loses the ability to safely revoke."""
    for table in GITHUB_TABLES:
        block = _table_block(table)
        assert re.search(r"point_in_time_recovery\s*\{\s*enabled\s*=\s*true", block), table
        assert "deletion_protection_enabled = true" in block, table
        assert re.search(r"server_side_encryption\s*\{\s*enabled\s*=\s*true", block), table


def test_no_github_table_configures_a_ttl_at_all():
    """Decision 5: TTL is retention only, NEVER the expiry engine. DynamoDB
    deletes TTL rows on a best-effort basis up to 48 hours late, so an expiry
    driven by TTL would leave GitHub access live for days.

    Asserted as total absence rather than as a naming rule. The naming rule
    was satisfiable by a TTL on an attribute nothing ever writes -- which is
    what an earlier cut shipped: a decorative retention claim, and a test
    that passed by checking a no-op. Absence cannot be satisfied vacuously,
    and it matches dynamodb.tf's compliance audit_log table, which has PITR
    and no TTL either (design section 7: "use existing retention policies").
    """
    # Matches a real HCL `ttl { ... }` block, not the word in a comment --
    # the file explains at length WHY there is no TTL, and a bare substring
    # check would be satisfied only by deleting that explanation.
    assert not re.search(r"^\s*ttl\s*\{", _github_jit_tf(), re.MULTILINE)


def test_the_table_names_agree_with_src_config():
    """src/config.py:10-53's TABLE_MAP/TABLE_DEFAULTS convention. get_table_name
    falls back to TABLE_DEFAULTS, so a divergence here means the Lambda
    silently reads a table that does not exist."""
    for logical, resource in (
        ("github_authority", "github_authority"),
        ("github_entitlements", "github_entitlements"),
        ("github_catalog", "github_catalog"),
        ("github_authority_audit", "github_authority_audit"),
        ("github_team_entitlements", "github_team_entitlements"),
    ):
        assert logical in TABLE_MAP, logical
        assert f'name         = "{TABLE_DEFAULTS[logical]}"' in _table_block(resource), logical


def test_the_due_index_is_sharded_and_keys_only():
    """Decision 3 (one GSI creation per apply) plus decision 6 (GSIs are
    eventually consistent). ONE index serves every future consumer:
    - Task 16 verifies durable expiry delivery,
    - Task 19 sweeps overdue expiries,
    - Task 20 recovers stale leases and quarantined ambiguous writes.
    KEYS_ONLY is the structural half of decision 6 -- there is no attribute
    on the index to act on, so a sweep MUST re-read consistently."""
    block = _table_block("github_entitlements")
    index = block.split("global_secondary_index", maxsplit=1)[1].split("\n  }", maxsplit=1)[0]

    assert 'name            = "due-index"' in index
    assert 'hash_key        = "due_shard"' in index
    assert 'range_key       = "due_at"' in index
    assert 'projection_type = "KEYS_ONLY"' in index
    # due_at is epoch-seconds N, not an ISO string: range comparisons over
    # ISO strings only behave with identical fixed-width offsets.
    assert re.search(r'name\s*=\s*"due_at"\s*\n\s*type\s*=\s*"N"', block)


def test_the_entitlement_table_declares_exactly_one_secondary_index():
    """AWS allows only ONE GSI creation per apply. Later tasks must REUSE
    due-index rather than each adding another, so this count is pinned."""
    assert _table_block("github_entitlements").count("global_secondary_index") == 1


# ---------------------------------------------------------------------------
# The team membership table and queues
# ---------------------------------------------------------------------------

TEAM_QUEUES = ("github_team_grant", "github_team_grant_dlq", "github_team_revoke", "github_team_revoke_dlq")
TEAM_ALARMS = (
    "github_team_grant_dlq_depth",
    "github_team_revoke_dlq_depth",
    "github_team_grant_queue_age",
    "github_team_revoke_queue_age",
)


def test_the_team_table_has_both_indexes():
    block = _no_comments(_table_block("github_team_entitlements"))
    indexes = {
        re.search(r'name\s*=\s*"([^"]+)"', body).group(1): body
        for body in re.findall(r"global_secondary_index\s*\{([^}]*)\}", block)
    }
    types = dict(re.findall(r'attribute\s*\{\s*name\s*=\s*"(\w+)"\s*type\s*=\s*"(\w)"', block))

    assert re.search(r'hash_key\s*=\s*"pk"', block) and re.search(r'range_key\s*=\s*"sk"', block)
    assert types == {"pk": "S", "sk": "S", "due_shard": "S", "due_at": "N", "github_user_id": "S", "grant_id": "S"}
    assert set(indexes) == {DUE_INDEX_NAME, SUBJECT_INDEX_NAME}
    for name, hash_key, range_key in (
        (DUE_INDEX_NAME, "due_shard", "due_at"),
        (SUBJECT_INDEX_NAME, "github_user_id", "grant_id"),
    ):
        assert re.search(rf'hash_key\s*=\s*"{hash_key}"', indexes[name]), name
        assert re.search(rf'range_key\s*=\s*"{range_key}"', indexes[name]), name
        assert re.search(r'projection_type\s*=\s*"KEYS_ONLY"', indexes[name]), name
    assert "count" not in block


def test_team_queue_visibility():
    for queue, seconds in (("github_team_grant", 600), ("github_team_revoke", 360)):
        block = _no_comments(_block(_github_jit_tf(), "aws_sqs_queue", queue))
        assert re.search(rf"visibility_timeout_seconds\s*=\s*{seconds}\b", block), queue
        assert re.search(rf"aws_sqs_queue\.{queue}_dlq\[0\]\.arn", block), queue
        assert re.search(r"maxReceiveCount\s*=\s*5\b", block), queue


def test_the_team_queues_are_encrypted_and_dead_letters_are_kept_14_days():
    for queue in TEAM_QUEUES:
        block = _no_comments(_block(_github_jit_tf(), "aws_sqs_queue", queue))
        assert re.search(r"sqs_managed_sse_enabled\s*=\s*true", block), queue
        if queue.endswith("_dlq"):
            assert re.search(r"message_retention_seconds\s*=\s*1209600\b", block), queue


def test_no_team_resource_is_gated_on_the_team_flag():
    """Infrastructure is never gated on the team flag, only on the worker flag."""
    counts = [line for line in _no_comments(_github_jit_tf()).splitlines() if line.strip().startswith("count")]
    assert not [line for line in counts if "flag_github_jit_team_requests" in line]

    for resource_type, names in (("aws_sqs_queue", TEAM_QUEUES), ("aws_cloudwatch_metric_alarm", TEAM_ALARMS)):
        for name in names:
            block = _no_comments(_block(_github_jit_tf(), resource_type, name))
            assert re.search(r"count\s*=\s*var\.flag_github_jit_workers_enabled \? 1 : 0\n", block), name


def test_the_team_outputs_are_exported_and_survive_a_zero_count():
    outputs = _no_comments((TERRAFORM_DIR / "outputs.tf").read_text())
    for name, value in (
        ("github_jit_team_entitlements_table_arn", "aws_dynamodb_table.github_team_entitlements.arn"),
        ("github_jit_team_grant_queue_url", 'try(aws_sqs_queue.github_team_grant[0].url, "")'),
        ("github_jit_team_revoke_queue_url", 'try(aws_sqs_queue.github_team_revoke[0].url, "")'),
    ):
        assert value in _block_of_output(outputs, name), name


def _block_of_output(outputs: str, name: str) -> str:
    assert f'output "{name}"' in outputs, name
    return outputs.split(f'output "{name}"', maxsplit=1)[1].split("\n}", maxsplit=1)[0]


# ---------------------------------------------------------------------------
# THE NEGATIVE IAM TESTS -- the point of this task
# ---------------------------------------------------------------------------


def test_no_public_role_policy_references_any_github_table():
    """The strongest form available to a text assertion: the GitHub tables
    are not mentioned ANYWHERE in the internet-facing roles' policies. Not a
    denylist of actions -- a grant of any action at all would fail this."""
    for file_name, policy_name in PUBLIC_ROLE_POLICIES:
        policy = _named_policy(file_name, policy_name)
        for table in GITHUB_TABLES:
            assert f"aws_dynamodb_table.{table}" not in policy, (policy_name, table)
        assert "CloudAccess-GitHub" not in policy, policy_name


def test_no_file_outside_github_jit_tf_references_a_github_table():
    """Catches the grant added in a neighbouring file rather than in the two
    policies named above -- e.g. a new inline policy attached to the public
    roles from another file. outputs.tf is the one sanctioned exception."""
    allowed = {"github_jit.tf", "outputs.tf"}
    for tf_file in TERRAFORM_DIR.glob("*.tf"):
        if tf_file.name in allowed:
            continue
        text = tf_file.read_text()
        for table in GITHUB_TABLES:
            assert f"aws_dynamodb_table.{table}" not in text, (tf_file.name, table)


def test_the_public_roles_are_not_granted_anything_in_github_jit_tf():
    """The mirror image: github_jit.tf must not attach a policy to
    lambda_exec or api_role either. Checking only the public files would
    miss a grant written from this side of the boundary."""
    text = _github_jit_tf()

    assert "aws_iam_role.lambda_exec" not in text
    assert "aws_iam_role.api_role" not in text


def test_only_the_authority_role_may_write_the_authority_table():
    """Set equality over every writer of the authority table: exactly TWO
    private roles, and no public one. This is what makes "public handlers
    cannot write authorization state" structural rather than aspirational.

    WHY TWO SINCE TASK 8, when this was one. Tasks 6-8 consolidated the
    authority INTO the trusted boundary process: it verifies the click, binds
    it to the stored snapshot, checks the approver against protected policy,
    and commits the decision. That commit is ONE DynamoDB transaction spanning
    the replay-claim table and this one, so "claim the delivery" and "record
    the decision" cannot come apart -- and a transaction cannot span two
    principals, so the process completing the claim must be able to write both
    tables.

    The boundary's grant (policy ``slack_boundary_authority``, attached to
    ``slack_boundary_exec``) is GetItem and PutItem ONLY -- no UpdateItem,
    no DeleteItem -- so it can record a decision but never rewrite an intent
    or an existing piece of evidence. github_authority_exec has no Lambda
    attached to it today, so the boundary is in fact the only LIVE writer; the
    older role stays for the worker-side functions Tasks 13-20 add.

    What this test still forbids is the thing that matters: neither
    lambda_exec nor api_role, nor any worker role, appears in this set."""
    text = _github_jit_tf()
    writers = set()
    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:TransactWriteItems"):
        for match in re.finditer(r'resource "aws_iam_role_policy" "(\w+)"', text):
            policy = _policy_block(match.group(1))
            for statement in _statements_granting(policy, action):
                if "aws_dynamodb_table.github_authority.arn" in statement:
                    writers.add(match.group(1))

    assert writers == {"github_authority_exec", "slack_boundary_authority"}, sorted(writers)

    # The boundary is PUT-ONLY: it may record a decision, never rewrite one.
    boundary = _policy_block("slack_boundary_authority")
    for action in ("dynamodb:UpdateItem", "dynamodb:DeleteItem"):
        assert not _statements_granting(boundary, action), f"the boundary must not hold {action} on the authority table"


def test_the_worker_roles_cannot_write_the_authority_table():
    """Design section 3: "Workers read signed authority state, not UI
    projection state" -- and they read it, never write it. A worker able to
    write the authority table could author its own authorization."""
    for role in ("github_grant_worker_exec", "github_revoke_worker_exec", "github_sync_exec"):
        policy = _policy_block(role)
        for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"):
            for statement in _statements_granting(policy, action):
                assert "aws_dynamodb_table.github_authority.arn" not in statement, (role, action)


def test_the_grant_worker_holds_putitem_on_the_audit_table_but_not_the_authority_table():
    """Task 8 / M11: ``grant.py``'s invitation-evidence write (``_record_evidence``
    -> ``AuthorityStore.append_audit_event``) targets the audit table
    specifically BECAUSE this is the grant worker's only write grant among
    the GitHub authority/audit pair. The old code called ``save_evidence``
    (the authority table) instead, which this role has no PutItem for at
    all -- so the write was AccessDenied in production and silently
    swallowed by the caller's best-effort catch, with no error anywhere,
    only a missing row.

    Asserted positively (the grant holds PutItem here) as the complement to
    ``test_the_worker_roles_cannot_write_the_authority_table`` (asserted
    negatively, that it holds none there) -- together they pin the exact
    table the code's write must land on."""
    policy = _policy_block("github_grant_worker_exec")
    audit_writers = _statements_granting(policy, "dynamodb:PutItem")
    assert any("aws_dynamodb_table.github_authority_audit.arn" in statement for statement in audit_writers), (
        "the grant worker has no PutItem grant on the audit table -- M11's fix has nothing to write to"
    )
    for statement in audit_writers:
        assert "aws_dynamodb_table.github_authority.arn" not in statement, (
            "PutItem on the authority table would make the old AccessDenied bug impossible to see again"
        )


def test_nobody_may_delete_or_update_an_audit_row():
    """Design section 3: "Audit storage must prevent public roles from
    rewriting GitHub authority events." Append-only is enforced by the
    ABSENCE of Update/Delete on the audit table for EVERY role, not by the
    application declining to call them."""
    text = _github_jit_tf()
    for match in re.finditer(r'resource "aws_iam_role_policy" "(\w+)"', text):
        policy = _policy_block(match.group(1))
        for action in ("dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"):
            for statement in _statements_granting(policy, action):
                assert "aws_dynamodb_table.github_authority_audit.arn" not in statement, (match.group(1), action)


def test_no_github_policy_grants_a_dynamodb_wildcard():
    """A `dynamodb:*` or a `Resource = "*"` would defeat every set-equality
    test above at once."""
    text = _github_jit_tf()
    for match in re.finditer(r'resource "aws_iam_role_policy" "(\w+)"', text):
        policy = _policy_block(match.group(1))
        assert '"dynamodb:*"' not in policy, match.group(1)
        assert 'Resource = "*"' not in policy, match.group(1)


def test_the_sync_role_is_read_only_on_every_github_table():
    """Design section 3: the sync Lambda is "Read-only catalog, member, and
    SAML mapping refresh". It owns the catalog table's CONTENT, so it writes
    there and nowhere else -- identity mapping is authority state.

    Task 4a WIDENS this invariant, deliberately: Task 3's own
    ``_project_github_accounts`` (src/app_github_sync.py) calls
    ``replace_provider_accounts``, which writes ``CloudAccess-Accounts`` --
    the public request-UI projection table, not GitHub authority or
    entitlement state. ``accounts`` is not a GitHub table (it is absent from
    GITHUB_TABLES), so this pin's write set grows to name it explicitly
    rather than silently going blind to the new grant.
    """
    policy = _policy_block("github_sync_exec")
    write_targets = set()
    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"):
        for statement in _statements_granting(policy, action):
            write_targets.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))

    assert write_targets == {"github_catalog", "accounts"}, sorted(write_targets)


# ---------------------------------------------------------------------------
# Gating and blast radius
# ---------------------------------------------------------------------------


def test_the_worker_enable_flag_exists_and_defaults_to_off():
    """Decision 4: functions/queues stay gated until Tasks 13-20 add their
    handlers, and the intermediate configuration must still be valid."""
    variables = (TERRAFORM_DIR / "variables.tf").read_text()
    block = variables.split('variable "flag_github_jit_workers_enabled"', maxsplit=1)[1].split(
        "\nvariable ", maxsplit=1
    )[0]

    assert "default     = false" in block
    assert "type        = bool" in block


def test_every_gated_resource_counts_on_that_flag():
    """A function or queue that forgot its count would be created on the
    next apply with no handler image behind it.

    TASK 24 WIDENED THE MATCH FROM A LITERAL TO A CONJUNCT, and the property
    is unchanged. The grant lane now reads
    ``var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled``, so the
    master switch is still necessary for every resource here -- which is what
    this test is about -- while a second flag may make it insufficient for
    some. Requiring the exact old string would have forbidden the independent
    grant kill switch design section 8 asks for, so the assertion checks that
    the master flag APPEARS in the count and that the count is a conditional,
    rather than that the whole expression is one fixed shape.

    The companion property -- which resources the SECOND flag may gate, and
    that cleanup is not among them -- is pinned in
    tests/terraform/test_github_jit_deploy.py, where each flag is varied
    independently.
    """
    text = _github_jit_tf()
    for resource_type in (
        "aws_lambda_function",
        "aws_sqs_queue",
        "aws_scheduler_schedule",
        "aws_cloudwatch_event_rule",
    ):
        for match in re.finditer(rf'resource "{resource_type}" "(\w+)"', text):
            block = _without_comments(_block(text, resource_type, match.group(1)))
            counts = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
            assert len(counts) == 1, (resource_type, match.group(1), counts)
            assert "var.flag_github_jit_workers_enabled" in counts[0], (resource_type, match.group(1))
            assert counts[0].endswith("? 1 : 0"), (resource_type, match.group(1), counts[0])


def test_no_public_invocation_surface_is_created():
    """Design section 8: "Terraform checks must prove independent queues,
    roles, concurrency, and no public worker endpoint." """
    text = _github_jit_tf()

    assert "aws_lambda_function_url" not in text
    assert 'resource "aws_lambda_permission"' not in text


def test_the_main_lambda_alias_is_untouched():
    """The main function's `live` alias has Provisioned Concurrency pinned;
    an unplanned version publish or alias move breaks deploys (a documented
    incident in this repo). Nothing in this task may reference it."""
    text = _github_jit_tf()

    assert "aws_lambda_alias" not in text
    assert "aws_lambda_provisioned_concurrency_config" not in text
    assert "aws_lambda_function.main" not in text


def test_each_github_lambda_has_its_own_execution_role():
    """Design section 3: "Each Lambda has a separate IAM role." Shared roles
    would make every per-role set-equality test above vacuous."""
    text = _github_jit_tf()
    roles = set(re.findall(r'resource "aws_iam_role" "(github_\w+)"', text))

    assert roles == {
        "github_authority_exec",
        "github_grant_worker_exec",
        "github_revoke_worker_exec",
        "github_sync_exec",
        "github_reconciliation_exec",
        # TASK 13: one role PER BROKER LANE. Three roles, not one shared
        # broker role -- a shared role would make every per-lane pin below
        # vacuous, and would mean one compromised credential reached all
        # three lanes' data.
        "github_broker_grant_exec",
        "github_broker_revoke_exec",
        "github_broker_sync_exec",
        "github_team_broker_grant_exec",
        "github_team_broker_revoke_exec",
        "github_team_grant_worker_exec",
        "github_team_revoke_worker_exec",
        # Assumed by EventBridge Scheduler to enqueue a team membership's
        # expiry on the team revoke queue; not a Lambda execution role.
        "github_team_expiry_scheduler",
        # TASK 14: NOT a Lambda execution role. This one is assumed by
        # EventBridge Scheduler to INVOKE the sync function, and it exists
        # separately rather than widening iam.tf's shared scheduler_role,
        # which would put a github_jit grant in a neighbouring file. Widening
        # a set-equality pin is only safe if the thing added is asserted to be
        # different in kind -- so the distinction is checked below rather than
        # left to this comment.
        "github_sync_scheduler",
        # TASK 16: also NOT a Lambda execution role, and also deliberately
        # separate rather than widening iam.tf's shared scheduler_role
        # (which names the main function's PINNED live alias). This one is
        # assumed by EventBridge Scheduler and holds sqs:SendMessage on the
        # revoke queue and nothing else -- notably no lambda:InvokeFunction:
        # an expiry one-shot ENQUEUES rather than invoking, so a worker
        # being unavailable at the deadline delays cleanup instead of
        # losing it. The invocation/execution distinction is CHECKED below,
        # not left to this comment.
        "github_expiry_scheduler",
        # TASK 20: also NOT a Lambda execution role. Assumed by EventBridge
        # Scheduler to invoke the reconciliation sweep every five minutes.
        # Separate from github_sync_scheduler for the same reason that one is
        # separate from iam.tf's shared scheduler_role: one scheduler role per
        # target keeps an invoke grant from reaching a function it was never
        # meant to. The in-kind check below covers it automatically, because
        # it is derived from the ``_scheduler`` suffix rather than a literal.
        "github_reconcile_scheduler",
    }, sorted(roles)

    # The invocation/execution distinction, made real -- for EVERY
    # scheduler role, derived from the name suffix rather than a literal, so
    # a future *_scheduler role added to the set above is checked too rather
    # than merely tolerated.
    scheduler_roles = {role for role in roles if role.endswith("_scheduler")}
    assert scheduler_roles == {
        "github_sync_scheduler",
        "github_expiry_scheduler",
        "github_team_expiry_scheduler",
        "github_reconcile_scheduler",
    }, sorted(scheduler_roles)
    for scheduler_role in scheduler_roles:
        scheduler_block = _block(text, "aws_iam_role", scheduler_role)
        assert re.search(r'\bService\s*=\s*"scheduler\.amazonaws\.com"', scheduler_block)
        assert "lambda.amazonaws.com" not in scheduler_block, (
            f"{scheduler_role} must not also be assumable as a Lambda execution role"
        )
    for role in roles - scheduler_roles:
        assert "scheduler.amazonaws.com" not in _block(text, "aws_iam_role", role), (
            f"{role} is a Lambda execution role and must not be assumable by EventBridge Scheduler"
        )


def test_the_table_arns_are_exported_for_later_tasks():
    outputs = (TERRAFORM_DIR / "outputs.tf").read_text()
    for table in GITHUB_TABLES:
        assert f"aws_dynamodb_table.{table}" in outputs, table


# ---------------------------------------------------------------------------
# TASK 10: the execution-authorization signing key
#
# THE RULE THESE TESTS EXIST FOR: moto authorizes everything, so no
# mocked-AWS test in tests/github_jit/ can see a missing kms:Sign grant or an
# unpinned key. "Only the authority signs" is provable HERE and nowhere else.
#
# The pins below are SET-EQUALITY ACROSS EVERY .tf FILE, not extensions of the
# hand-list at tests/terraform/test_trusted_authority_terraform.py:146. That
# list names two policies (lambda_exec_policy, api_policy) and is structurally
# blind to a grant landing on a GitHub worker role in github_jit.tf -- which
# is exactly where this task's grants live.
# ---------------------------------------------------------------------------


def _every_tf_file() -> dict[str, str]:
    return {path.name: path.read_text() for path in sorted(TERRAFORM_DIR.glob("*.tf"))}


def _roles_holding(action: str, *, on_resource: str) -> set[str]:
    """Every IAM role granted ``action`` on ``on_resource``, across ALL files.

    Derived from the HCL rather than hand-listed, so a grant added in any
    file, on any role, by anybody, appears here. The role is read from the
    enclosing ``aws_iam_role_policy`` block's ``role =`` line, so a statement
    is always attributed to the policy it is actually in.
    """
    holders: set[str] = set()
    for text in _every_tf_file().values():
        for chunk in text.split('resource "aws_iam_role_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            role_match = re.search(r"role\s*=\s*aws_iam_role\.(\w+)\.(?:id|name)", body)
            if role_match is None:
                continue
            for statement in _statements_granting(body, action):
                if on_resource in statement:
                    holders.add(role_match.group(1))
    return holders


def test_the_authorization_signing_key_exists_and_is_asymmetric():
    """A SYMMETRIC key could not express this boundary at all: signing and
    verifying would be one capability, so every worker able to check an
    authorization could also mint one. iam.tf:211 already records that
    argument for the Slack boundary key; this is the same argument."""
    block = _block(_github_jit_tf(), "aws_kms_key", "github_authorization")

    assert "SIGN_VERIFY" in block, "the authorization key must be asymmetric"
    assert "RSA_4096" in block or "ECC_" in block, "an asymmetric key spec must be declared"
    assert "enable_key_rotation" not in block, (
        "AWS does not support automatic rotation for asymmetric keys; declaring it would fail the apply"
    )


def test_the_pinned_signing_algorithm_matches_the_declared_key_spec():
    """THE PIN THAT CATCHES A DRIFTING PAIR. The algorithm is a Python
    constant and the key spec is HCL; nothing else connects them, and a
    mismatch surfaces only as a ValidationException at the first real
    signature -- which is to say in production, because moto never sees this
    key."""
    from src.github_jit.signing import SIGNING_ALGORITHM

    block = _block(_github_jit_tf(), "aws_kms_key", "github_authorization")

    if "RSA_" in block:
        assert SIGNING_ALGORITHM.startswith("RSASSA_"), (
            f"the key is RSA but the pinned algorithm is {SIGNING_ALGORITHM}"
        )
    else:  # pragma: no cover - only if the key spec is changed to ECC
        assert SIGNING_ALGORITHM.startswith("ECDSA_")


def test_ONLY_the_authority_role_may_sign_an_execution_authorization():
    """THE FORGERY THAT MATTERS, and the whole point of Task 10's IAM.

    A worker holding kms:Sign could author its own authorization for any
    repository, any user and any role -- every check upstream of the envelope
    becomes advisory. Set equality, so a grant added later to ANY role in ANY
    file fails this test rather than quietly widening the boundary.
    """
    signers = _roles_holding("kms:Sign", on_resource="aws_kms_key.github_authorization")

    assert signers == {"github_authority_exec"}, (
        f"only the GitHub authority may sign an execution authorization, got: {sorted(signers)}"
    )


def test_no_role_holds_a_kms_wildcard_on_the_authorization_key():
    """A denylist on kms:Sign is defeated by kms:* -- so the wildcard is
    refused separately."""
    assert _roles_holding("kms:*", on_resource="aws_kms_key.github_authorization") == set()
    for text in _every_tf_file().values():
        for statement in _statements_granting(text, "kms:*"):
            assert "github_authorization" not in statement


def test_the_public_grant_revoke_sync_and_broker_roles_CANNOT_sign():
    """The brief names these five explicitly. Asserted by NAME as well as by
    the set-equality above, because a reader of this file should be able to
    see the answer for each role the brief asks about without re-deriving it.
    """
    signers = _roles_holding("kms:Sign", on_resource="aws_kms_key.github_authorization")

    for role in (
        "lambda_exec",  # the public Slack handler
        "api_role",  # the public API
        "github_grant_worker_exec",
        "github_revoke_worker_exec",
        "github_sync_exec",
        "github_reconciliation_exec",
        "slack_boundary_exec",  # the trusted boundary: it approves, it does not sign envelopes
        # TASK 13. This test already named "the broker roles" before they
        # existed; they exist now, and they hold no KMS permission AT ALL --
        # the broker re-reads durable authority state rather than verifying
        # signed envelopes, so it needs neither Sign nor Verify, and an
        # unused capability is a standing one.
        "github_broker_grant_exec",
        "github_broker_revoke_exec",
        "github_broker_sync_exec",
    ):
        assert role not in signers, f"{role} must not be able to mint an execution authorization"


def test_the_grant_and_revoke_workers_MAY_verify():
    """Verification must be possible or the gate cannot run at all. Verify is
    separable from Sign, which is the entire reason this is a KMS asymmetric
    key rather than a shared secret."""
    verifiers = _roles_holding("kms:Verify", on_resource="aws_kms_key.github_authorization")

    assert "github_grant_worker_exec" in verifiers
    assert "github_revoke_worker_exec" in verifiers
    # And NOT the roles that never see an envelope.
    assert "github_sync_exec" not in verifiers
    assert "lambda_exec" not in verifiers
    assert "api_role" not in verifiers


def test_the_signing_statements_are_indented_so_the_pin_can_actually_see_them():
    """THE GUARD ON THE GUARD, and it is not hypothetical.

    ``_statements_granting`` splits on the literal ``"\\n      {"`` -- six
    spaces. A statement written at a different indentation is invisible to
    every pin above, which would then pass with an empty set and prove
    nothing. So this asserts the pins found something at all.
    """
    assert _roles_holding("kms:Sign", on_resource="aws_kms_key.github_authorization"), (
        "the kms:Sign pin found NO statements -- it is passing vacuously"
    )
    assert _roles_holding("kms:Verify", on_resource="aws_kms_key.github_authorization"), (
        "the kms:Verify pin found NO statements -- it is passing vacuously"
    )


# ---------------------------------------------------------------------------
# OPUS REVIEW, FIX ROUND 1 (minor 2): the env-var enumeration this section
# used to hold -- test_every_env_var_the_authority_handler_reads_is_
# enumerated_for_task_24 -- was a hand-maintained AST enumeration built
# BEFORE the authority Lambda existed (there was no environment block to
# scan against), and its OWN docstring said it must be REPLACED once Task 24
# attached the real function. Task 24 landed; the replacement,
# tests/terraform/test_github_jit_deploy.py::
# test_the_authority_environment_covers_every_variable_its_code_reads,
# already exists and DERIVES the required set from the same source rather
# than restating it by hand. Deleted here rather than extended a second
# time (Task 20 had already added one entry to the stale list instead of
# deleting it, which is the wrong direction) -- a hand list that must be
# kept in sync with a derived scan is pure risk with no test-coverage
# benefit the derived scan does not already provide.
# ---------------------------------------------------------------------------
# TASK 13: THE CREDENTIAL BROKER
#
# THE RULE THESE TESTS EXIST FOR, restated because this task is the one where
# it bites hardest: moto authorizes everything. No mocked-AWS test in
# tests/github_jit/test_broker.py can see a missing GetSecretValue grant, a
# missing env var, or a lane restriction that is not really enforced -- and
# moto's Secrets Manager is not a security oracle either. "The lane is fixed
# by endpoint configuration" is provable HERE and nowhere else, because the
# endpoint configuration IS this file's subject.
#
# Every pin below is DERIVED -- from the HCL, or from src/app_github_broker.py's
# own source -- never a hand-maintained checklist.
# ---------------------------------------------------------------------------

#: How the broker function names appear IN THE HCL. The invoke grants
#: construct their ARNs from ``var.project_name`` rather than referencing
#: ``aws_lambda_function.github_broker_*[0].arn``, because those functions are
#: count-gated and the reference is invalid when the flag is false -- while
#: the grants must exist either way, so that flipping the flag does not also
#: have to widen IAM in the same apply. That is the pattern
#: trusted_authority.tf already uses; the consequence is that the pins below
#: match on the constructed string.
#:
#: Pinned against the REAL variable default, so a project rename that broke
#: the constructed name fails ``test_the_constructed_broker_names_match_the_real_functions``
#: rather than silently making every invoke pin vacuous.
TERRAFORM_PROJECT_FUNCTION_PREFIX = "${var.project_name}"

#: The three lanes, as (terraform resource suffix, handler attribute).
BROKER_LANES = (
    ("grant", "grant_lambda_handler", "github_grant_worker_exec"),
    ("revoke", "revoke_lambda_handler", "github_revoke_worker_exec"),
    ("sync", "sync_lambda_handler", "github_sync_exec"),
)


def _broker_function_block(lane: str) -> str:
    return _block(_github_jit_tf(), "aws_lambda_function", f"github_broker_{lane}")


def _broker_handlers_in_source() -> set[str]:
    """Every ``*_lambda_handler`` the broker module actually defines.

    DERIVED FROM THE SOURCE with ``ast``, so the terraform pin below compares
    HCL against the real module rather than against a list somebody typed
    twice.
    """
    import ast

    source = (TERRAFORM_DIR.parents[1] / "src" / "app_github_broker.py").read_text()
    return {
        node.name
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name.endswith("_lambda_handler")
    }


def test_there_is_one_broker_function_per_lane_and_no_more():
    """THE LANE SET IS THE FUNCTION SET.

    A fourth broker function, or two functions sharing a handler, would mean
    a lane reachable from more than one endpoint -- and the per-function
    invoke grants below would no longer describe who can reach what.
    """
    functions = set(re.findall(r'resource "aws_lambda_function" "github_broker_(\w+)"', _github_jit_tf()))

    assert functions == {"grant", "revoke", "sync"}, sorted(functions)


def test_each_broker_function_runs_ITS_OWN_lane_handler():
    """THE PIN THAT MAKES "ENDPOINT CONFIGURATION FIXES THE LANE" TRUE.

    This is the single most important assertion in this file. The Python side
    binds each lane at definition time in three separate handlers; what makes
    a DEPLOYED function that lane is this one HCL line. If two functions
    named the same handler, or one named a handler that does not exist, the
    lane separation would be fiction -- and no test in tests/github_jit/
    could see it, because there is no AWS in those tests at all.

    The handler names are DERIVED from src/app_github_broker.py, so a rename
    on either side fails here.
    """
    defined = _broker_handlers_in_source()
    assert defined == {"grant_lambda_handler", "revoke_lambda_handler", "sync_lambda_handler"}, sorted(defined)

    commands = {}
    for lane, handler, _worker in BROKER_LANES:
        block = _broker_function_block(lane)
        expected = f'command = ["src.app_github_broker.{handler}"]'
        assert expected in block, f"the {lane} broker must run {handler}, not something else"
        commands[lane] = handler

    # No two functions share a handler: three lanes, three distinct commands.
    assert len(set(commands.values())) == 3, commands
    # And every handler the module defines is actually deployed -- an
    # undeployed lane handler would be dead code claiming to be a boundary.
    assert set(commands.values()) == defined


def test_no_broker_function_reads_a_lane_from_its_environment():
    """A ``BROKER_LANE`` env var would have a MISSING-VALUE failure mode:
    unset means a crash or, worse, a default -- and a default lane is a lane
    an attacker gets for free by causing a configuration error. The lane is
    the command, and only the command."""
    for lane, _handler, _worker in BROKER_LANES:
        block = _broker_function_block(lane)
        assert "BROKER_LANE" not in block, lane
        assert "LANE " not in block, lane


def test_exactly_one_worker_role_may_invoke_each_broker_lane():
    """THE IAM HALF OF THE LANE BOUNDARY, by set equality across every file.

    Definition-time binding fixes what the CODE does; this fixes who can
    REACH each function. The grant worker cannot invoke the revoke broker --
    not because the revoke broker would refuse it, but because AWS refuses
    the Invoke call.

    Set equality, so a grant added later to ANY role in ANY file fails this
    rather than quietly widening a lane.
    """
    for lane, _handler, worker_role in BROKER_LANES:
        holders = _roles_holding(
            "lambda:InvokeFunction",
            on_resource=f"{TERRAFORM_PROJECT_FUNCTION_PREFIX}-github-broker-{lane}",
        )
        assert holders == {worker_role}, f"exactly one worker may invoke the {lane} broker; got {sorted(holders)}"


def test_the_broker_invoke_pins_are_not_passing_vacuously():
    """THE GUARD ON THE GUARD, in the shape
    ``test_the_signing_statements_are_indented_so_the_pin_can_actually_see_them``
    established: ``_statements_granting`` splits on a six-space-indented
    ``{``, so a statement at another indentation is invisible and every pin
    above would pass with an empty set."""
    for lane, _handler, _worker in BROKER_LANES:
        assert _roles_holding(
            "lambda:InvokeFunction",
            on_resource=f"{TERRAFORM_PROJECT_FUNCTION_PREFIX}-github-broker-{lane}",
        ), f"the {lane} broker invoke pin found NO statements -- it is passing vacuously"


def _per_resource(text: str) -> list[str]:
    """One chunk per resource. Over a whole file ``_statements_granting`` loses a
    statement written as ``Statement = [{``."""
    return re.split(r"(?m)^(?=resource |data )", text)


def test_no_role_may_invoke_a_broker_by_wildcard():
    """A per-function Resource is defeated by ``...-github-broker-*`` or a
    bare ``*``. Both are refused: a prefix wildcard would hand whichever
    worker holds it every lane, which is precisely what this task separates.
    """
    for text in _every_tf_file().values():
        for chunk in _per_resource(_no_comments(text)):
            for statement in _statements_granting(chunk, "lambda:InvokeFunction"):
                assert "github-broker-*" not in statement, statement
            for action in ("lambda:*", "lambda:Invoke*"):
                for statement in _statements_granting(chunk, action):
                    assert "github-broker" not in statement, statement


def test_only_the_broker_roles_may_read_the_app_private_key():
    """THE KEY IS THE WHOLE SYSTEM. Spec section 5: "The App key can mint
    tokens across the installation."

    Set equality across every .tf file: no worker, no authority, no public
    role, and nothing added later may read this secret. A worker holding it
    would not need the broker at all -- it could mint an installation-wide
    token for any repository, which makes every check the broker performs
    advisory.
    """
    readers = _roles_holding(
        "secretsmanager:GetSecretValue",
        on_resource="local.github_app_secret_arns",
    )

    assert readers == {
        "github_broker_grant_exec",
        "github_broker_revoke_exec",
        "github_broker_sync_exec",
        "github_team_broker_grant_exec",
        "github_team_broker_revoke_exec",
    }, f"only the broker roles may read the App key, got: {sorted(readers)}"


def test_no_role_holds_a_secretsmanager_wildcard_anywhere():
    """A denylist on GetSecretValue is defeated by ``secretsmanager:*``. So
    is a Resource wildcard -- a role with ``Resource: "*"`` on any
    secretsmanager action reads the App key too."""
    for name, text in _every_tf_file().items():
        for action in ("secretsmanager:*", "secretsmanager:GetSecretValue"):
            for statement in _statements_granting(text, action):
                assert '"*"' not in statement.replace("Version", ""), (name, statement)
        assert 'Action   = ["secretsmanager:*"]' not in text, name


def test_the_key_reader_pin_is_not_passing_vacuously():
    assert _roles_holding("secretsmanager:GetSecretValue", on_resource="local.github_app_secret_arns"), (
        "the GetSecretValue pin found NO statements -- it is passing vacuously"
    )


def test_no_secret_value_is_ever_declared_in_terraform():
    """TERRAFORM HOLDS AN ARN AND NOTHING ELSE.

    Spec section 5: "Do not store keys or tokens in Terraform
    variables/state, logs, queue bodies, UI, or request records." A
    ``secret_string`` in HCL is a secret in state, in every plan output, and
    in every operator's terminal scrollback -- so the resource types that
    could carry one are asserted ABSENT across every file, which is a check
    that cannot be satisfied vacuously.
    """
    for name, text in _every_tf_file().items():
        assert "aws_secretsmanager_secret_version" not in text, name
        assert 'resource "aws_secretsmanager_secret"' not in text, name
        assert "secret_string" not in text, name
        # BEGIN of any PEM block, in case a key is pasted somewhere at all.
        assert "PRIVATE KEY" not in text, name


def test_the_organizations_variable_defaults_to_an_empty_list():
    """A default that was a real ARN would be one commit away from a default
    that was a real key. The default is the empty list, which is why the
    functions are gated."""
    variables = (TERRAFORM_DIR / "variables.tf").read_text()
    block = variables.split('variable "github_organizations"', maxsplit=1)[1].split("\nvariable ", maxsplit=1)[0]

    assert re.search(r"default\s*=\s*\[\]", block)
    assert "list(object({" in block
    for field in ("organization_id", "login", "app_id", "private_key_secret_arn"):
        assert re.search(rf"\b{field}\s*=\s*string", block), field
    assert "PRIVATE KEY" not in block


def test_github_apps_is_set_on_the_five_brokers_and_nowhere_else():
    """GITHUB_APPS carries the secret ARNs, so it reaches exactly the five
    functions whose roles may read the App key. Every .tf file is scanned,
    comment-free, so a copy added anywhere else is caught."""
    from tests.terraform._hcl import env_names

    holders: set[str] = set()
    for text in _every_tf_file().values():
        for match in re.finditer(r'resource\s+"aws_lambda_function"\s+"(\w+)"', _no_comments(text)):
            if "GITHUB_APPS" in env_names(text, match.group(1)):
                holders.add(match.group(1))
    assert holders == {
        "github_broker_grant",
        "github_broker_revoke",
        "github_broker_sync",
        "github_team_broker_grant",
        "github_team_broker_revoke",
    }, sorted(holders)

    allowed_lines = 0
    for name, text in _every_tf_file().items():
        for line in _no_comments(text).splitlines():
            if re.match(r"\s*GITHUB_APPS\s*=", line):
                allowed_lines += 1
                assert line.split("=", 1)[1].strip() == "local.github_apps_env", (name, line)
    assert allowed_lines == 5, "GITHUB_APPS must be assigned exactly five times"


@pytest.mark.parametrize("lane", ["grant", "revoke", "sync"])
def test_the_broker_blocks_carry_no_single_app_env_lines(lane):
    """Contract release 1: the primary App's id and key ARN ride only in GITHUB_APPS."""
    from tests.terraform._hcl import env_names

    names = env_names(_github_jit_tf(), f"github_broker_{lane}")

    assert "GITHUB_APP_ID" not in names
    assert "GITHUB_APP_PRIVATE_KEY_SECRET_ARN" not in names
    assert "GITHUB_APPS" in names


def test_github_organizations_is_set_on_the_eleven_functions():
    from tests.terraform._hcl import env_names

    expected = {
        "github_sync",
        "github_grant_worker",
        "github_revoke_worker",
        "github_authority",
        "github_broker_grant",
        "github_broker_revoke",
        "github_broker_sync",
        "github_team_broker_grant",
        "github_team_broker_revoke",
        "slack_boundary",
        "revoke",
    }
    holders: set[str] = set()
    for text in _every_tf_file().values():
        for match in re.finditer(r'resource\s+"aws_lambda_function"\s+"(\w+)"', _no_comments(text)):
            if "GITHUB_ORGANIZATIONS" in env_names(text, match.group(1)):
                holders.add(match.group(1))
    assert holders == expected, sorted(holders ^ expected)

    for text in _every_tf_file().values():
        for line in _no_comments(text).splitlines():
            if re.match(r"\s*GITHUB_ORGANIZATIONS\s*=", line):
                assert line.split("=", 1)[1].strip() == "local.github_organizations_env", line


def test_the_broker_roles_cannot_write_any_github_table():
    """A broker that could write entitlement or authority state could author
    the operation state it then honours -- which would make "validate durable
    operation state before returning a token" circular."""
    for role in ("github_broker_grant_exec", "github_broker_revoke_exec", "github_broker_sync_exec"):
        for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"):
            for table in GITHUB_TABLES + ("policy_authority",):
                holders = _roles_holding(action, on_resource=f"aws_dynamodb_table.{table}.arn")
                assert role not in holders, f"{role} must not hold {action} on {table}"


def test_the_revoke_broker_is_granted_NOTHING_on_the_authority_table():
    """A DELIBERATE TIGHTENING, and the IAM shadow of a design decision.

    The revoke lane's entire authority is the durable operation row being
    REVOCATION_PENDING (the brief: cleanup authority comes from durable
    pending cleanup, "not from an expired grant-create envelope"), and its
    token scope comes from that row's own entitlement_key. So it never reads
    the authority table -- and withholding the grant means a compromised
    revoke broker cannot even READ what was authorized for whom.

    Asserted as absence rather than trusted to the policy's text, because
    "the code does not use it" is not a permission boundary.
    """
    revoke_policy = _policy_block("github_broker_revoke_exec")

    assert "aws_dynamodb_table.github_authority.arn" not in revoke_policy
    assert "github_authority_audit" not in revoke_policy
    # The grant lane, by contrast, MUST read it -- it validates the intent,
    # both cancellation channels and the live authorization row. Asserted
    # here so this test proves a DIFFERENCE rather than a blanket absence
    # that would also pass if nothing could read the table at all.
    assert "aws_dynamodb_table.github_authority.arn" in _policy_block("github_broker_grant_exec")


def test_the_sync_broker_reads_neither_authority_nor_entitlement_state():
    """The sync lane has no per-operation state to validate: it refreshes the
    catalog, not one entitlement. Its narrowing is its READ-ONLY permission
    set, enforced in src/github_jit/broker.py."""
    sync_policy = _policy_block("github_broker_sync_exec")

    assert "github_authority" not in sync_policy
    assert "github_entitlements" not in sync_policy
    assert "aws_dynamodb_table.policy_authority.arn" in sync_policy


def test_each_broker_lane_reserves_its_own_concurrency():
    """Spec section 3: "Reconciliation and credential issuance must remain
    available during grant overload... reserve a revocation budget in shared
    GitHub API/token issuance capacity."

    THREE FUNCTIONS IS THE MECHANISM. A single broker with one reservation
    would let a grant flood consume every slot and starve cleanup; AWS
    reserves a per-function figure for THAT function specifically, so the
    revoke lane's slots cannot be taken by the grant lane no matter how hard
    it is pushed.
    """
    reservations = {}
    for lane, _handler, _worker in BROKER_LANES:
        block = _broker_function_block(lane)
        match = re.search(r"reserved_concurrent_executions\s*=\s*(\d+)", block)
        assert match is not None, f"the {lane} broker must reserve concurrency independently"
        reservations[lane] = int(match.group(1))

    assert all(value > 0 for value in reservations.values()), reservations
    # THE REVOCATION BUDGET: cleanup must never queue behind new access.
    assert reservations["revoke"] >= reservations["grant"], reservations


def test_every_broker_function_is_gated_on_the_worker_flag():
    """Also covered by test_every_gated_resource_counts_on_that_flag, and
    named separately because the broker is the first task to add a function
    to this file -- so that generic pin goes from vacuous to load-bearing
    here, and a reader should see it stated for these three."""
    for lane, _handler, _worker in BROKER_LANES:
        # The MASTER flag, not the whole expression: Task 24 gates the GRANT
        # broker on var.flag_github_jit_grant_enabled as well, so that lane's count
        # is a conjunct. The master flag remaining necessary for all three is
        # the property this test defends.
        assert "var.flag_github_jit_workers_enabled" in _broker_function_block(lane), lane


def test_every_env_var_the_broker_handler_reads_is_set_on_all_three_functions():
    """THE ENV-VAR PIN, AGAINST A REAL ENVIRONMENT BLOCK.

    Task 9's equivalent test could only enumerate what the handler reads,
    because ``github_authority_exec`` still has no function attached. These
    three functions DO exist, so this is the stronger form the boundary's own
    test uses (test_trusted_authority_terraform.py:271): scan the handler's
    source for every variable it reads with no default, and require each one
    in EVERY lane's ``environment { variables { ... } }`` block.

    A missing env var is a deploy-time outage, not a test-time one:
    ``os.environ["X"]`` raises, and ``os.environ.get("X")`` with no default
    misbehaves identically. Both are collected, following the boundary
    scanner's own hard-won rule.

    Moto cannot see any of this, which is the entire reason it is pinned in
    terraform rather than in tests/github_jit/.
    """
    import ast

    source = (TERRAFORM_DIR.parents[1] / "src" / "app_github_broker.py").read_text()
    tree = ast.parse(source)

    required: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "environ"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            required.add(node.slice.value)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "environ"
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Constant)
        ):
            required.add(node.args[0].value)

    # AWS_REGION is supplied by the Lambda runtime itself, never by us.
    required.discard("AWS_REGION")

    assert required == {
        "GITHUB_APPS",
        "GITHUB_ORGANIZATIONS",
        "POLICY_AUTHORITY_TABLE",
    }, f"the broker handler reads an environment variable nobody reviewed: {sorted(required)}"

    for lane, _handler, _worker in BROKER_LANES:
        block = _broker_function_block(lane)
        for variable in required:
            assert variable in block, f"{variable} is not set on the {lane} broker function"


def test_no_broker_function_receives_a_credential_in_its_environment():
    """The KEY is not an env var -- only the ARN of the secret that holds it.
    And no lane receives the Slack credentials or any SSM secret path: a
    broker verifies no inbound request and calls no provider but GitHub."""
    for lane, _handler, _worker in BROKER_LANES:
        block = _broker_function_block(lane)
        assert "SSM_" not in block, lane
        assert "SLACK" not in block.upper(), lane
        assert "PRIVATE_KEY = " not in block, lane
        # The ARN list rides in GITHUB_APPS, yes; a `pem`/`key` VALUE, never.
        assert "GITHUB_APPS" in block, lane


def test_the_broker_does_not_touch_the_pinned_main_alias():
    """Belt-and-braces alongside test_the_main_lambda_alias_is_untouched:
    the invoke grants construct their own ARNs and use no Qualifier, so no
    alias is referenced or created."""
    for policy in (
        "github_grant_worker_broker_invoke",
        "github_revoke_worker_broker_invoke",
        "github_sync_broker_invoke",
    ):
        block = _policy_block(policy)
        assert ":live" not in block, policy
        assert "aws_lambda_alias" not in block, policy
        assert "function:${var.project_name}-github-broker-" in block, policy


def test_the_constructed_broker_names_match_the_real_functions():
    """THE PIN THE INVOKE GRANTS DEPEND ON, mirroring
    test_the_constructed_revoke_function_name_matches_the_real_resource in
    tests/terraform/test_trusted_authority_terraform.py.

    Because the grants construct their ARNs from ``var.project_name`` rather
    than referencing the count-gated resources, nothing in Terraform connects
    the two. A rename of either side would leave the workers holding invoke
    grants on functions that do not exist -- and every lane pin above would
    still pass, on strings matching each other and nothing real.

    So the constructed name is rebuilt here from the SAME variable default
    and compared against each function's own ``function_name``.
    """
    variables = (TERRAFORM_DIR / "variables.tf").read_text()
    block = variables.split('variable "project_name"', maxsplit=1)[1].split("\nvariable ", maxsplit=1)[0]
    match = re.search(r'default\s*=\s*"([^"]+)"', block)
    assert match is not None, "project_name must have a default for this pin to resolve"
    # The resolved prefix an operator would actually see. Pinned to the real
    # value so a rename of project_name is a deliberate, visible change here
    # rather than a silent divergence between the constructed invoke ARNs and
    # the real function names.
    assert match.group(1) == "cloud-access-bot", match.group(1)

    for lane, _handler, _worker in BROKER_LANES:
        function_block = _broker_function_block(lane)
        assert f'function_name = "${{var.project_name}}-github-broker-{lane}"' in function_block, lane

    # Every invoke grant names one of exactly these three functions and
    # nothing else -- derived from the HCL, so a fourth constructed target
    # appearing later fails here.
    targets = set(
        re.findall(
            r"function:\$\{var\.project_name\}-github-broker-(\w+)",
            _github_jit_tf(),
        )
    )
    assert targets == {"grant", "revoke", "sync"}, sorted(targets)


# ---------------------------------------------------------------------------
# TASK 14: the scheduled sync function
#
# MOTO AUTHORIZES EVERYTHING. No test in tests/github_jit/ can see a missing
# IAM grant, a missing environment variable, or a schedule that does not
# exist. Only a test that reads the terraform source can, which is what every
# pin below is for.
# ---------------------------------------------------------------------------

SYNC_HANDLER_MODULE = "src/app_github_sync.py"

#: Supplied by the Lambda runtime itself, so never required in an environment
#: block. An EXPLICIT set rather than a pattern, so adding one is a deliberate
#: act a reviewer can see -- the boundary pin's stated reason.
RUNTIME_PROVIDED_ENV = {"AWS_REGION", "AWS_LAMBDA_FUNCTION_NAME", "GIT_SHA"}


def _sync_function_block() -> str:
    return _block(_github_jit_tf(), "aws_lambda_function", "github_sync")


def _sync_config():
    """The real config object, so every derived expectation below comes from
    Python rather than a literal restated in a test."""
    from src.github_jit.config import GitHubJitConfig

    return GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)


def _first_party_imports(tree) -> set[str]:
    """Every ``src/``-relative module path this tree imports.

    Both ``ImportFrom`` shapes (``from src.pkg import mod`` and
    ``from src.pkg.mod import name``) plus ``Import``, and the WHOLE tree
    rather than just module level -- the sync handler loads almost everything
    through function-local imports, exactly as app_github_broker.py does, so a
    module-level-only walk would find nothing.
    """
    import ast

    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            parts = node.module.split(".")[1:]
            for alias in node.names:
                found.add("/".join([*parts, alias.name]) + ".py")
            found.add("/".join(parts) + ".py")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    found.add("/".join(alias.name.split(".")[1:]) + ".py")
    return found


def _sync_import_closure(handler_module: str = SYNC_HANDLER_MODULE) -> tuple[set[str], set[str]]:
    """``(closure, scanned)`` for the sync handler.

    ``closure`` is every first-party module reachable from the handler.
    ``scanned`` is the strictly smaller set that may be WHOLE-MODULE scanned
    for environment reads -- the handler itself plus ``src/github_jit/**``.

    THE TWO SETS DIFFER DELIBERATELY, and conflating them is the trap this
    helper exists to prevent. The closure reaches ``src/config.py``, whose
    ``_get_ssm_secret`` performs a no-default ``os.environ.get(param_name_env_var)``
    and whose callers pass ``SSM_SLACK_BOT_TOKEN`` / ``SSM_TENCENT_*``. Whole-
    module scanning it would demand the Slack signing secret on a read-only
    catalog sync -- telling every future reviewer something false about what
    this function touches, and inviting a matching IAM grant.

    From outside the scan boundary only the ``get_table_name("literal")``
    shape is derived, resolved through the real TABLE_MAP. That is the
    boundary pin's own technique: it does not scan config.py either, it scans
    the CALLERS for get_table_name calls and maps them.
    """
    import ast

    repo_root = TERRAFORM_DIR.parents[1]
    frontier = [handler_module]
    closure: set[str] = set()
    while frontier:
        rel = frontier.pop()
        if rel in closure:
            continue
        path = repo_root / "src" / rel.removeprefix("src/")
        if not path.is_file():
            continue
        closure.add(rel)
        tree = ast.parse(path.read_text(), filename=str(path))
        for candidate in _first_party_imports(tree):
            if (repo_root / "src" / candidate).is_file() and candidate not in closure:
                frontier.append(candidate)

    scanned = {rel for rel in closure if rel == handler_module or rel.startswith("github_jit/")}
    return closure, scanned


def _env_vars_the_sync_handler_reads(handler_module: str = SYNC_HANDLER_MODULE) -> set[str]:
    """The four scan shapes the boundary pin established, applied to every
    module inside the scan boundary.

    Shape 3 (``get_table_name`` -> TABLE_MAP) is the one the broker's env pin
    OMITS, and it is the most important line here: a missing table env var
    does not raise, it silently addresses src/config.py's TABLE_DEFAULTS name,
    which in a non-default deployment does not exist -- surfacing as an empty
    catalog rather than a crash.
    """
    import ast

    repo_root = TERRAFORM_DIR.parents[1]
    _closure, scanned = _sync_import_closure(handler_module)
    required: set[str] = set()
    for rel in sorted(scanned):
        path = repo_root / "src" / rel.removeprefix("src/")
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            # 1. os.environ["X"]
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == "environ"
                # A non-literal subscript is skipped rather than crashing the
                # scan, as both existing pins already do.
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)
            ):
                required.add(node.slice.value)
            # 2. os.environ.get("X") with NO default -- raises or misbehaves
            #    exactly like a subscript. A .get() WITH a default is
            #    genuinely optional and is deliberately not required.
            elif (  # noqa: SIM114 -- see shape 4's comment: the shapes stay separate on purpose
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "environ"
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                required.add(node.args[0].value)
            # 4. _required_env("X") -- the handler's own wrapper over
            #    os.environ.get with no default. Reading through a helper is
            #    what an unset-vs-empty fix looks like, and the scan must
            #    follow it or the pin silently goes blind (the vacuity guards
            #    below caught exactly that).
            #
            #    NOT merged with shape 2 via `or` (ruff SIM114): the shapes are
            #    numbered and separately commented because each documents a
            #    distinct way a required variable gets read, and collapsing them
            #    into one boolean would lose which is which.
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "_required_env"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                required.add(node.args[0].value)
            # 3. get_table_name("logical") -> TABLE_MAP
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "get_table_name"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                logical = node.args[0].value
                assert logical in TABLE_MAP, f"get_table_name({logical!r}) is not in src/config.py's TABLE_MAP"
                required.add(TABLE_MAP[logical])
    return required


def test_the_sync_import_closure_reaches_the_modules_the_handler_actually_runs():
    """The walk, and the scan BOUNDARY, pinned separately from what they
    produce.

    Widening the scan to "everything reachable" is a one-line change that
    turns the env pin into a demand for the Slack signing secret on a
    read-only sync function. So the boundary is asserted, not just relied on.
    """
    closure, scanned = _sync_import_closure()

    assert {
        "github_jit/catalog.py",
        "github_jit/identity.py",
        "github_jit/client.py",
        "github_jit/config.py",
    } <= closure, f"the import walk did not reach the modules the handler runs: {sorted(closure)}"
    assert "config.py" in closure, "the walk should REACH src/config.py (via get_table_name)"
    assert "config.py" not in scanned, (
        "src/config.py must NOT be whole-module scanned: its _get_ssm_secret reads SSM_SLACK_* and "
        "SSM_TENCENT_*, which the read-only sync function must never receive. Only its "
        "get_table_name mapping is derived."
    )
    assert scanned <= closure
    assert SYNC_HANDLER_MODULE in scanned


def test_every_env_var_the_sync_handler_transitively_reads_is_set_on_its_function():
    """The strong form the authority pin's docstring says to write once a
    function exists: derived from source, compared against the REAL
    environment block.

    The module set is DERIVED by AST walk rather than hand-maintained, which
    is strictly better than the boundary pin it inherits its technique from --
    a hand list only ever catches the module somebody already remembered.
    """
    required = _env_vars_the_sync_handler_reads()

    # Vacuity guards. catalog.py/identity.py/client.py read NO env vars, so a
    # walk that silently failed would produce a small set that trivially
    # passes.
    assert "GITHUB_CATALOG_TABLE" in required, "the get_table_name derivation has gone blind"
    assert "GITHUB_ORGANIZATIONS" in required, "the configured-scope read is not being seen"
    assert "POLICY_AUTHORITY_TABLE" in required, "the policy-table read is not being seen"
    assert len(required) >= 4, f"only found {sorted(required)} -- the scan has gone stale"

    environment = _sync_function_block().split("environment {", maxsplit=1)[1]
    missing = sorted(name for name in required - RUNTIME_PROVIDED_ENV if name not in environment)

    assert not missing, f"the sync function reads these but terraform does not set them: {missing}"


def test_the_sync_function_never_receives_the_app_credential():
    """The boundary the broker exists to create, stated for this function.

    Sync gets a short-lived READ-ONLY token from the broker. If it held the
    App id and key it could mint any lane's token for itself and the broker
    would be decorative.
    """
    # The VARIABLES block only. The resource body's comments legitimately
    # name these to record why they are absent, and a pin that could not tell
    # a comment from an assignment would forbid documenting the boundary.
    variables_block = _sync_function_block().split("variables = {", maxsplit=1)[1].split("\n    }", maxsplit=1)[0]
    assignments = [
        line.split("=", 1)[0].strip()
        for line in variables_block.splitlines()
        if "=" in line and not line.strip().startswith("#")
    ]

    assert "GITHUB_APP_PRIVATE_KEY_SECRET_ARN" not in assignments
    assert "GITHUB_APP_ID" not in assignments
    assert "GITHUB_APPS" not in assignments
    assert not [name for name in assignments if name.startswith("SSM_") or "SLACK" in name], assignments
    assert "GITHUB_CATALOG_TABLE" in assignments, "the pin is not reading the variables block at all"
    # And no secretsmanager grant anywhere on its role.
    for policy_name in ("github_sync_exec", "github_sync_broker_invoke", "github_sync_installation_read"):
        assert "secretsmanager" not in _policy_block(policy_name)


def test_the_sync_function_runs_the_handler_its_module_defines():
    """Derived from the handler module's AST, exactly as
    ``_broker_handlers_in_source`` does for the three broker lanes."""
    import ast

    source = (TERRAFORM_DIR.parents[1] / SYNC_HANDLER_MODULE).read_text()
    handlers = [
        node.name
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name.endswith("lambda_handler")
    ]

    assert handlers == ["lambda_handler"], f"expected exactly one handler in the sync module, got {handlers}"
    block = _sync_function_block()
    assert f'command = ["src.app_github_sync.{handlers[0]}"]' in block
    # A sync function pointed at the broker module's sync_lambda_handler would
    # try to mint an App token under github_sync_exec, which holds no
    # secretsmanager grant -- failing with an IAM error nobody would diagnose
    # as a sync failure, and driving a credential lane from a scheduler path.
    assert "src.app_github_broker." not in block


def test_the_sync_role_may_invoke_ONLY_the_sync_broker():
    """The direction the existing pins do not cover.

    ``test_exactly_one_worker_role_may_invoke_each_broker_lane`` fixes WHO may
    invoke each lane. This fixes WHAT ONE ROLE may invoke -- together they
    close both directions.
    """
    statements = []
    for text in _every_tf_file().values():
        for chunk in text.split('resource "aws_iam_role_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            role_match = re.search(r"role\s*=\s*aws_iam_role\.(\w+)\.(?:id|name)", body)
            if role_match is None or role_match.group(1) != "github_sync_exec":
                continue
            statements.extend(_statements_granting(body, "lambda:InvokeFunction"))

    # Vacuity guard, the house pattern: _statements_granting is blind to any
    # statement not indented six spaces, and an empty set passes any equality.
    assert statements, "found no lambda:InvokeFunction statement for github_sync_exec -- the pin is blind"

    targets = set()
    for statement in statements:
        targets.update(re.findall(r"function:\$\{var\.project_name\}-([\w-]+)", statement))
    assert targets == {"github-broker-sync"}, f"the sync role may invoke: {sorted(targets)}"

    name = re.search(r'GITHUB_SYNC_BROKER_FUNCTION_NAME\s*=\s*"([^"]+)"', _sync_function_block()).group(1)
    assert name == "${var.project_name}-github-broker-sync"
    assert f"function:{name}" in _policy_block("github_sync_broker_invoke")


def test_no_wildcard_widens_the_sync_role():
    """A prefix wildcard would hand sync every broker lane -- precisely what
    the set equality above forbids, and precisely what defeats it."""
    for policy_name in ("github_sync_exec", "github_sync_broker_invoke", "github_sync_installation_read"):
        policy = _policy_block(policy_name)
        for forbidden in ('"lambda:*"', '"lambda:Invoke*"', '"dynamodb:*"', 'Resource = "*"', "github-broker-*"):
            assert forbidden not in policy, f"{policy_name} contains {forbidden}"


def test_the_sync_role_writes_ONLY_the_catalog_table():
    """Collected across EVERY policy on the role, in every file.

    ``test_the_sync_role_is_read_only_on_every_github_table`` reads one named
    policy; Task 14 adds a second policy resource to this role, so the write
    set is no longer fully observed by that test alone.

    The policy_authority half is necessary because
    ``test_the_general_api_role_is_granted_nothing_on_the_protected_policy_table``
    checks only api_policy/lambda_policy/api_worker_invoke -- it is
    STRUCTURALLY BLIND to a grant on a github role. A sync process that could
    write github_installation could redirect every future grant at an
    installation it controls.
    """
    write_actions = ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem")

    written = set()
    for action in write_actions:
        for table in (*GITHUB_TABLES, "policy_authority"):
            if "github_sync_exec" in _roles_holding(action, on_resource=f"aws_dynamodb_table.{table}.arn"):
                written.add(table)

    assert written == {"github_catalog"}, f"the sync role can write: {sorted(written)}"
    # Stated as its own assertion because it is the dangerous one.
    for action in write_actions:
        assert "github_sync_exec" not in _roles_holding(action, on_resource="aws_dynamodb_table.policy_authority.arn")
    # It must still be able to READ the installation document, or the
    # organization cross-check has nothing to check against -- so this proves
    # a DIFFERENCE rather than a blanket absence.
    assert "github_sync_exec" in _roles_holding(
        "dynamodb:GetItem", on_resource="aws_dynamodb_table.policy_authority.arn"
    )


def test_the_sync_function_is_given_the_accounts_table_name():
    """Task 4a: ``get_table_name("accounts")`` (src/services/dynamo.py, via
    ``_project_github_accounts``) silently falls back to
    src/config.py's TABLE_DEFAULTS when unset -- the same failure mode
    ``test_every_env_var_the_sync_handler_transitively_reads_is_set_on_its_function``
    documents for the catalog table. The AST scan does not reach this
    particular call (it lives in services/dynamo.py, outside the sync
    handler's scanned boundary), so this pin names the requirement directly
    rather than relying on that scan to catch it.
    """
    environment = _sync_function_block().split("environment {", maxsplit=1)[1]
    assert "ACCOUNTS_TABLE = aws_dynamodb_table.accounts.name" in environment


def _accounts_projection_statement() -> str:
    """The Task 4a statement, located by its Sid rather than by scanning for
    a table reference in its Resource list -- a wildcard mutation of that
    list must still be FOUND and its content inspected, not vanish from the
    search and pass by accident.
    """
    policy = _policy_block("github_sync_exec")
    statements = [s for s in policy.split("\n      {") if "SyncAccountsProjection" in s]
    assert len(statements) == 1, f"expected exactly one SyncAccountsProjection statement, found {len(statements)}"
    return statements[0].split("\n      }", maxsplit=1)[0]


def test_the_sync_role_may_write_the_accounts_projection():
    """Task 4a: the projection (src/services/dynamo.py::replace_provider_accounts)
    performs exactly a Query (on the base table AND the cloud_provider-index
    GSI -- two distinct IAM resources), a PutItem per published row, and a
    DeleteItem per stale row. No Scan, no BatchWriteItem, no UpdateItem: this
    pin asserts the grant is exactly this shape, not merely present.
    """
    statement = _accounts_projection_statement()

    for action in ("dynamodb:Query", "dynamodb:PutItem", "dynamodb:DeleteItem"):
        assert f'"{action}"' in statement, f"the accounts-projection statement is missing {action}"
    for action in ("dynamodb:Scan", "dynamodb:BatchWriteItem", "dynamodb:UpdateItem", "dynamodb:GetItem"):
        assert f'"{action}"' not in statement, f"the accounts-projection statement over-grants {action}"

    resource_block = statement.split("Resource", maxsplit=1)[1]
    assert "aws_dynamodb_table.accounts.arn" in resource_block, "missing the base table ARN"
    assert '"${aws_dynamodb_table.accounts.arn}/index/cloud_provider-index"' in resource_block, (
        "missing the cloud_provider-index GSI ARN -- Query needs a distinct IAM resource for the index"
    )


def test_the_accounts_projection_grant_is_not_a_wildcard():
    """The mutation this pin exists to catch: widening the accounts-projection
    Resource list to ["*"] (a form test_no_github_policy_grants_a_dynamodb_wildcard
    does not catch, since it only checks the bare-string literal
    ``Resource = "*"``, not a single-element list). Every resource named in
    this statement must be a full, non-wildcard ARN expression naming the
    accounts table or its GSI, and nothing else.
    """
    resource_block = _accounts_projection_statement().split("Resource", maxsplit=1)[1]

    assert "*" not in resource_block, (
        f"the accounts-projection grant's Resource list contains a wildcard: {resource_block!r}"
    )
    assert "aws_dynamodb_table.accounts.arn" in resource_block, (
        "the accounts-projection grant no longer references the accounts table at all"
    )
    for resource in re.findall(r'"([^"]*)"', resource_block):
        assert resource.startswith("${aws_dynamodb_table.accounts.arn}"), (
            f"resource {resource!r} does not reference the accounts table"
        )


def test_the_catalog_sync_schedule_matches_the_configured_interval():
    """The interval is DERIVED from GitHubJitConfig, never the literal 5."""
    interval = _sync_config().catalog_sync_interval_seconds
    assert interval % 60 == 0, "a sub-minute interval cannot be expressed as an EventBridge rate"
    minutes = interval // 60
    assert 60 % minutes == 0, f"cron(*/{minutes} ...) does not divide an hour evenly and would drift hourly"

    block = _block(_github_jit_tf(), "aws_scheduler_schedule", "github_catalog_sync")

    assert f'schedule_expression          = "cron(*/{minutes} * * * ? *)"' in block
    assert "aws_lambda_function.github_sync[0].arn" in block
    assert "aws_iam_role.github_sync_scheduler.arn" in block
    assert "aws_lambda_alias" not in block
    # A flexible window would let a 5-minute sync drift, and bounded freshness
    # is the entire purpose of CatalogSnapshot.is_stale.
    assert 'mode = "OFF"' in block
    # The scope is not carried in the event.
    assert re.search(r"input\s*=\s*jsonencode\(\{\}\)", block), "the schedule must send an EMPTY event"


def test_the_sync_function_timeout_covers_the_clients_budget_and_fits_the_interval():
    """Both bounds derived, because the two numbers' relationship is the
    thing that matters and neither is meaningful alone."""
    config = _sync_config()
    block = _sync_function_block()
    timeout = int(re.search(r"timeout\s*=\s*(\d+)", block).group(1))

    # Lower: GitHubApiClient anchors monotonic() + worker_timeout_seconds at
    # construction. A Lambda timeout below that kills the function
    # mid-enumeration while the client still believes it has budget.
    assert timeout >= config.worker_timeout_seconds

    # Upper: with reserved_concurrent_executions = 1, a run outliving the
    # interval means the next scheduled invoke is throttled away and that
    # cycle is silently lost.
    assert timeout < config.catalog_sync_interval_seconds, (
        "reserved_concurrent_executions = 1 plus a run that outlives the sync interval means the next "
        "scheduled trigger is throttled away"
    )
    assert "reserved_concurrent_executions = 1" in block


def test_the_sync_org_budget_fits_inside_the_function_timeout():
    """One organization's worst case must fit the function's own timeout, or
    the budget check would admit an org the Lambda cannot finish."""
    from src.app_github_sync import SYNC_ORG_BUDGET_SECONDS

    timeout = int(re.search(r"timeout\s*=\s*(\d+)", _sync_function_block()).group(1))

    assert SYNC_ORG_BUDGET_SECONDS < timeout


def test_the_scheduler_invoke_target_matches_the_real_sync_function():
    """The companion pin the CONSTRUCTED scheduler target requires.

    Nothing in terraform connects that string to the real function, so without
    this a rename leaves the scheduler holding an invoke on nothing while
    every other pin still passes.
    """
    variables = (TERRAFORM_DIR / "variables.tf").read_text()
    project = re.search(
        r'default\s*=\s*"([^"]+)"',
        variables.split('variable "project_name"', 1)[1].split("\nvariable ", 1)[0],
    ).group(1)
    assert project == "cloud-access-bot"

    targets = set(re.findall(r"function:\$\{var\.project_name\}-(github-sync)\b", _github_jit_tf()))
    assert targets == {"github-sync"}, "the scheduler role's constructed invoke target was not found"
    assert 'function_name = "${var.project_name}-github-sync"' in _sync_function_block()


def test_the_configured_organization_reaches_the_handler_and_is_not_hardcoded():
    """An empty configured scope must not silently become "any organization",
    and the scope must be OPERATOR-configurable.

    A hardcoded login here would put the authorization scope in a place no
    operator would think to change. The refusal on an empty/mismatched value
    is application behaviour and is tested in tests/github_jit/; what
    terraform proves is that the configured value REACHES the handler at all.
    """
    block = _sync_function_block()
    variables = (TERRAFORM_DIR / "variables.tf").read_text()

    # Contract release 1: the two single-organization lines are gone.
    assert not re.search(r"^\s*GITHUB_ORGANIZATION_(ID|LOGIN)\s*=", _no_comments(block), re.MULTILINE)
    assert "GITHUB_ORGANIZATIONS = local.github_organizations_env" in block, (
        "the organization list does not reach the sync handler"
    )

    declared = variables.split('variable "github_organizations"', 1)[1].split("\nvariable ", 1)[0]
    assert "list(object({" in declared
    # Empty default, so a gated-off deployment stays valid; the handler
    # refuses rather than treating an empty list as a wildcard.
    assert re.search(r"default\s*=\s*\[\]", declared)

    # The four scalars are gone: the list is the only configuration surface.
    for name in (
        "github_installation_id",
        "github_organization_id",
        "github_organization_login",
        "github_app_id",
        "github_app_private_key_secret_arn",
    ):
        assert f'variable "{name}"' not in variables, name

    locals_text = _no_comments(_github_jit_tf())
    assert "github_primary_organization" not in locals_text
    assert "github_organizations_env" in locals_text


def test_the_sync_function_is_gated_and_creates_no_public_surface():
    """The generic gate pin iterates functions and schedules, so this notes
    where it goes from vacuous to load-bearing for Task 14."""
    block = _sync_function_block()

    assert "count = var.flag_github_jit_workers_enabled ? 1 : 0" in block
    # No aws_lambda_permission is needed: EventBridge Scheduler invokes with
    # its own role_arn, which is why the whole file can stay free of
    # resource-based policies (test_no_public_invocation_surface_is_created).
    assert "function_url" not in block


def test_the_authority_role_may_import_a_baseline_and_do_NOTHING_else_to_that_table():
    """TASK 15 REVIEW: the ADMINISTRATOR baseline import, pinned to its minimum.

    ``EntitlementStore.import_baseline`` is the only documented fallback when
    the live source-specific baseline read cannot resolve, and it is denied at
    IAM unless the authority role can write the entitlements table. This test
    pins the widening to exactly what that transaction needs, so a later edit
    that reaches for UpdateItem, DeleteItem or a wildcard fails the build
    rather than quietly turning the fallback into general write access.

    WHY THE GRANT LANDED ON THIS ROLE rather than the import moving to a role
    that already writes the table: the only such roles are the grant and
    revoke workers, which the design treats as compromisable execution
    surfaces, and the import's own audit row is written to the ENTITLEMENTS
    table -- so relocating it could not preserve an authority-side audit
    trail either.

    Asserted by SET EQUALITY over the role's actions on that table ARN, not
    as a spot-check for PutItem, because a denylist cannot see an action
    nobody thought to forbid.
    """
    policy = _policy_block("github_authority_exec")
    entitlements_arn = "aws_dynamodb_table.github_entitlements.arn"

    actions = set()
    for statement in policy.split("\n      {"):
        body = statement.split("\n      }", maxsplit=1)[0]
        if entitlements_arn not in body:
            continue
        actions.update(re.findall(r'"(dynamodb:\w+)"', body))

    assert actions == {"dynamodb:GetItem", "dynamodb:Query", "dynamodb:PutItem"}, sorted(actions)

    # The write must be its OWN statement, resource-scoped to the table
    # alone: sharing the read statement would have granted PutItem on the
    # catalog table and the due-index that it also lists.
    write_statements = _statements_granting(policy, "dynamodb:PutItem")
    entitlement_writes = [s for s in write_statements if entitlements_arn in s]
    assert len(entitlement_writes) == 1, entitlement_writes
    assert re.findall(r'"(dynamodb:\w+)"', entitlement_writes[0]) == ["dynamodb:PutItem"]

    # Asserted against the RESOURCE LIST specifically rather than the whole
    # statement text: the statement carries a comment that names the very
    # things it must not grant, and a substring check over prose would either
    # fail on the explanation or pass on a real grant hidden in one.
    resources = entitlement_writes[0].split("Resource", maxsplit=1)[1]
    resources = resources.split("]", maxsplit=1)[0]
    assert "github_catalog" not in resources
    assert "due-index" not in resources
    assert "github_entitlements" in resources

    # No destructive or wildcard action anywhere in the role's policy. A
    # stored baseline is never deleted, and the "never overwrite a PROVEN
    # baseline" rule is a DynamoDB condition expression -- withholding
    # DeleteItem keeps it un-bypassable.
    assert "dynamodb:DeleteItem" not in policy
    assert "dynamodb:BatchWriteItem" not in policy
    assert "dynamodb:*" not in policy
    assert '"*"' not in policy


def test_the_baseline_import_did_not_widen_any_OTHER_role():
    """The counterpart to the pin above: the import's grant went to exactly
    one role. Derived across every .tf file, so a second writer added
    anywhere shows up here.

    TASK 19 ADDED THE FOURTH ENTRY DELIBERATELY, and this test is why that
    was a decision rather than an accident: the reconciliation sweep's
    hand-off is a TransactWriteItems whose nonce-marker component needs
    PutItem, and DynamoDB authorizes a transaction per component action. The
    sweep is still refused every write on the AUTHORITY table -- see
    test_the_reconciliation_sweep_still_cannot_write_the_authority_table.
    """
    writers = _roles_holding("dynamodb:PutItem", on_resource="aws_dynamodb_table.github_entitlements.arn")

    assert writers == {
        "github_authority_exec",
        "github_grant_worker_exec",
        "github_revoke_worker_exec",
        "github_reconciliation_exec",
    }, sorted(writers)


# ---------------------------------------------------------------------------
# TASK 16: durable expiry delivery
#
# THE RULE THIS SECTION EXISTS FOR: moto authorizes everything, so no test in
# tests/github_jit/test_scheduling.py can see a missing
# scheduler:CreateSchedule grant, a missing iam:PassRole, or a queue whose
# visibility timeout is under the worker's own retry bound. Four defects in
# this feature came from exactly that blindness. Every expectation below is
# DERIVED -- the IAM actions from the boto calls scheduling.py actually
# makes, the visibility bound from the real GitHubJitConfig object, the
# schedule group from src/services/scheduler.py -- never hand-listed.
# ---------------------------------------------------------------------------

SCHEDULING_MODULE = "github_jit/scheduling.py"

#: boto3 method name -> the IAM action it requires. Only the two the module
#: is allowed to need; anything else it calls makes the derivation below
#: raise rather than silently under-reporting.
_SCHEDULER_ACTION_FOR_CALL = {
    "create_schedule": "scheduler:CreateSchedule",
    "get_schedule": "scheduler:GetSchedule",
    "update_schedule": "scheduler:UpdateSchedule",
    "delete_schedule": "scheduler:DeleteSchedule",
    "list_schedules": "scheduler:ListSchedules",
}


def _scheduler_calls_in_scheduling_module() -> set[str]:
    """Every ``scheduler_client.<method>(...)`` call in scheduling.py, by AST.

    Derived from SOURCE, so a future call added to the module appears here
    and the IAM comparison below fails until the grant is reviewed. A
    hand-list would only ever catch the call somebody already remembered.

    Matched on the PARAMETER NAME the module injects its client under, which
    is why this cannot silently match an unrelated ``.get_schedule`` on some
    other object.
    """
    import ast

    repo_root = TERRAFORM_DIR.parents[1]
    tree = ast.parse((repo_root / "src" / SCHEDULING_MODULE).read_text())
    found: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "scheduler_client"
        ):
            found.add(node.func.attr)
    return found


def _without_comments(hcl: str) -> str:
    """HCL with every ``#``/``//`` comment line removed.

    NECESSARY, not tidy. The absence pins below assert that a policy does not
    grant e.g. ``scheduler:*`` -- and the policies' own comments EXPLAIN that
    they must not. A substring check over prose would either fail on the
    explanation or, worse, pass on a real grant hidden inside a comment.
    Task 14 hit the same trap from the other direction (a comment naming
    ``aws_lambda_alias`` failed an absence pin) and reworded the comment; the
    right fix at this scale is to stop comparing against prose at all.
    """
    return "\n".join(line for line in hcl.splitlines() if not line.lstrip().startswith(("#", "//")))


def _grant_worker_policy() -> str:
    """COMMENT-FREE: see _without_comments."""
    return _without_comments(_policy_block("github_grant_worker_exec"))


def test_the_scheduling_module_calls_exactly_the_two_scheduler_apis_it_is_granted():
    """THE DERIVED PIN, in the honest direction: the grant worker's IAM must
    be exactly what the source needs -- no more (a worker that could DELETE a
    schedule could grant access that never expires) and no less (a missing
    grant is invisible to every moto test).

    Vacuity guard first: if the AST walk found nothing, every set comparison
    below would trivially agree.
    """
    calls = _scheduler_calls_in_scheduling_module()

    assert calls == {"create_schedule", "get_schedule"}, (
        "scheduling.py's scheduler calls have changed; the IAM grant below must be re-reviewed, "
        f"not merely widened: {sorted(calls)}"
    )
    unknown = calls - set(_SCHEDULER_ACTION_FOR_CALL)
    assert not unknown, f"unmapped scheduler calls, cannot derive IAM: {sorted(unknown)}"

    required = {_SCHEDULER_ACTION_FOR_CALL[call] for call in calls}
    policy = _grant_worker_policy()
    granted = {action for action in _SCHEDULER_ACTION_FOR_CALL.values() if f'"{action}"' in policy}

    assert granted == required, (
        f"the grant worker is granted {sorted(granted)} but scheduling.py needs exactly {sorted(required)}"
    )


def test_the_grant_worker_can_never_delete_or_move_an_expiry_schedule():
    """The asymmetry is the whole point. Creating a schedule is how expiry
    becomes durable; DELETING or MOVING one is how a grant becomes
    permanent. Cleanup of superseded schedules belongs to Tasks 18/19 on
    their own roles."""
    policy = _grant_worker_policy()

    for forbidden in ("scheduler:DeleteSchedule", "scheduler:UpdateSchedule", "scheduler:*"):
        assert forbidden not in policy, f"the grant worker must not hold {forbidden}"


def test_no_role_holds_a_scheduler_wildcard_anywhere():
    """Absence across EVERY .tf file, not just this one."""
    for name, raw in _every_tf_file().items():
        text = _without_comments(raw)
        assert "scheduler:*" not in text, name
        for statement in _statements_granting(text, "scheduler:CreateSchedule"):
            assert '"*"' not in statement.split("Resource", maxsplit=1)[-1], (
                f"{name} grants scheduler:CreateSchedule on a wildcard resource"
            )


def test_the_scheduler_grant_is_scoped_to_the_group_the_code_actually_uses(monkeypatch):
    from src.services.scheduler import schedule_group

    monkeypatch.setenv("SCHEDULE_GROUP", "custom-group")
    assert schedule_group() == "custom-group"
    statements = _statements_granting(_grant_worker_policy(), "scheduler:CreateSchedule")
    assert len(statements) == 1
    assert "schedule/${var.project_name}/" in statements[0]
    assert re.search(r"SCHEDULE_GROUP\s*=\s*var.project_name", _github_jit_tf())


def test_the_grant_worker_may_pass_ONLY_the_expiry_scheduler_role_and_only_to_scheduler():
    """iam:PassRole without a service condition lets a compromised worker
    hand this role to anything that accepts one -- and the role holds
    sqs:SendMessage on the revoke queue, i.e. the ability to forge
    revocation deliveries."""
    statements = _statements_granting(_grant_worker_policy(), "iam:PassRole")

    assert len(statements) == 1, f"expected exactly one PassRole statement, got {len(statements)}"
    statement = statements[0]
    passable = set(re.findall(r"aws_iam_role\.(\w+)\.arn", statement))
    assert passable == {"github_expiry_scheduler"}, sorted(passable)
    assert '"iam:PassedToService" = "scheduler.amazonaws.com"' in statement, (
        "PassRole must be conditioned on the service it may be passed to"
    )


def test_only_the_grant_worker_may_pass_the_expiry_scheduler_role():
    """Set equality across every file, so a second passer added anywhere
    shows up."""
    passers = _roles_holding("iam:PassRole", on_resource="aws_iam_role.github_expiry_scheduler.arn")

    assert passers == {"github_grant_worker_exec"}, sorted(passers)


def test_the_expiry_scheduler_role_may_only_enqueue_and_never_invoke():
    """An expiry one-shot ENQUEUES to the revoke queue. Direct invocation is
    delivered once: if the worker is unavailable at the deadline, the expiry
    is simply gone. A queued message survives that."""
    policy = _without_comments(_block(_github_jit_tf(), "aws_iam_role_policy", "github_expiry_scheduler_send"))

    assert '"sqs:SendMessage"' in policy
    for forbidden in ("lambda:InvokeFunction", "sqs:*", "dynamodb:", "kms:"):
        assert forbidden not in policy, f"the expiry scheduler role must not hold {forbidden}"


def test_the_expiry_scheduler_target_matches_the_real_revoke_queue():
    """The companion pin for a CONSTRUCTED ARN. The grant names the queue as
    a string (the queue is count-gated, so a reference would be invalid when
    the flag is off), which means nothing in Terraform connects the two --
    this test is what does."""
    text = _github_jit_tf()
    policy = _block(text, "aws_iam_role_policy", "github_expiry_scheduler_send")
    queue_block = _block(text, "aws_sqs_queue", "github_revoke")

    real_name = re.search(r'name\s+=\s+"([^"]+)"', queue_block).group(1)
    assert f":{real_name}" in policy, (
        f"the scheduler grant names a queue that is not the real revoke queue {real_name!r}"
    )
    # And it is the REVOKE queue, not the grant queue: an expiry delivered
    # onto the grant queue would be consumed by the wrong worker.
    grant_queue_name = re.search(r'name\s+=\s+"([^"]+)"', _block(text, "aws_sqs_queue", "github_grant")).group(1)
    assert f":{grant_queue_name}" not in policy


def test_the_queue_visibility_timeouts_exceed_the_configured_worker_bounds():
    """DERIVED from the real config object, never a restated literal.

    AWS's guidance for an SQS-triggered Lambda is a visibility timeout of at
    least six times the function timeout; a message becoming visible while
    its worker still runs hands the same delivery to a second consumer,
    which is the double-grant the operation lease exists to survive. The
    floor is therefore not a safe value -- STRICTLY greater is required, so
    raising worker_timeout_seconds without raising the queues fails here.
    """
    config = _sync_config()
    floor = 6 * (config.worker_timeout_seconds + config.github_http_timeout_seconds)

    text = _github_jit_tf()
    for queue in ("github_grant", "github_revoke"):
        block = _block(text, "aws_sqs_queue", queue)
        timeout = int(re.search(r"visibility_timeout_seconds\s+=\s+(\d+)", block).group(1))
        assert timeout > floor, (
            f"{queue}'s visibility timeout {timeout}s must strictly exceed six times the configured "
            f"worker+http bound ({floor}s), or a retried delivery becomes visible to a second consumer"
        )


def test_both_github_queues_have_a_bounded_redrive_to_their_own_dead_letter_queue():
    """Bounded, and to their OWN DLQ: a shared DLQ would mean a flood of
    failed grants buried the one dead-lettered revocation that represents
    access which did not expire."""
    text = _github_jit_tf()
    targets = {}
    for queue in ("github_grant", "github_revoke"):
        block = _block(text, "aws_sqs_queue", queue)
        assert "redrive_policy" in block, queue
        receive = int(re.search(r"maxReceiveCount\s+=\s+(\d+)", block).group(1))
        assert 1 <= receive <= 10, f"{queue}'s maxReceiveCount {receive} is not a bounded redrive"
        targets[queue] = re.search(r"aws_sqs_queue\.(\w+)\[0\]\.arn", block).group(1)

    assert targets == {"github_grant": "github_grant_dlq", "github_revoke": "github_revoke_dlq"}, targets


def test_every_github_dead_letter_queue_has_an_alarm_that_fires_on_ONE_message():
    """Design section 7: "Alert on ... any dead-letter message." A
    dead-lettered revocation IS access that did not expire, so the threshold
    is one message and not a depth trend. Derived by finding the DLQ
    resources and requiring an alarm dimensioned on each."""
    text = _github_jit_tf()
    dlqs = {name for name in re.findall(r'resource "aws_sqs_queue" "(\w+_dlq)"', text)}

    assert dlqs == {
        "github_grant_dlq",
        "github_revoke_dlq",
        "github_authorize_dlq",
        "github_team_grant_dlq",
        "github_team_revoke_dlq",
    }, sorted(dlqs)

    alarms = re.findall(r'resource "aws_cloudwatch_metric_alarm" "(\w+)"', text)
    alarmed = set()
    for alarm in alarms:
        block = _block(text, "aws_cloudwatch_metric_alarm", alarm)
        # SCOPED TO DLQ ALARMS (Task 18). This loop previously ran over EVERY
        # alarm in the file and asserted each was dimensioned on a queue
        # depth, which was true only while the DLQ alarms were the only ones.
        # Task 18 adds a log-metric alarm for a STUCK revocation -- a failure
        # the DLQ by construction never sees, because that delivery is ACKed.
        # The DLQ coverage assertion below is unweakened: it still derives
        # ``alarmed`` from the queue dimensions and requires it to equal the
        # full set of DLQs, so a DLQ losing its alarm still fails here.
        if "AWS/SQS" not in block:
            continue
        # NARROWED AGAIN IN FIX ROUND 1, by METRIC this time, for exactly the
        # reason Task 18 narrowed it by namespace: "every AWS/SQS alarm is a
        # DLQ-depth alarm" was true only while the DLQ alarms were the only SQS
        # ones. Fix round 1 adds ApproximateAgeOfOldestMessage alarms on the two
        # MAIN queues -- they catch a queue nothing is draining, which a DLQ by
        # construction never sees because the message was never even received.
        #
        # The threshold assertions below are specific to a DEPTH alarm (fire on
        # ONE message) and are wrong for an age gauge, so an age alarm must be
        # skipped here rather than forced to satisfy them.
        #
        # THE COVERAGE ASSERTION IS STILL UNWEAKENED: ``alarmed`` is derived
        # from the DEPTH alarms' queue dimensions and must still equal the full
        # DLQ set, so a DLQ losing its alarm fails here -- and the age alarms
        # have their own dedicated pins in
        # tests/terraform/test_github_jit_deploy.py, which is where their
        # derived threshold and their queue dimensions are checked.
        if "ApproximateAgeOfOldestMessage" in block:
            continue
        assert "ApproximateNumberOfMessagesVisible" in block, alarm
        assert "GreaterThanThreshold" in block and re.search(r"threshold\s+=\s+0", block), (
            f"{alarm} must fire on a SINGLE dead-lettered message, not on a depth trend"
        )
        # An empty DLQ publishes no datapoints at all: the default missing-data
        # treatment would park the alarm in INSUFFICIENT_DATA forever, which
        # looks exactly like healthy and never fires.
        assert 'treat_missing_data  = "notBreaching"' in block, alarm
        assert "aws_sns_topic.ops_email.arn" in block, f"{alarm} must page the human ops channel, not the alerts topic"
        alarmed.update(re.findall(r"aws_sqs_queue\.(\w+)\[0\]\.name", block))

    assert alarmed == dlqs, f"these DLQs have no alarm: {sorted(dlqs - alarmed)}"

    # AND THE SKIP IS NOT A LOOPHOLE. Every alarm this loop skipped must still
    # page the human channel and survive missing data -- otherwise "not an SQS
    # alarm" would become a way to ship an alarm that never fires.
    #
    # TASK 24 style note: this repo's log-metric alarms are written in two
    # equally valid HCL alignments (`treat_missing_data = "..."` vs the
    # aligned `treat_missing_data  = "..."` the DLQ-depth alarms above use),
    # so the assertion is whitespace-tolerant rather than pinned to one
    # style.
    for alarm in alarms:
        block = _block(text, "aws_cloudwatch_metric_alarm", alarm)
        if "AWS/SQS" in block:
            continue
        assert "aws_sns_topic.ops_email.arn" in block, alarm
        assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', block), alarm


def test_the_task_16_resources_are_all_gated_on_at_least_the_worker_flag():
    """Extends the pre-existing gating pin to the alarms, which reference
    count-gated queues and would fail the apply if they were not gated
    themselves. Asserted here rather than by widening that test's loop so
    the reason stays attached.

    ORIGINALLY this required the literal expression
    ``var.flag_github_jit_workers_enabled ? 1 : 0`` on every alarm, which held
    only because every alarm at the time watched a worker-only-gated resource
    (a queue, or the reconciliation sweep). The two GitHub-error-alarm-gap
    alarms for the grant lane (github_broker_grant_errors,
    github_grant_worker_errors) are correctly gated MORE tightly than that --
    ``workers_enabled && grant_enabled`` -- to mirror the functions they
    watch exactly (see tests/terraform/test_github_jit_error_alarms.py's
    ``test_each_new_alarms_count_gate_matches_its_functions_count_gate``,
    which is the test that actually defends "an alarm's gate must match its
    function's gate"). This test was narrowed to what remained true for
    every alarm without exception at the time: none of them could ever
    exist with the master switch off, so the worker flag had to appear in
    every count expression.

    TASK 24 EXCEPTION: an alarm whose metric comes from a filter declared on
    the BOUNDARY's own log group (``aws_cloudwatch_log_group.slack_boundary``)
    is correctly NEVER gated -- the boundary is not count-gated at all, it
    is the function every Slack and web request enters, live regardless of
    any GitHub JIT flag. An alarm gated on ``flag_github_jit_workers_enabled``
    while its filter reads an always-live log group would not reflect
    anything real about when the alarm can exist; the correct statement for
    such an alarm is "it always can", which is exactly what having no
    ``count`` line means.

    TASK 24 FIX ROUND 1 (OPUS REVIEW, M-4): the exemption is now STRUCTURAL,
    not a hardcoded alarm name. A hardcoded ``if alarm ==
    "github_config_blocked"`` would silently exempt exactly one alarm
    forever and say nothing about a SECOND boundary alarm added later (this
    same fix round adds ``github_decision_request_policy_error``, which
    needs the identical exemption for the identical reason) -- so instead
    this resolves each alarm's OWN metric back to the ``aws_cloudwatch_log_
    metric_filter`` resource it names (via ``metric_name =
    aws_cloudwatch_log_metric_filter.<name>...``), and exempts it only if
    THAT filter's own ``log_group_name`` is
    ``aws_cloudwatch_log_group.slack_boundary.name`` (the boundary,
    unqualified -- never ``slack_boundary[0]``, which would be a
    count-gated reference and thus a DIFFERENT resource entirely). An alarm
    with no such filter reference (every SQS/Lambda-Errors alarm) falls
    through to the full check below, unweakened.
    """
    text = _github_jit_tf()
    for alarm in re.findall(r'resource "aws_cloudwatch_metric_alarm" "(\w+)"', text):
        block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", alarm))
        filter_match = re.search(r"aws_cloudwatch_log_metric_filter\.(\w+?)(?:\[0\])?\.metric_transformation", block)
        if filter_match is not None:
            filter_block = _no_comments(_block(text, "aws_cloudwatch_log_metric_filter", filter_match.group(1)))
            if "log_group_name = aws_cloudwatch_log_group.slack_boundary.name" in filter_block:
                # THE UNGATED-FILTER SIDE OF THE EXEMPTION IS ITSELF CHECKED:
                # an alarm exempted here must point at a filter that is ALSO
                # not count-gated, or "the boundary is never gated" would be
                # asserted about a filter this test never verified is true.
                filter_count_lines = [
                    line.strip() for line in filter_block.splitlines() if line.strip().startswith("count")
                ]
                assert filter_count_lines == [], (
                    f"{alarm}'s filter {filter_match.group(1)} claims to read the always-live boundary "
                    f"log group but is itself count-gated: {filter_count_lines}"
                )
                continue
        count_line = [line.strip() for line in block.splitlines() if line.strip().startswith("count")][0]
        assert "var.flag_github_jit_workers_enabled" in count_line, alarm


def test_no_ttl_block_was_introduced_by_the_expiry_work():
    """TTL IS RETENTION ONLY, NEVER THE EXPIRY ENGINE. DynamoDB deletes TTL
    rows on a best-effort basis up to 48 hours late, so a TTL-driven expiry
    would leave GitHub access live for days. Restates the pre-existing
    table-level check at the level of the whole file, because this is the
    task most tempted to add one."""
    text = _github_jit_tf()

    assert "ttl {" not in text
    assert "aws_dynamodb_table_ttl" not in text


def test_the_scheduling_module_never_reaches_for_aws_credentials_or_a_provider_factory():
    """Design section 8 for the worker path: no shared provider factory, no
    role assumption, no AWS credential read. Asserted from SOURCE."""
    repo_root = TERRAFORM_DIR.parents[1]
    source = (repo_root / "src" / SCHEDULING_MODULE).read_text()

    for forbidden in ("assume_role", "AWS_SECRET_ACCESS_KEY", "get_provider", "provider_factory"):
        assert forbidden not in source, f"scheduling.py must not reference {forbidden}"


# ---------------------------------------------------------------------------
# TASK 17: the grant worker -- the only function that causes a GitHub write.
#
# MOTO AUTHORIZES EVERYTHING, so nothing in tests/github_jit/test_grant.py can
# see a missing IAM grant, a missing environment variable, or a queue that
# never delivers. Every pin below reads the terraform source, and each one
# derives its expectation FROM SOURCE rather than restating a literal.
# ---------------------------------------------------------------------------

GRANT_HANDLER_MODULE = "src/app_github_grant.py"


def _grant_worker_block() -> str:
    return _block(_github_jit_tf(), "aws_lambda_function", "github_grant_worker")


def test_the_grant_worker_runs_the_handler_its_module_defines():
    """Derived from the module's AST, not from a literal string here."""
    import ast

    source = (TERRAFORM_DIR.parents[1] / GRANT_HANDLER_MODULE).read_text()
    handlers = [
        node.name
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name.endswith("lambda_handler")
    ]
    assert handlers == ["lambda_handler"], handlers

    module = GRANT_HANDLER_MODULE.removesuffix(".py").replace("/", ".")
    assert f'command = ["{module}.{handlers[0]}"]' in _grant_worker_block()


def test_every_env_var_the_grant_worker_transitively_reads_is_set_on_its_function():
    """THE PIN THAT MOTO CANNOT SUBSTITUTE FOR.

    Derived by AST walk over the handler and its ``src/github_jit/**`` import
    closure -- including the ``get_table_name("literal")`` shape, which is the
    most important one: a missing table variable does NOT raise, it silently
    addresses ``src/config.py``'s TABLE_DEFAULTS name, which in a non-default
    deployment does not exist.

    The closure-vs-scanned split is inherited deliberately: whole-module
    scanning ``src/config.py`` would demand the Slack signing secret on a
    worker that must never receive it.
    """
    required = _env_vars_the_grant_worker_reads()

    # Vacuity guards -- a walk that silently failed would produce a small set
    # that trivially passes.
    assert "GITHUB_AUTHORIZATION_KEY_ID" in required, "the verify-key read is not being seen"
    assert "GITHUB_ENTITLEMENTS_TABLE" in required, "the get_table_name derivation has gone blind"
    assert "GITHUB_CATALOG_TABLE" in required, "the catalog get_table_name derivation has gone blind"
    assert "GITHUB_REVOKE_QUEUE_ARN" in required, "the expiry-target read is not being seen"
    assert "GITHUB_ORGANIZATIONS" in required, "the organization-list read is not being seen"
    assert len(required) >= 8, f"only found {sorted(required)} -- the scan has gone stale"

    environment = _grant_worker_block().split("environment {", maxsplit=1)[1]
    missing = sorted(name for name in required - RUNTIME_PROVIDED_ENV if name not in environment)

    assert not missing, f"the grant worker reads these but terraform does not set them: {missing}"


def _env_vars_the_grant_worker_reads() -> set[str]:
    return _env_vars_the_sync_handler_reads(GRANT_HANDLER_MODULE)


def test_the_grant_worker_never_receives_the_app_credential():
    """It holds a BROKERED token and can never mint one. Holding the App id
    and key would make the broker -- and therefore the whole lane
    separation -- decorative."""
    variables_block = _grant_worker_block().split("variables = {", maxsplit=1)[1].split("\n    }", maxsplit=1)[0]
    assignments = [
        line.split("=", 1)[0].strip()
        for line in variables_block.splitlines()
        if "=" in line and not line.strip().startswith("#")
    ]

    assert "GITHUB_APP_PRIVATE_KEY_SECRET_ARN" not in assignments
    assert "GITHUB_APP_ID" not in assignments
    assert "GITHUB_APPS" not in assignments
    # TASK 21: SLACK_GATEWAY_FUNCTION_NAME is the one allowed exception, the
    # same narrow carve-out as the revoke worker's equivalent pin -- it is a
    # function NAME, not a credential; the boundary Lambda holds the bot
    # token, and this worker only ever invokes it through the gateway to
    # nudge the follow-up. The SSM_ ban and the ban on every OTHER
    # Slack-prefixed name still bite.
    assert not [
        name
        for name in assignments
        if name.startswith("SSM_") or ("SLACK" in name and name != "SLACK_GATEWAY_FUNCTION_NAME")
    ], assignments
    assert "GITHUB_AUTHORIZATION_KEY_ID" in assignments, "the pin is not reading the variables block at all"
    assert "secretsmanager" not in _policy_block("github_grant_worker_exec")


def test_the_grant_worker_can_verify_an_authorization_but_never_sign_one():
    """The asymmetry that makes an envelope evidence rather than a claim. A
    worker that could sign could authorize its own grants."""
    policy = _policy_block("github_grant_worker_exec")
    assert "kms:Verify" in policy
    assert "kms:Sign" not in policy


def test_the_grant_worker_may_invoke_exactly_its_broker_lane_and_the_boundary_live_alias():
    """TASK 21. Set equality ACROSS EVERY FILE, so this worker's
    ``lambda:InvokeFunction`` reach can never widen unnoticed.

    The worker's invoke grants are DELIBERATELY split across two policy
    resources -- ``github_grant_worker_broker_invoke`` (Task 17, the broker
    lane) and ``github_grant_worker_exec`` (this task, the follow-up nudge)
    -- so a single-policy scan would only ever see half of them. This test
    reads every ``aws_iam_role_policy`` block whose ``role =`` line names
    this role, in ANY file, exactly like ``_roles_holding`` does for the
    broker-lane pins above: a resource added to either existing statement, or
    a third statement anywhere, fails this rather than quietly widening the
    worker's reach.
    """
    resources: set[str] = set()
    for text in _every_tf_file().values():
        for chunk in text.split('resource "aws_iam_role_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            if not re.search(r"role\s*=\s*aws_iam_role\.github_grant_worker_exec\.(?:id|name)", body):
                continue
            for statement in _statements_granting(body, "lambda:InvokeFunction"):
                block = statement.split("Resource", maxsplit=1)[1]
                resources.update(re.findall(r'"([^"]+)"', block))

    assert resources, "the grant worker holds no lambda:InvokeFunction statement at all"
    assert resources == {
        f"arn:aws:lambda:${{var.aws_region}}:${{var.aws_account_id}}:function:{TERRAFORM_PROJECT_FUNCTION_PREFIX}-github-broker-grant",
        "${aws_lambda_function.slack_boundary.arn}:live",
    }, f"the grant worker may invoke {sorted(resources)} -- exactly its broker lane and the boundary's live alias"


def test_the_grant_worker_consumes_the_real_grant_queue():
    """THE COMPANION PIN for the constructed SQS ARN.

    The role policy builds the queue ARN as a STRING (it is not count-gated,
    and ``aws_sqs_queue.github_grant[0].arn`` is an invalid reference when the
    gate flag is false), so nothing in Terraform connects that string to the
    real resource. This is what closes the gap -- the same shape as
    ``test_the_expiry_scheduler_target_matches_the_real_revoke_queue``.

    WITHOUT the three consume actions the event source mapping silently never
    delivers: no error, no invocation, an empty chart. Moto cannot see it.
    """
    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_grant")
    queue_name = queue_block.split('name                       = "', maxsplit=1)[1].split('"', maxsplit=1)[0]

    policy = _policy_block("github_grant_worker_exec")
    assert f':{queue_name}"' in policy, f"the grant worker's SQS grant does not name the real queue {queue_name!r}"
    # PARSED, not substring-matched. ``"sqs:ReceiveMessage" in policy`` is
    # satisfied by ``"sqs:ReceiveMessageXX"`` -- a typo'd action name that
    # AWS would reject at apply time while the pin stayed green. Mutation M11
    # survived exactly that way, so the actions are compared as EXACT tokens.
    import re

    declared = set(re.findall(r'"(sqs:[A-Za-z]+)"', policy))
    assert declared == {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"}, (
        f"the grant worker's SQS actions are {sorted(declared)} -- the event source mapping polls with "
        "this role, so a missing or misspelt action means it silently never delivers"
    )

    mapping = _block(_github_jit_tf(), "aws_lambda_event_source_mapping", "github_grant_worker")
    assert "aws_sqs_queue.github_grant[0].arn" in mapping
    assert "aws_lambda_function.github_grant_worker[0].arn" in mapping
    assert 'function_response_types = ["ReportBatchItemFailures"]' in mapping


# ---------------------------------------------------------------------------
# TASK 20: ONLY the authority may sqs:SendMessage on the grant queue.
# ---------------------------------------------------------------------------


def _resource_list_is_for_the_grant_queue(resource_text: str, *, queue_name: str, resource_name: str) -> bool:
    """Whether one ``Resource = [...]`` entry (or ``"*"``) could reach the
    QUEUE named ``queue_name`` -- as opposed to some other resource
    entirely, or its DLQ.

    OPUS REVIEW, FIX ROUND 1, FINDING 1: the original pin only matched the
    CONSTRUCTED ARN STRING (``:cloud-access-bot-github-grant"``), so it was
    structurally blind to three other ways a statement can reach the exact
    same queue:

    * A DIRECT TERRAFORM REFERENCE -- ``aws_sqs_queue.github_grant.arn``,
      ``aws_sqs_queue.github_grant[0].arn``, or the ``one(...)`` form a
      count-gated resource sometimes uses instead of the ``[0]`` index.
    * A BARE ``"*"`` OR A WILDCARD ARN PATTERN that HAPPENS to also match
      the grant queue's name (e.g. ``arn:aws:sqs:*:*:cloud-access-bot-github-*``).
      AWS matches these literally; a hand-scan for the exact resource string
      would miss every one of them.

    Deliberately NOT matched against the DLQ: ``cloud-access-bot-github-grant-dlq``
    contains ``cloud-access-bot-github-grant`` as a substring, so the same
    trap the constructed-ARN check already had to dodge (the trailing-quote
    trick) applies here too -- a resource string is only "the grant queue"
    if it names that queue and NOT the queue-dash-dlq.

    TASK 24 FIX ROUND 1 (OPUS REVIEW, I-1): the direct-reference arm used to
    hardcode ``aws_sqs_queue\\.github_grant`` regardless of which queue this
    call was checking, so a mutation granting
    ``Resource = [aws_sqs_queue.github_authorize_dlq[0].arn]`` (or the
    ``one(...)`` form) to a SECOND role passed silently when this function
    was called with ``queue_name="cloud-access-bot-github-authorize-dlq"``
    -- the direct-reference regexes never even looked at that queue's own
    resource name. ``resource_name`` is now the TERRAFORM LOCAL NAME (e.g.
    ``github_grant`` or ``github_authorize_dlq``, as opposed to
    ``queue_name``, the STRING the ``name`` attribute is set to) and the
    direct-reference patterns are built from it, so a direct reference to
    ANY OTHER queue resource (including its own DLQ, whose local name
    always differs) still correctly does not match.
    """
    if '"*"' in resource_text or resource_text.strip() == "*":
        return True
    # Direct terraform references, in every shape this codebase uses them,
    # parameterized by the REAL terraform resource name being checked.
    escaped_resource_name = re.escape(resource_name)
    for pattern in (
        rf"aws_sqs_queue\.{escaped_resource_name}\.arn",
        rf"aws_sqs_queue\.{escaped_resource_name}\[0\]\.arn",
        rf"one\(aws_sqs_queue\.{escaped_resource_name}\[\*\]\.arn\)",
    ):
        if re.search(pattern, resource_text):
            return True

    # A WILDCARD OR INTERPOLATED ARN STRING that matches the grant queue's
    # name but is not anchored to the exact constructed string -- e.g.
    # "arn:aws:sqs:*:*:cloud-access-bot-github-*" (a literal '*' wildcard)
    # or "arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-*"
    # (the SAME wildcard, but with the region/account written as Terraform
    # interpolations rather than literal '*' -- OPUS REVIEW, FIX ROUND 2:
    # this second shape is the one every OTHER queue ARN in this file
    # actually uses, so treating '*' as the only wildcard token missed it
    # entirely).
    #
    # Built as a GLOB: both a literal '*' AND a '${...}' interpolation
    # become '.*' before matching, then compared against a placeholder ARN
    # built the SAME way -- with its own region/account also replaced by
    # '.*' -- so an interpolated exact match (no trailing '*' at all, the
    # ordinary constructed-ARN case) still matches, and a wildcard confined
    # to a DIFFERENT queue name is still rejected.
    def _globbed(arn: str) -> str:
        pattern = re.escape(arn)
        pattern = pattern.replace(re.escape("*"), ".*")
        pattern = re.sub(r"\\\$\\\{[^}]*\\\}", ".*", pattern)
        return "^" + pattern + "$"

    for literal in re.findall(r'"(arn:aws:sqs:[^"]*)"', resource_text):
        if re.match(_globbed(literal), f"arn:aws:sqs:${{var.aws_region}}:${{var.aws_account_id}}:{queue_name}"):
            return True
    # The exact constructed ARN string, excluding the DLQ (trailing-quote
    # trick, same as test_the_grant_worker_consumes_the_real_grant_queue).
    return f":{queue_name}" + '"' in resource_text


def _extract_resource_list(statement: str) -> str:
    """The text of the ``Resource`` value -- LIST or SCALAR form, both.

    OPUS REVIEW, FIX ROUND 1: the naive ``Resource\\s*=\\s*\\[(.*?)\\]``
    non-greedy pattern (the same one ``test_the_boundary_self_invoke_names_
    exactly_the_live_alias`` already uses, where it happens to be safe
    because none of ITS resource strings contain a nested ``[``) breaks the
    moment a resource entry is a direct Terraform reference with an INDEX --
    ``aws_sqs_queue.github_grant[0].arn`` -- because the non-greedy match
    stops at that entry's OWN ``]`` rather than the list's closing one,
    silently truncating the resource text to
    ``aws_sqs_queue.github_grant[0`` and making every downstream pattern
    match against a value that was never real. Found by mutation-proving
    this exact case: a second role with
    ``Resource = [aws_sqs_queue.github_grant[0].arn]`` passed the pin
    silently until this was fixed. Depth-counts brackets instead, so the
    list's real end is the first ``]`` that brings depth back to zero.

    OPUS REVIEW, FIX ROUND 2: round 1 assumed ``Resource`` is ALWAYS the
    list form (``Resource = [...]``). ``Resource = "..."`` and
    ``Resource = <a bare reference>`` are BOTH widely used elsewhere in this
    repo (``agent_vending.tf``, ``ci_iam.tf``) -- the OLD pin
    (round 0, a plain ``:queue_name\"`` substring check) caught the SCALAR
    constructed-ARN form just fine, since it never cared about brackets at
    all; round 1's bracket-only extractor was a REGRESSION against exactly
    that shape, returning ``""`` (a bracket search finds no ``[`` at all,
    or finds an unrelated one further down the statement) for a scalar
    ``Resource``, silently making every scalar grant on the queue invisible.

    Fixed by checking, right after ``Resource\\s*=\\s*``, whether the next
    non-whitespace character is ``[``. If it is, depth-count exactly as
    round 1 did. If it is NOT, this is the SCALAR form: take everything from
    there to the end of the line (a scalar Resource is always a single HCL
    expression on one line in this codebase's style, matching every existing
    example above), stripping a trailing comma if present.
    """
    match = re.search(r"Resource\s*=\s*", statement)
    if match is None:
        return ""
    value_start = match.end()
    if value_start < len(statement) and statement[value_start] == "[":
        depth = 0
        for offset in range(value_start, len(statement)):
            char = statement[offset]
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth == 0:
                    return statement[value_start + 1 : offset]
        return statement[value_start + 1 :]  # pragma: no cover - unterminated list
    # SCALAR FORM: to the end of the line, trailing comma stripped.
    line_end = statement.find("\n", value_start)
    scalar = statement[value_start : line_end if line_end != -1 else len(statement)]
    return scalar.rstrip().rstrip(",")


def _grant_queue_sqs_holders(action: str, *, queue_name: str, resource_name: str) -> set[str]:
    """Every IAM role granted ``action`` on the QUEUE named ``queue_name``
    (terraform local name ``resource_name``), matched by REAL RESOURCE
    IDENTITY (direct reference, wildcard, or the constructed ARN) rather
    than by one hard-coded string shape. See
    ``_resource_list_is_for_the_grant_queue`` for the forms covered.

    ``resource_name`` is REQUIRED, not defaulted to ``github_grant`` (final
    wave, group E): a default here is exactly the shape TASK 24 FIX ROUND 1
    (OPUS REVIEW, I-1) found unsafe for ``_resource_list_is_for_the_grant_
    queue`` itself -- a caller that forgets to pass it for a NEW queue would
    silently fall back to checking the grant queue's own resource name
    instead, passing vacuously rather than failing loudly. Every call site
    now names its queue's resource explicitly: ``github_grant`` for the
    original grant-queue callers, ``github_authorize_dlq`` for the
    authorize-DLQ sender pin.
    """
    holders: set[str] = set()
    for text in _every_tf_file().values():
        for chunk in text.split('resource "aws_iam_role_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            role_match = re.search(r"role\s*=\s*aws_iam_role\.(\w+)\.(?:id|name)", body)
            if role_match is None:
                continue
            for statement in _statements_granting(body, action):
                resource_text = _extract_resource_list(statement)
                if _resource_list_is_for_the_grant_queue(
                    resource_text, queue_name=queue_name, resource_name=resource_name
                ):
                    holders.add(role_match.group(1))
    return holders


def test_the_authority_is_the_only_sender_to_the_grant_queue():
    """THE SENDER-SET PIN (spec 6.1/6.2). The authority signs an envelope
    and must be the one that hands it to the worker -- a second role able to
    enqueue could re-queue a stale or forged envelope without ever passing
    back through re-evaluation and the claim transaction, which is exactly
    the boundary the signing key (``test_ONLY_the_authority_role_may_sign_
    an_execution_authorization``) already defends on the mint side. This is
    its send-side twin.

    OPUS REVIEW, FIX ROUND 1: matched by REAL RESOURCE IDENTITY
    (``_grant_queue_sqs_holders``), not by one hard-coded ARN-string shape --
    a second role granted ``sqs:SendMessage``/``sqs:*`` via a direct
    ``aws_sqs_queue.github_grant[0].arn`` reference, a bare ``"*"``, or a
    wildcard ARN pattern that happens to match this queue's name is now
    caught the same as the constructed-string form.

    OPUS REVIEW, FIX ROUND 2: round 1's ``Resource`` extractor assumed the
    LIST form (``Resource = [...]``) unconditionally, so it returned ``""``
    for the SCALAR form (``Resource = "..."`` / ``Resource = <a bare
    reference>``, no brackets at all) -- widely used elsewhere in this repo
    (``agent_vending.tf``, ``ci_iam.tf``) and a REGRESSION
    against round 0's plain substring check, which never cared about
    brackets and so caught the scalar constructed ARN just fine.
    ``_extract_resource_list`` now branches on whether the value starts with
    ``[``. Round 1's wildcard glob also silently failed on the shape every
    OTHER queue ARN in this file actually uses -- region/account written as
    ``${var.aws_region}``/``${var.aws_account_id}`` interpolations rather
    than a literal ``*`` -- because only a literal ``*`` was translated to a
    glob wildcard; interpolations now are too.

    Mutation-proven (scratch copy of the ``.tf`` file, restored after each,
    never the real file and never a stash): a second role with...

    * ``Resource = [aws_sqs_queue.github_grant[0].arn]`` (round 1's own
      case) -> fails.
    * ``Resource = ["*"]`` (round 1's own case) -> fails.
    * ``Resource = aws_sqs_queue.github_grant[0].arn`` -- SCALAR, no
      brackets -> fails.
    * ``Resource = "*"`` -- SCALAR wildcard -> fails.
    * ``Resource = "arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-grant"``
      -- SCALAR, the constructed ARN written without a list -> fails.
    * ``Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-*"]``
      -- LIST, interpolated wildcard (not a literal ``*`` region/account) ->
      fails.
    * An ``aws_sqs_queue_policy`` on the grant queue (checked separately
      below, since a queue POLICY is a resource-based grant an IAM
      role-policy scan cannot see at all) -> fails.

    NO FALSE POSITIVES, also mutation-checked: the SAME shapes (list,
    scalar, interpolated wildcard) pointed at the grant DLQ or the revoke
    queue instead -> the real (unmutated) senders set is unaffected; a
    wildcard confined to ``cloud-access-bot-github-revoke*`` or
    ``cloud-access-bot-github-grant-dlq`` does not also match the grant
    queue's own name.
    """
    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_grant")
    queue_name = queue_block.split('name                       = "', maxsplit=1)[1].split('"', maxsplit=1)[0]

    senders = _grant_queue_sqs_holders("sqs:SendMessage", queue_name=queue_name, resource_name="github_grant")
    assert senders, "the sender pin found no statements -- it is passing vacuously"
    assert senders == {"github_authority_exec"}, (
        f"only the authority may send to the grant queue, got: {sorted(senders)}"
    )
    # A DENYLIST ON sqs:SendMessage IS DEFEATED BY sqs:* -- the same
    # widening the wildcard test above already refuses for kms:Sign. The
    # authority itself holds ONLY sqs:SendMessage (never a wildcard), so no
    # role -- including the authority -- may hold sqs:* here.
    assert _grant_queue_sqs_holders("sqs:*", queue_name=queue_name, resource_name="github_grant") == set(), (
        "a role holds sqs:* on the grant queue -- that widens the sender set beyond "
        "what the SendMessage-only pin can see"
    )

    # A QUEUE POLICY IS A DIFFERENT MECHANISM ENTIRELY: aws_sqs_queue_policy
    # is a RESOURCE-BASED grant attached to the queue itself, invisible to
    # every check above (which scans aws_iam_role_policy bodies only). A
    # policy naming the grant queue could authorize a sender this file's
    # IAM-role scan would never see -- e.g. a cross-account or
    # everyone-in-this-account SendMessage grant with no aws_iam_role
    # anywhere near it.
    for name_suffix, text in _every_tf_file().items():
        for chunk in text.split('resource "aws_sqs_queue_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            assert "github_grant" not in body, (
                f"an aws_sqs_queue_policy in {name_suffix} references the grant queue -- "
                "a resource-based policy can grant SendMessage outside the IAM role scan entirely"
            )


def test_the_authority_sends_to_the_real_grant_queue():
    """THE COMPANION PIN for the constructed SQS ARN and URL, the same shape
    as ``test_the_grant_worker_consumes_the_real_grant_queue``: the
    authority's policy builds the queue's ARN as a STRING (count-gated
    resources cannot be referenced from a not-count-gated role policy), and
    its environment resolves the URL through the constructed
    ``local.github_grant_queue_url`` rather than a direct reference (the
    same reason ``github_revoke_queue_url`` is constructed) -- so nothing in
    Terraform otherwise connects either string to the real resource.
    """
    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_grant")
    queue_name = queue_block.split('name                       = "', maxsplit=1)[1].split('"', maxsplit=1)[0]

    policy = _policy_block("github_authority_exec")
    assert f':{queue_name}"' in policy, f"the authority's SQS grant does not name the real queue {queue_name!r}"
    declared = set(re.findall(r'"(sqs:[A-Za-z]+)"', policy))
    assert declared == {"sqs:SendMessage"}, (
        f"the authority's SQS actions are {sorted(declared)} -- it SENDS the signed envelope and never consumes"
    )

    # THE LOCAL ITSELF must name the real queue -- the function's
    # environment only references `local.github_grant_queue_url` by name, so
    # the queue identity has to be checked at the local's own definition.
    # ANCHORED TO THE SPECIFIC LOCAL, not a bare substring anywhere in the
    # locals block: a bare `f"/{queue_name}"` check would also be satisfied
    # by the string landing on `github_revoke_queue_url` or any other local
    # by mistake.
    locals_text = _github_jit_tf().split("locals {", maxsplit=1)[1].split("\n}", maxsplit=1)[0]
    pattern = (
        r"github_grant_queue_url\s*=\s*"
        r'"https://sqs\.\$\{var\.aws_region\}\.amazonaws\.com/\$\{var\.aws_account_id\}/' + re.escape(queue_name) + r'"'
    )
    assert re.search(pattern, locals_text), (
        f"local.github_grant_queue_url does not resolve to the real queue {queue_name!r}"
    )

    function_block = _block(_github_jit_tf(), "aws_lambda_function", "github_authority")
    assert "GITHUB_GRANT_QUEUE_URL = local.github_grant_queue_url" in function_block, (
        "the authority's environment does not reference local.github_grant_queue_url"
    )


def test_the_authority_is_wired_for_team_requests():
    """The team path's table is read one row at a time, its envelope goes to the
    real team queue and its environment names all three.
    """
    policy = _no_comments(_policy_block("github_authority_exec"))
    statements = _iam_statements(policy)

    [table] = [s for s in statements if "github_team_entitlements" in s]
    assert _values(table, "Action|actions") == ["dynamodb:GetItem"]
    assert re.findall(r"Resource\s*=\s*(.+)", table) == ["[aws_dynamodb_table.github_team_entitlements.arn]"]

    [send] = [s for s in statements if "github-team-grant" in s]
    assert _values(send, "Action|actions") == ["sqs:SendMessage"]
    assert _values(send, "Resource|resources") == [
        "arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-team-grant"
    ]

    queue = _block(_github_jit_tf(), "aws_sqs_queue", "github_team_grant")
    assert 'name                       = "cloud-access-bot-github-team-grant"' in queue
    function = _block(_github_jit_tf(), "aws_lambda_function", "github_authority")
    for name, value in (
        ("GITHUB_CATALOG_TABLE", "aws_dynamodb_table.github_catalog.name"),
        ("GITHUB_TEAM_ENTITLEMENTS_TABLE", "aws_dynamodb_table.github_team_entitlements.name"),
        ("GITHUB_TEAM_GRANT_QUEUE_URL", "local.github_team_grant_queue_url"),
    ):
        assert re.search(rf"^\s*{name}\s*=\s*{re.escape(value)}\s*$", function, re.MULTILINE), name


def test_the_grant_worker_timeout_and_the_queue_visibility_stay_in_the_six_times_relationship():
    """RE-DERIVED AGAINST THE DECLARED TIMEOUT, as Task 16 required once this
    function existed.

    Task 16's pin could only derive a config-based FLOOR (6 x 35 = 210)
    because the function did not exist yet, and its report says explicitly
    that the real bound must be re-derived here. AWS's guidance for an
    SQS-triggered Lambda is a visibility timeout of at least six times the
    function timeout; a message becoming visible while its worker still runs
    means two consumers of one grant delivery.

    Both numbers are READ FROM SOURCE, so raising either without the other
    fails this.
    """
    import re

    timeout = int(re.search(r"^\s*timeout\s*=\s*(\d+)", _grant_worker_block(), re.MULTILINE).group(1))
    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_grant")
    visibility = int(re.search(r"visibility_timeout_seconds\s*=\s*(\d+)", queue_block).group(1))

    from src.github_jit.config import GitHubJitConfig

    config = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
    assert timeout > config.worker_timeout_seconds, (
        f"the Lambda timeout ({timeout}s) must exceed the client's own budget "
        f"({config.worker_timeout_seconds}s), or the function dies while the client believes it has time"
    )
    assert visibility >= timeout * 6, (
        f"queue visibility {visibility}s is below six times the function timeout {timeout}s"
    )


def test_nothing_public_can_reach_the_grant_worker():
    """The queue is the only way in. A resource-based invoke policy or a
    function URL would be a route straight past it."""
    block = _grant_worker_block()
    assert "aws_lambda_function_url" not in _github_jit_tf()
    assert "reserved_concurrent_executions" in block, "cleanup must not be starvable by a grant flood"


# ---------------------------------------------------------------------------
# TASK 18. THE REVOKE WORKER.
# ---------------------------------------------------------------------------
#
# THE MOTO/IAM RULE, which cost this feature five defects: moto authorizes
# everything, so no mocked test can see a missing IAM grant or env var. Task
# 17 found the GRANT worker held no SQS consume permissions at all -- its
# event source mapping would have delivered nothing, silently, with every
# mocked test green. The revoke worker had the SAME gap, and these pins are
# what close it.

REVOKE_HANDLER_MODULE = "src/app_github_revoke.py"


def _revoke_worker_block() -> str:
    return _block(_github_jit_tf(), "aws_lambda_function", "github_revoke_worker")


def _env_vars_the_revoke_worker_reads() -> set[str]:
    return _env_vars_the_sync_handler_reads(REVOKE_HANDLER_MODULE)


def test_the_revoke_worker_runs_the_handler_its_module_defines():
    """Derived from the module's AST, not from a literal string here."""
    import ast

    source = (TERRAFORM_DIR.parents[1] / REVOKE_HANDLER_MODULE).read_text()
    handlers = [
        node.name
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name.endswith("lambda_handler")
    ]
    assert handlers == ["lambda_handler"], handlers

    module = REVOKE_HANDLER_MODULE.removesuffix(".py").replace("/", ".")
    assert f'command = ["{module}.{handlers[0]}"]' in _revoke_worker_block()


def test_every_env_var_the_revoke_worker_transitively_reads_is_set_on_its_function():
    """THE PIN THAT MOTO CANNOT SUBSTITUTE FOR.

    Derived by AST walk over the handler and its ``src/github_jit/**`` import
    closure, including the ``get_table_name("literal")`` shape -- a missing
    table variable does NOT raise, it silently addresses a default name that
    in a non-default deployment does not exist.
    """
    required = _env_vars_the_revoke_worker_reads()

    # Vacuity guards -- a walk that silently failed would produce a small set
    # that trivially passes.
    assert "GITHUB_ENTITLEMENTS_TABLE" in required, "the get_table_name derivation has gone blind"
    assert "GITHUB_REVOKE_BROKER_FUNCTION_NAME" in required, "the broker-name read is not being seen"
    assert "GITHUB_ORGANIZATIONS" in required, "the configured-scope read is not being seen"
    assert len(required) >= 3, f"only found {sorted(required)} -- the scan has gone stale"

    environment = _revoke_worker_block().split("environment {", maxsplit=1)[1]
    missing = sorted(name for name in required - RUNTIME_PROVIDED_ENV if name not in environment)

    assert not missing, f"the revoke worker reads these but terraform does not set them: {missing}"


def test_the_revoke_worker_consumes_the_real_revoke_queue():
    """THE GAP TASK 17 FOUND ON THE GRANT SIDE, CLOSED ON THIS ONE.

    Before this task ``github_revoke_worker_exec`` held DynamoDB and KMS and
    NO SQS actions whatsoever, so the event source mapping would have polled
    with a role that cannot receive: no error, no invocation, an empty chart,
    and every expiry silently undelivered. Nothing mocked can see it.
    """
    import re

    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_revoke")
    queue_name = queue_block.split('name                       = "', maxsplit=1)[1].split('"', maxsplit=1)[0]
    policy = _policy_block("github_revoke_worker_exec")
    assert f':{queue_name}"' in policy, f"the revoke worker's SQS grant does not name the real queue {queue_name!r}"

    # PARSED as exact tokens, not substring-matched: ``"sqs:ReceiveMessage" in
    # policy`` is satisfied by ``"sqs:ReceiveMessageXX"``, which AWS rejects at
    # apply time while the pin stays green.
    declared = set(re.findall(r'"(sqs:[A-Za-z]+)"', policy))
    assert declared == {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"}, (
        f"the revoke worker's SQS actions are {sorted(declared)} -- the event source mapping polls with "
        "this role, so a missing or misspelt action means cleanup silently never runs"
    )

    mapping = _block(_github_jit_tf(), "aws_lambda_event_source_mapping", "github_revoke_worker")
    assert "aws_sqs_queue.github_revoke[0].arn" in mapping
    assert "aws_lambda_function.github_revoke_worker[0].arn" in mapping
    assert 'function_response_types = ["ReportBatchItemFailures"]' in mapping


def test_the_revoke_worker_can_invoke_only_its_own_broker_lane():
    """The lane IS the endpoint. A wildcard over ``...-github-broker-*`` would
    hand the revoke worker the GRANT broker, dissolving the separation the
    three functions exist to create."""
    policy = _policy_block("github_revoke_worker_broker_invoke")
    assert "github-broker-revoke" in policy
    assert "github-broker-grant" not in policy
    assert "github-broker-*" not in policy


def test_the_revoke_worker_timeout_and_the_queue_visibility_stay_in_the_six_times_relationship():
    """Both numbers READ FROM SOURCE, so raising either without the other
    fails this. A message becoming visible while its worker still runs means
    two consumers of one revocation."""
    import re

    timeout = int(re.search(r"^\s*timeout\s*=\s*(\d+)", _revoke_worker_block(), re.MULTILINE).group(1))
    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_revoke")
    visibility = int(re.search(r"visibility_timeout_seconds\s*=\s*(\d+)", queue_block).group(1))

    from src.github_jit.config import GitHubJitConfig

    config = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
    assert timeout > config.worker_timeout_seconds, (
        f"the Lambda timeout ({timeout}s) must exceed the client's own budget "
        f"({config.worker_timeout_seconds}s), or the function dies while the client believes it has time"
    )
    assert visibility >= timeout * 6, (
        f"queue visibility {visibility}s is below six times the function timeout {timeout}s"
    )


def test_the_revoke_worker_never_receives_the_app_credential_or_a_signing_key():
    """It holds a BROKERED token and redeems NO envelope. Unlike the grant
    worker it needs no ``kms:Verify`` either -- its authority is the durable
    REVOCATION_PENDING row, not a signature."""
    variables_block = _revoke_worker_block().split("variables = {", maxsplit=1)[1].split("\n    }", maxsplit=1)[0]
    assignments = [
        line.split("=", 1)[0].strip()
        for line in variables_block.splitlines()
        if "=" in line and not line.strip().startswith("#")
    ]

    assert "GITHUB_APP_PRIVATE_KEY_SECRET_ARN" not in assignments
    assert "GITHUB_APP_ID" not in assignments
    assert "GITHUB_APPS" not in assignments
    # SLACK_GATEWAY_FUNCTION_NAME is the one allowed exception --
    # it is a function NAME, not a credential; the boundary Lambda holds the
    # bot token, and this worker only ever invokes it through the gateway.
    # The SSM_ ban and the ban on every OTHER Slack-prefixed name still bite.
    assert not [
        name
        for name in assignments
        if name.startswith("SSM_") or ("SLACK" in name and name != "SLACK_GATEWAY_FUNCTION_NAME")
    ], assignments
    assert "GITHUB_ENTITLEMENTS_TABLE" in assignments, "the pin is not reading the variables block at all"

    policy = _policy_block("github_revoke_worker_exec")
    assert "secretsmanager" not in policy
    assert "kms:Sign" not in policy


def test_cleanup_concurrency_is_reserved_independently_of_grants():
    """Spec section 3: reconciliation must remain available during grant
    overload. A shared pool lets a flood of grants starve every revocation."""
    revoke = _revoke_worker_block()
    grant = _grant_worker_block()
    assert "reserved_concurrent_executions" in revoke
    assert "reserved_concurrent_executions" in grant


def test_a_stuck_revocation_raises_an_operator_alarm():
    """The brief: a cleanup error stays revocation-pending WITH AN OPERATOR
    ALERT. A log line nobody watches is not an alert, so the fixed event name
    revoke.py emits is matched by a metric filter and alarmed.

    The event token is READ FROM THE SOURCE rather than restated, so renaming
    it in revoke.py fails this test instead of silently muting the alarm.
    """
    source = (TERRAFORM_DIR.parents[1] / "src/github_jit/revoke.py").read_text()
    assert "github_jit.revoke.cleanup_alert" in source, "revoke.py no longer emits the alerted event"

    tf = _github_jit_tf()
    metric_filter = _block(tf, "aws_cloudwatch_log_metric_filter", "github_revoke_cleanup_alert")
    assert "github_jit.revoke.cleanup_alert" in metric_filter
    # THE GROUP MUST BE DECLARED. A metric filter on a log group that does not
    # exist fails the APPLY -- and this function has never run, so nothing has
    # auto-created one. Referenced, not string-built, so the dependency is
    # terraform's to order.
    assert "aws_cloudwatch_log_group.github_revoke_worker[0].name" in metric_filter
    log_group = _block(tf, "aws_cloudwatch_log_group", "github_revoke_worker")
    assert "retention_in_days" in log_group, "an unbounded log group is an unbounded bill"

    alarm = _block(tf, "aws_cloudwatch_metric_alarm", "github_revoke_cleanup_alert")
    assert "aws_sns_topic.ops_email.arn" in alarm


def test_the_scim_deprovision_path_can_enqueue_github_cleanup_but_nothing_more():
    """TASK 18. THE DEPARTURE LANE'S IAM, AND ITS DELIBERATE NARROWNESS.

    ``process_scim_deprovision`` runs on the revoke Lambda (``revoke_exec``),
    which before this task held NO github_jit access at all. It gains exactly
    two capabilities, and the pair is the whole "through the protected
    authority, denial-only" requirement expressed in IAM:

    * ``sqs:SendMessage`` on the revoke queue -- it can ASK for cleanup;
    * READ on the entitlement and catalog tables -- it can find which leases
      exist (there is no user->entitlement index, so the keys are derived
      from the published snapshots).

    WHAT IT MUST NOT HAVE, because a SCIM event is publicly triggerable: any
    WRITE to the entitlement or authority tables, and any signing key. A
    principal reachable from a public event that could write entitlements
    could uncancel access; one that could sign could authorize a grant.
    """
    import re
    from pathlib import Path

    text = Path(TERRAFORM_DIR / "grant_worker.tf").read_text()
    policy = _block(text, "aws_iam_role_policy", "revoke_exec")

    assert "cloud-access-bot-github-revoke" in policy, (
        "the SCIM de-provision path cannot enqueue GitHub cleanup: no SendMessage on the revoke queue"
    )
    # One statement per queue: the repository grant stays as it was.
    sends = [s for s in _iam_statements(_no_comments(policy)) if "sqs:SendMessage" in s]
    assert [_values(s, "Resource|resources") for s in sends] == [
        [f"arn:aws:sqs:${{var.aws_region}}:${{var.aws_account_id}}:cloud-access-bot-{name}"]
        for name in ("github-revoke", "github-team-revoke")
    ]
    # The boundary imports the sweep and holds its variables, but never runs it.
    for filename, name in (
        ("trusted_authority.tf", "slack_boundary_exec"),
        ("github_jit.tf", "slack_boundary_authority"),
    ):
        boundary = _no_comments(_block((TERRAFORM_DIR / filename).read_text(), "aws_iam_role_policy", name))
        assert "cloud-access-bot-github-team-revoke" not in boundary, name
        assert "github_team_revoke" not in boundary, name
    declared = set(re.findall(r'"(sqs:[A-Za-z]+)"', policy))
    assert declared == {"sqs:SendMessage"}, (
        f"the revoke Lambda's SQS actions are {sorted(declared)} -- it ASKS for cleanup and never consumes"
    )

    # DENIAL-ONLY, ASSERTED STRUCTURALLY. No write to either protected table,
    # and no signing key.
    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:TransactWriteItems"):
        for statement in _statements_granting(policy, action):
            assert "github_entitlements" not in statement, action
            assert "github_authority" not in statement, action
    assert "kms:Sign" not in policy


def test_the_revoke_role_cannot_write_team_grants():
    """Offboarding reads a leaver's team grants and asks the team revoke worker
    to end them. The actions are exact: a write here would let a public SCIM
    event change what may be removed."""
    policy = _no_comments(_block((TERRAFORM_DIR / "grant_worker.tf").read_text(), "aws_iam_role_policy", "revoke_exec"))
    team = [s for s in _iam_statements(policy) if "github_team_entitlements" in s]

    assert {(tuple(_values(s, "Action|actions")), " ".join(re.findall(r"Resource\s*=\s*(.+)", s))) for s in team} == {
        (("dynamodb:GetItem",), "[local.github_team_entitlements_table_arn]"),
        (("dynamodb:Query",), '["${local.github_team_entitlements_table_arn}/index/subject-index"]'),
    }
    local = re.search(r"github_team_entitlements_table_arn\s*=\s*(\S+)", _github_jit_tf()).group(1)
    assert local == "aws_dynamodb_table.github_team_entitlements.arn"


def test_the_scim_deprovision_path_is_given_the_queue_it_reads_from_the_environment():
    """``enqueue_github_jit_cleanup`` RAISES when the URL is unset, and every
    caller wraps it in try/except -- so an unset variable means offboarding
    silently never tears down GitHub leases. That is the exact failure
    ``REVOKE_LAMBDA_NAME``'s own comment records having already happened
    twice, which is why this is pinned rather than trusted.
    """
    from pathlib import Path

    text = Path(TERRAFORM_DIR / "lambda.tf").read_text()
    revoke_function = _block(text, "aws_lambda_function", "revoke")

    assert "GITHUB_REVOKE_QUEUE_URL" in revoke_function
    for line in (
        r"GITHUB_TEAM_REVOKE_QUEUE_URL\s*=\s*local\.github_team_revoke_queue_url\b",
        r"GITHUB_TEAM_ENTITLEMENTS_TABLE\s*=\s*local\.github_team_entitlements_table_nm\b",
    ):
        assert re.search(line, revoke_function), line
    boundary = _block((TERRAFORM_DIR / "trusted_authority.tf").read_text(), "aws_lambda_function", "slack_boundary")
    assert re.search(r"GITHUB_TEAM_REVOKE_QUEUE_URL\s*=\s*local\.github_team_revoke_queue_url\b", boundary)
    # The tables its lease enumeration reads, for the same reason: unset,
    # get_table_name silently falls back to a default name.
    assert "GITHUB_ENTITLEMENTS_TABLE" in revoke_function
    assert "GITHUB_CATALOG_TABLE" in revoke_function


def test_the_revoke_path_never_reaches_the_saml_identity_enumeration():
    """THE REVOKE-LANE ``members:read`` ANSWER, PINNED STRUCTURALLY.

    ``LANE_PERMISSIONS[Lane.REVOKE]`` now holds the baseline read set
    (``members:read`` and ``organization_administration:read``, asserted
    below) so the direct-collaborator walk is readable. That must never become
    a reason to enumerate organization SAML identities from the revoke path --
    which is also the RIGHT behaviour independently of scope, because a DEPARTED member has
    no external identity left and the resolver would block exactly when
    cleanup matters most.

    Asserted on the SOURCE rather than by comment, so adding the call later
    fails here instead of AccessDenying in production behind a message that
    reads "SSO is not configured" (identity.py's documented meaning for a
    permission-denied ``samlIdentityProvider: null``).
    """
    import ast

    root = TERRAFORM_DIR.parents[1]
    forbidden = {"resolve_identity_fresh", "enumerate_identities", "SAML_IDENTITIES_QUERY"}

    for module in ("src/github_jit/revoke.py", "src/app_github_revoke.py"):
        tree = ast.parse((root / module).read_text())
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
        called = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert not (forbidden & (imported | called)), (
            f"{module} reaches the SAML identity enumeration, which needs members:read -- "
            "a scope the REVOKE lane deliberately does not hold"
        )

    from src.github_jit.broker import BASELINE_READ_PERMISSIONS, LANE_PERMISSIONS, Lane

    assert LANE_PERMISSIONS[Lane.REVOKE] == {
        "administration": "write",
        "metadata": "read",
        "members": "read",
        "organization_administration": "read",
    }
    assert LANE_PERMISSIONS[Lane.REVOKE] == LANE_PERMISSIONS[Lane.GRANT]
    assert dict(BASELINE_READ_PERMISSIONS).items() <= LANE_PERMISSIONS[Lane.REVOKE].items()


# ---------------------------------------------------------------------------
# TASK 19. THE RECONCILIATION SWEEP'S IAM -- derived from the DEPLOYMENT
# ARTIFACT, because no mocked-AWS test can see a missing grant.
# ---------------------------------------------------------------------------
#
# THIS IS THE THIRD OCCURRENCE OF ONE DEFECT CLASS IN THIS FEATURE. The grant
# worker (Task 17) and the revoke worker (Task 18) each shipped without the
# SQS actions their event source mapping needed, and neither was visible to
# any test: moto authorizes everything, so a mocked sweep enqueues happily
# against a role that AWS would refuse. Only a pin that PARSES THE TERRAFORM
# can see it. The reconciliation role had ZERO sqs actions before this task.


def test_the_reconciliation_sweep_can_enqueue_cleanup_and_never_consume():
    """THE SWEEP HANDS WORK TO THE REVOKE LANE; IT DOES NOT DO THE WORK.

    Task 19's reconciler is DynamoDB-only plus an enqueue: it decides, from
    durable state alone, that an ambiguous or abandoned operation must be
    converged, and then asks the revoke lane to converge it. It therefore
    needs ``sqs:SendMessage`` on the revoke queue and MUST NOT hold the
    consumer triple -- consuming its own hand-off would make it a second
    revoke worker running outside the revoke lane's reserved concurrency and
    outside its broker's scoped token.

    Parsed as an EXACT SET of tokens, following the grant/revoke worker pins:
    ``"sqs:SendMessage" in policy`` is also satisfied by
    ``"sqs:SendMessageXX"``, a typo AWS rejects at runtime and a substring
    check accepts.
    """
    policy = _without_comments(_policy_block("github_reconciliation_exec"))

    declared = set(re.findall(r'"(sqs:[A-Za-z]+)"', policy))
    assert declared == {"sqs:SendMessage"}, (
        f"the reconciliation sweep's SQS actions are {sorted(declared)} -- it ASKS the revoke "
        "lane for cleanup and never consumes. With none at all, every hand-off is refused by "
        "AWS at runtime while every mocked test passes."
    )
    assert "cloud-access-bot-github-revoke" in policy, (
        "the sweep cannot hand overdue work to the revoke queue: no SendMessage target"
    )


def test_the_reconciliation_sweep_may_write_the_operation_row_it_hands_off():
    """THE HAND-OFF IS A TRANSACTION, AND IAM AUTHORIZES ITS COMPONENTS.

    ``hand_off_to_revocation`` writes two items in one TransactWriteItems: the
    fenced Update moving the operation to REVOCATION_PENDING, and the Put of
    the revoke nonce marker that lets ``execute_revoke``'s resume path find
    it. DynamoDB authorizes a transaction PER COMPONENT ACTION, so a role
    holding UpdateItem but not PutItem fails the whole transaction at
    runtime -- and moto authorizes both regardless, so only this pin sees it.
    """
    policy = _without_comments(_policy_block("github_reconciliation_exec"))
    statements = _statements_granting(policy, "dynamodb:PutItem")

    entitlement_writes = [
        statement for statement in statements if "aws_dynamodb_table.github_entitlements.arn" in statement
    ]
    assert entitlement_writes, (
        "the sweep holds no PutItem on the entitlement table, so its hand-off transaction "
        "(fenced Update + revoke nonce marker Put) is refused by AWS -- while every moto test passes"
    )


def test_the_reconciliation_sweep_still_cannot_write_the_authority_table():
    """The widening above is scoped. A sweep that could write the authority
    table could mint or alter the record of what was authorized -- and it is
    driven by a schedule, not by an authenticated request."""
    policy = _without_comments(_policy_block("github_reconciliation_exec"))

    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"):
        for statement in _statements_granting(policy, action):
            assert "github_authority.arn" not in statement, (
                f"the reconciliation sweep was granted {action} on the authority table"
            )
    assert "kms:Sign" not in policy, "the sweep must never be able to mint an execution authorization"


def test_every_env_var_the_reconcile_handler_reads_is_enumerated_for_task_20():
    """TASK 19's HANDLER, TASK 20's MOUNTING -- the same split, and the same
    pin, as the authority handler above.

    ``src/app_github_reconcile.py`` has no ``aws_lambda_function`` yet: Task
    20 owns scheduling the sweep, so there is no ``environment`` block to
    scan against. What IS pinnable today, and what actually prevents the
    defect, is that the set of variables the handler reads is DERIVED FROM
    ITS SOURCE and matches a list a reviewer has seen -- so a variable added
    later cannot reach production unset. Moto cannot see a missing env var
    any more than it can see a missing IAM grant.

    WHEN TASK 20 ATTACHES THE FUNCTION this must be REPLACED by a scan of the
    real variables block.
    """
    import ast

    source = (TERRAFORM_DIR.parents[1] / "src" / "app_github_reconcile.py").read_text()
    tree = ast.parse(source)

    required: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "environ"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            required.add(node.slice.value)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "environ"
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Constant)
        ):
            required.add(node.args[0].value)
        # ``_required_env("X")`` -- this handler's own raising accessor, which
        # is exactly as fatal as os.environ[...] and must be collected too.
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_required_env"
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ):
            required.add(node.args[0].value)

    # Supplied by the Lambda runtime itself, never by us.
    required.discard("AWS_REGION")

    assert required == {
        # The revoke queue the sweep hands cleanup to. REQUIRED and raising:
        # an unset URL means every hand-off silently vanishes while the sweep
        # logs a clean pass.
        "GITHUB_REVOKE_QUEUE_URL",
        # The two queues the team pass sends to. REQUIRED, but their absence
        # only fails that pass.
        "GITHUB_TEAM_GRANT_QUEUE_URL",
        "GITHUB_TEAM_REVOKE_QUEUE_URL",
        # GITHUB_ENTITLEMENTS_TABLE is resolved through
        # src.config.get_table_name rather than read directly, so it does not
        # appear here -- but Task 20 must still wire it, because get_table_name
        # falls back to a default rather than raising.
        #
        # TASK 22a. The authority table's own PENDING-row sweep
        # (reconcile_pending_work) reads these two directly (a subscript, not
        # get_table_name -- the authority table is not one of
        # src/config.py's defaulted names). Both are wired in THIS task
        # (github_jit.tf's reconcile function `environment` block), not
        # deferred to Task 22b: this test went red without them.
        "GITHUB_AUTHORITY_TABLE",
        "GITHUB_AUTHORITY_FUNCTION_NAME",
    }, (
        "the reconcile handler reads an environment variable that is not in the enumeration "
        f"Task 20 will wire: {sorted(required)}. Add it here AND to the task report's list."
    )


def test_the_reconcile_handler_resolves_its_table_through_get_table_name():
    """The companion to the enumeration above. ``get_table_name`` FALLS BACK
    to src/config.py's defaults rather than raising when the variable is
    unset, which in a non-default deployment silently addresses a table that
    does not exist -- so the requirement is derived from the CALL, not from
    an os.environ read that will never appear."""
    source = (TERRAFORM_DIR.parents[1] / "src" / "app_github_reconcile.py").read_text()

    assert 'get_table_name("github_entitlements")' in source, (
        "the reconcile handler no longer resolves the entitlement table by name -- Task 20's "
        "GITHUB_ENTITLEMENTS_TABLE wiring would then be silently unnecessary or silently wrong"
    )


# ---------------------------------------------------------------------------
# TASK 20. The reconciliation sweep's MOUNTING.
#
# Every assertion here reads the DEPLOYMENT ARTIFACT. Six defects in this
# feature came from mocked AWS authorizing everything -- most recently the
# reconciliation role shipping without the sqs:SendMessage and
# dynamodb:PutItem its own hand-off needed. A schedule, an alarm and an
# environment variable are all invisible to every test in tests/github_jit/,
# because there is no AWS in those tests at all.
# ---------------------------------------------------------------------------

RECONCILE_HANDLER_MODULE = "src/app_github_reconcile.py"


def _reconcile_function_block() -> str:
    return _block(_github_jit_tf(), "aws_lambda_function", "github_reconcile")


def test_the_reconcile_function_runs_the_reconcile_handler():
    """THE MOUNTING ITSELF. Task 19 shipped the handler and its IAM and left
    the function undeclared, so until this resource existed the sweep was code
    that nothing ever ran -- and no Python test could tell, because they all
    call ``reconcile_due_work`` directly."""
    block = _reconcile_function_block()

    assert 'function_name = "${var.project_name}-github-reconcile"' in block
    assert 'command = ["src.app_github_reconcile.lambda_handler"]' in block, (
        "the reconcile function must run the reconcile handler"
    )
    assert "role          = aws_iam_role.github_reconciliation_exec.arn" in block, (
        "the sweep must run as the reconciliation role -- the one whose IAM is pinned above"
    )


def test_the_reconcile_function_runs_ONE_pass_at_a_time():
    """A CORRECTNESS BOUND, not a cost one.

    Two concurrent passes read the same due rows. The hand-off is fenced on
    the operation generation so the loser is refused rather than duplicated,
    but the losing pass still burns a revoke-queue message and a generation
    bump per row. It is also the cleanup lane's RESERVED CAPACITY (design
    section 7: reserve budget for expiry), separate from the grant worker's.
    """
    # ASSIGNMENTS ONLY, comments stripped first. The body above documents WHY
    # the reservation is 1, and that prose contains the very string this
    # asserts -- so a naive substring match passed against a function whose
    # reservation had been DELETED. The mutation landed on a comment, which is
    # a failure mode this build has paid for before.
    code = "\n".join(line for line in _reconcile_function_block().splitlines() if not line.strip().startswith("#"))

    assert re.search(r"^\s*reserved_concurrent_executions\s*=\s*1\s*$", code, re.MULTILINE), (
        "the sweep must reserve exactly one concurrent execution"
    )


def test_the_reconcile_timeout_stays_under_its_schedule_interval():
    """With one reserved execution, a pass that outlived its interval would
    have the next trigger THROTTLED AWAY SILENTLY -- and a sweep that has
    stopped running is invisible exactly when it matters most."""
    block = _reconcile_function_block()
    timeout = int(re.search(r"timeout\s*=\s*(\d+)", block).group(1))

    assert timeout < 300, f"the sweep's {timeout}s timeout can outrun its five-minute schedule"


def test_the_reconcile_schedule_runs_every_five_minutes_and_carries_no_input():
    """FIVE MINUTES is design section 7's stated operational target for
    verified expiry.

    The EMPTY INPUT is the security half: the handler reads nothing from its
    event, and an input carrying an entitlement key or grant id would be
    exactly the caller-supplied scope this function refuses by construction.
    """
    schedule = _block(_github_jit_tf(), "aws_scheduler_schedule", "github_reconcile")

    assert 'schedule_expression          = "cron(*/5 * * * ? *)"' in schedule
    assert 'mode = "OFF"' in schedule, (
        "a flexible window would let the sweep drift, defeating the bounded time-to-detection"
    )
    assert "input = jsonencode({})" in schedule, "the sweep schedule must pass no aimable input"
    assert "arn      = aws_lambda_function.github_reconcile[0].arn" in schedule


def test_the_reconcile_scheduler_invoke_target_matches_the_real_function():
    """The companion pin the CONSTRUCTED invoke target requires.

    The function is count-gated, so the role policy names it as a string.
    Nothing in Terraform connects that string to the resource -- without this,
    a rename leaves the scheduler holding an invoke on nothing while every
    other pin still passes.
    """
    policy = _policy_block("github_reconcile_scheduler_invoke")

    assert "function:${var.project_name}-github-reconcile" in policy
    assert 'function_name = "${var.project_name}-github-reconcile"' in _reconcile_function_block()


def test_terraform_sets_every_env_var_the_reconcile_handler_reads():
    """DERIVED FROM THE HANDLER SOURCE, not restated.

    ``GITHUB_REVOKE_QUEUE_URL`` raises when unset, but
    ``GITHUB_ENTITLEMENTS_TABLE`` does NOT: it is read through
    ``get_table_name``, which falls back to src/config.py's defaults. In a
    non-default deployment that silently addresses a table which does not
    exist, and the sweep reports a clean empty pass while every overdue grant
    stays live. That is the failure this pin exists for.
    """
    required = _env_vars_the_sync_handler_reads(RECONCILE_HANDLER_MODULE)

    # Vacuity guards: a scan that silently returned nothing would pass.
    assert "GITHUB_REVOKE_QUEUE_URL" in required, "the required-env read is not being seen"
    assert "GITHUB_ENTITLEMENTS_TABLE" in required, "the get_table_name derivation has gone blind"

    environment = _reconcile_function_block().split("environment {", maxsplit=1)[1]
    missing = sorted(name for name in required - RUNTIME_PROVIDED_ENV if name not in environment)

    assert not missing, f"the sweep reads these but terraform does not set them: {missing}"


def test_the_reconcile_queue_url_addresses_the_real_revoke_queue():
    """The queue URL is CONSTRUCTED from the same account/region parts as the
    role's SendMessage resource, so this pin ties the two together.

    A URL pointing at a queue the role cannot send to -- or at no queue at all
    -- means every hand-off vanishes while the sweep's counters report the
    backlog handled. The revoke worker's own event source mapping is what
    proves the other end of this queue is consumed.
    """
    environment = _reconcile_function_block().split("environment {", maxsplit=1)[1]

    assert re.search(r"GITHUB_REVOKE_QUEUE_URL\s*=\s*local\.github_revoke_queue_url", environment), (
        "the sweep must address the queue through the shared local, not a restatement that can drift"
    )

    # The local, the role's SendMessage resource and the queue resource must
    # all name the SAME queue -- three places, pinned together, because a URL
    # the role cannot send to loses every hand-off silently.
    tf = _github_jit_tf()
    local_url = re.search(r"github_revoke_queue_url\s*=\s*\"([^\"]+)\"", tf).group(1)
    assert local_url.endswith("/cloud-access-bot-github-revoke"), local_url

    policy = _policy_block("github_reconciliation_exec")
    assert "sqs:SendMessage" in policy
    assert "cloud-access-bot-github-revoke" in policy
    assert 'resource "aws_sqs_queue" "github_revoke"' in tf


def test_the_sweep_holds_exactly_what_the_team_pass_needs():
    policy = _no_comments(_policy_block("github_reconciliation_exec"))
    statements = _iam_statements(policy)

    team_table = [s for s in statements if "github_team_entitlements" in s]
    assert len(team_table) == 1
    # No PutItem: the pass only updates rows that exist.
    assert sorted(_values(team_table[0], "Action|actions")) == [
        "dynamodb:GetItem",
        "dynamodb:Query",
        "dynamodb:UpdateItem",
    ]
    assert re.search(
        r"Resource\s*=\s*\[\s*aws_dynamodb_table\.github_team_entitlements\.arn,\s*"
        r'"\$\{aws_dynamodb_table\.github_team_entitlements\.arn\}/index/due-index",?\s*\]',
        team_table[0],
    )

    [send] = [s for s in statements if "sqs:SendMessage" in s]
    assert _values(send, "Action|actions") == ["sqs:SendMessage"]
    assert sorted(_values(send, "Resource|resources")) == [
        f"arn:aws:sqs:${{var.aws_region}}:${{var.aws_account_id}}:cloud-access-bot-{name}"
        for name in ("github-revoke", "github-team-grant", "github-team-revoke")
    ]


def test_the_sweep_is_given_the_team_table_and_both_team_queues():
    environment = _reconcile_function_block().split("environment {", maxsplit=1)[1]
    tf = _github_jit_tf()

    assert re.search(
        r"GITHUB_TEAM_ENTITLEMENTS_TABLE\s*=\s*aws_dynamodb_table\.github_team_entitlements\.name", environment
    )
    for kind in ("grant", "revoke"):
        local = f"github_team_{kind}_queue_url"
        assert re.search(rf"GITHUB_TEAM_{kind.upper()}_QUEUE_URL\s*=\s*local\.{local}\b", environment), kind
        url = re.search(rf'{local}\s*=\s*"([^"]+)"', tf).group(1)
        assert url == (
            f"https://sqs.${{var.aws_region}}.amazonaws.com/${{var.aws_account_id}}/cloud-access-bot-github-team-{kind}"
        )
        queue = _block(tf, "aws_sqs_queue", f"github_team_{kind}")
        assert re.search(rf'name\s*=\s*"cloud-access-bot-github-team-{kind}"', queue)


def test_the_sweep_holds_no_broker_invoke():
    """THE SWEEP NEVER TALKS TO GITHUB, and this is where that is enforced.

    It decides from durable state and hands convergence to the revoke lane,
    which owns the scoped token, the pre-write drift check and the independent
    verification. Exactly one worker role may invoke each broker lane; a
    reconciliation role that could invoke one would be a second, unverified
    GitHub writer.

    2026-09-22: the sweep was granted ONE invoke -- the Slack boundary's
    gateway, on its `live` alias, for operator alerts (OpsSlackViaBoundaryGateway).
    That gateway is not a broker lane and is not a GitHub writer, so the
    invariant narrows to "no broker invoke" rather than disappearing.

    TASK 22b ADDS A SECOND, similarly narrow invoke -- the GitHub authority
    itself, unqualified, for the pending pass's own safe re-invoke of a due
    dispatch row (`PendingPassAuthorityInvoke`). The authority is not a
    broker lane either (design section 8: it decides and hands off; it is
    the revoke/grant lane's own broker invoke this test defends against),
    so the invariant this test states in its own name -- "no broker invoke"
    -- is unaffected. What WOULD break it is a THIRD Resource entry naming
    an actual broker (`cloud-access-bot-github-broker-*`), so this test now
    asserts the UNION of every InvokeFunction statement's Resource entries
    equals exactly the two known-safe, non-broker targets -- set equality,
    per this file's own stated philosophy, not a denylist: a denylist
    checked with substring presence/absence passes on mutations a reviewer
    would call broken, e.g. a broker ARN added alongside a safe one with no
    newline immediately after the comma, which a ``"...arn,\\n" not in
    statement`` check does not see.
    """
    policy = _without_comments(_policy_block("github_reconciliation_exec"))

    invokes = _statements_granting(policy, "lambda:InvokeFunction")
    assert invokes, "the operator-alert invoke grant is missing"
    union: set[str] = set()
    for statement in invokes:
        match = re.search(r"Resource\s*=\s*\[(.*?)\]", statement, re.DOTALL)
        assert match, f"no parsable Resource list in an InvokeFunction statement: {statement!r}"
        resources = [entry.strip() for entry in match.group(1).split(",") if entry.strip()]
        union.update(resources)

    assert union == {
        '"${aws_lambda_function.slack_boundary.arn}:live"',
        '"arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-authority"',
    }, (
        f"the sweep's UNION of InvokeFunction Resource entries is {union} -- it must name exactly the "
        "boundary gateway's live alias and the GitHub authority and nothing else (no broker lane, "
        "no bare boundary ARN, no other qualifier)"
    )


def test_the_sweep_cannot_consume_the_queue_it_hands_off_to():
    """SEND ONLY, and the asymmetry is the design.

    Consuming its own hand-off would make the sweep a second revoke worker
    running outside that lane's reserved concurrency and outside its broker's
    scoped token. The consumer triple is pinned ABSENT rather than merely
    unmentioned.
    """
    policy = _policy_block("github_reconciliation_exec")

    for action in ("sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"):
        assert action not in policy, f"the sweep must not hold {action}"


def test_the_sweep_alarms_on_its_own_failure_and_on_what_it_finds():
    """TWO ALARMS, because they answer different questions.

    ``Errors`` catches the sweep not running -- the one failure it cannot
    report on its own behalf, which is why the handler raises rather than
    swallowing (a schedule has no redelivery and no DLQ). The metric filter
    catches what a RUNNING sweep found. Either alone leaves a blind spot:
    a healthy-looking silence, or an incident nobody is watching for.
    """
    errors = _block(_github_jit_tf(), "aws_cloudwatch_metric_alarm", "github_reconcile_errors")
    assert 'metric_name = "Errors"' in errors
    assert 'FunctionName = "${var.project_name}-github-reconcile"' in errors
    assert "aws_sns_topic.ops_email.arn" in errors, "an unrecovered expiry is not a debugging exercise"

    sweep = _block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_reconcile_sweep_alert")
    assert "github_jit.reconcile.sweep_alert" in sweep, (
        "the metric filter must match the token _default_alert actually logs"
    )
    assert "default_value = 0" in sweep, (
        "without a 0 default the alarm sits in INSUFFICIENT_DATA, which reads as healthy"
    )


def test_the_sweep_alert_metric_filter_matches_the_token_the_code_logs():
    """DERIVED FROM THE PYTHON, so renaming the log event breaks the build
    rather than silently muting the alarm.

    This is the pin that makes the alarm real: a metric filter is a string
    match against a log line, and nothing else in the system connects the two.
    """
    source = (TERRAFORM_DIR.parents[1] / "src" / "github_jit" / "reconcile.py").read_text()

    assert "github_jit.reconcile.sweep_alert" in source, (
        "the alerting token vanished from reconcile.py; the metric filter now matches nothing"
    )
    filter_block = _block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_reconcile_sweep_alert")
    assert "github_jit.reconcile.sweep_alert" in filter_block


def test_the_reconcile_log_group_is_the_one_the_metric_filter_reads():
    """A metric filter attached to a log group the function does not write to
    matches nothing, forever, while every other pin passes."""
    log_group = _block(_github_jit_tf(), "aws_cloudwatch_log_group", "github_reconcile")

    assert 'name              = "/aws/lambda/${var.project_name}-github-reconcile"' in log_group

    filter_block = _block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_reconcile_sweep_alert")
    assert "log_group_name = aws_cloudwatch_log_group.github_reconcile[0].name" in filter_block


def test_the_boundary_carries_every_github_variable_the_submission_path_reads():
    """TASK 22 WOULD OTHERWISE BE INERT IN PRODUCTION, SILENTLY.

    `github_jit.boundary_deps()` reads these with `os.environ[...]`. Unset, a
    GitHub submission raises KeyError inside the boundary and the requester is
    told their request could not be read -- and no Python test can see it,
    because the test environment supplies its own variables. Task 22 as first
    merged shipped with ZERO GitHub variables wired for this path and all its
    Python tests passing.

    THE REQUIRED SET IS DERIVED FROM THE SOURCE, not restated here. A variable
    added to boundary_deps() later without a matching terraform entry fails
    this test -- a hand-maintained list would only pin what somebody
    remembered.

    COMMENTS ARE STRIPPED BEFORE MATCHING, and that is load-bearing. The first
    version of this pin matched raw text and stayed GREEN when
    GITHUB_AUTHORITY_TABLE was deleted, because the name still appeared in the
    explanatory comment written beside it. That is the
    source-text-test-matching-the-guard's-own-prose trap -- the fourth
    occurrence in this build, and the first inside the very test written to
    prevent it. Stripping comments is now the standing rule for every
    terraform pin in this file.

    THE RESOURCE IS CUT OUT FIRST for the same class of reason: a bare
    `"GITHUB_CATALOG_TABLE" in trusted_authority.tf` would also be satisfied
    by an unrelated resource in the same file.
    """
    import ast
    from pathlib import Path

    root = TERRAFORM_DIR.parents[1]
    tree = ast.parse((root / "src" / "handlers" / "github_jit.py").read_text())

    boundary_fn = next(
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "boundary_deps"
    )
    required = {
        node.slice.value
        for node in ast.walk(boundary_fn)
        if isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "environ"
    }
    # Read by the helpers boundary_deps builds, not by its own body.
    required.add("GITHUB_ENTITLEMENTS_TABLE")
    required.discard("AWS_REGION")

    assert required, "the env-var extraction found nothing -- the derivation is broken"

    boundary = _block(
        Path(TERRAFORM_DIR / "trusted_authority.tf").read_text(),
        "aws_lambda_function",
        "slack_boundary",
    )
    assignments = "\n".join(line for line in boundary.splitlines() if not line.strip().startswith("#"))

    missing = sorted(name for name in required if f"{name} " not in assignments and f"{name}=" not in assignments)
    assert not missing, (
        f"aws_lambda_function.slack_boundary is missing {missing}, which "
        "github_jit.boundary_deps() reads from os.environ -- without them the Slack GitHub "
        "submission fails inside the boundary"
    )


# ---------------------------------------------------------------------------
# TASK 18d: the boundary may invoke the authority, and its own live alias
# (the F self-invoke), and nothing wider.
# ---------------------------------------------------------------------------


def test_the_boundary_may_invoke_the_authority_and_nothing_else_does():
    """`_invoke_authority_if_budget_allows` (ack path) and F's own
    `_invoke_authority` (`app_identity_boundary.py`) both fire an `Event`
    invoke at ``GITHUB_AUTHORITY_FUNCTION_NAME`` -- the UNQUALIFIED function
    name, matching the authority's own lack of an alias (design section 8:
    it is reached by a synchronous invoke from an identity-based grant only,
    never through an alias).

    SET EQUALITY, not membership: a second role granted this invoke would be
    a second principal able to trigger a signed authorization, which is
    exactly the boundary Task 8/9/10's IAM narrows to defend against.

    TASK 22b WIDENS THIS, exactly as this test's own comment always expected:
    the pending pass's own re-invoke of a due dispatch-phase row
    (`reconcile.py`'s `_reconcile_pending_row`) needs the SAME unqualified
    invoke, on `github_reconciliation_exec`. Re-invoking the authority from
    here is always safe (its own gate order refuses and merely re-pushes an
    envelope that has not yet expired), so a second, NARROWLY-SCOPED
    principal is the intended shape here -- not the widening this test's
    docstring otherwise defends against.
    """
    holders = _roles_holding("lambda:InvokeFunction", on_resource="-github-authority")
    assert holders, "the invoke pin found no statements -- it is passing vacuously"
    assert holders == {"slack_boundary_exec", "github_reconciliation_exec"}, (
        f"only the boundary and the reconciliation sweep may invoke the GitHub authority, got: {sorted(holders)}"
    )


def test_only_the_reconciliation_sweep_may_query_the_pending_index():
    """TASK 22b (fix round 1, Important 4). `reconcile_pending_work`'s own
    `pending_query` (`app_github_reconcile._pending_query`) is the ONLY
    reader of Task 7's `pending-index` GSI -- nothing else in this feature
    needs to page it, and a second role granted this Query would be a second,
    unreviewed reader of every intent's due-time schedule. SET EQUALITY, the
    same technique the sibling invoke pin above uses.
    """
    holders = _roles_holding("dynamodb:Query", on_resource="/index/pending-index")
    assert holders, "the pending-index Query pin found no statements -- it is passing vacuously"
    assert holders == {"github_reconciliation_exec"}, (
        f"only the reconciliation sweep may Query the pending-index GSI, got: {sorted(holders)}"
    )


def test_the_boundary_env_names_the_authority_function_and_never_the_gateway():
    """``GITHUB_AUTHORITY_FUNCTION_NAME`` is genuinely read on the live ack
    path (Task 18a's ``_invoke_authority_if_budget_allows``) and by F's own
    ``_invoke_authority`` -- constructed, not referenced, because the
    authority function is count-gated (`aws_lambda_function.github_authority[0]`
    is an invalid reference when the gate is off).

    ``SLACK_GATEWAY_FUNCTION_NAME`` must stay ABSENT: `src/services/slack_client.py`
    resolves the gateway to THIS process in the Lambda runtime, so if the
    boundary ever read that variable, it would try to invoke itself for the
    egress path it already IS, forever. `app_identity_boundary.py`'s own
    comment calls this out; this test is the terraform half of that guard.

    Comments stripped before matching -- the boundary's own env block
    comment ("DELIBERATELY ABSENT: SLACK_GATEWAY_FUNCTION_NAME") would
    otherwise satisfy a naive substring check for the wrong reason.
    """
    boundary = _block(_trusted_authority_tf(), "aws_lambda_function", "slack_boundary")
    environment = _no_comments(boundary.split("environment {", maxsplit=1)[1])

    assert "GITHUB_AUTHORITY_FUNCTION_NAME" in environment
    assert re.search(r'GITHUB_AUTHORITY_FUNCTION_NAME\s*=\s*"\$\{var\.project_name\}-github-authority"', environment), (
        "GITHUB_AUTHORITY_FUNCTION_NAME must be the constructed authority function name"
    )
    assert "SLACK_GATEWAY_FUNCTION_NAME" not in environment, (
        "the boundary must never read its own gateway function name -- it IS the gateway, "
        "and reading this would make it invoke itself"
    )


def test_the_boundary_self_invoke_names_exactly_the_live_alias():
    """F's own self-invoke (`_invoke_followup`, `app_identity_boundary.py`)
    fires `Qualifier="live"` against `os.environ["AWS_LAMBDA_FUNCTION_NAME"]`
    -- runtime-provided, so the NAME needs no terraform grant, but the
    QUALIFIED ARN this role may invoke does. SET EQUALITY on the parsed
    Resource list, following `test_the_sweep_holds_no_broker_invoke`'s own
    stated technique: a denylist checked with substring presence/absence
    would pass a mutation that added a second Resource entry (a bare ARN, a
    `:$LATEST` qualifier) alongside the granted `:live` one.
    """
    policy = _no_comments(_policy_block("slack_boundary_authority"))

    invokes = _statements_granting(policy, "lambda:InvokeFunction")
    assert invokes, "the boundary's self-invoke grant is missing from slack_boundary_authority"
    for statement in invokes:
        match = re.search(r"Resource\s*=\s*\[(.*?)\]", statement, re.DOTALL)
        assert match, f"no parsable Resource list in an InvokeFunction statement: {statement!r}"
        resources = {entry.strip() for entry in match.group(1).split(",") if entry.strip()}
        assert resources == {
            '"arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-authority"',
            '"${aws_lambda_function.slack_boundary.arn}:live"',
        }, (
            f"the boundary's InvokeFunction Resource list is {sorted(resources)} -- it must name exactly "
            "the unqualified authority function and its own live alias, and nothing else "
            "(no bare self ARN, no :$LATEST qualifier, no other function)"
        )


def test_no_explicit_async_invoke_config_starves_the_boundarys_own_redrive():
    """Task 18b's carry: F's self-invoke must be allowed to retry at least
    once on a propagated exception (Task 18a's `run_followup` deliberately
    lets one propagate so Lambda's own async retry re-drives it).

    NO `aws_lambda_function_event_invoke_config` names `slack_boundary`
    anywhere in the tree today, and AWS's documented default for an
    asynchronous invocation -- unconfigured, at ANY qualifier including
    `:live` -- is `maximum_retry_attempts = 2`
    (https://docs.aws.amazon.com/lambda/latest/dg/invocation-async.html):
    "By default, Lambda retries an asynchronous invocation twice if the
    function returns an error." That default already satisfies the carry, so
    this pin asserts ABSENCE-OF-HARM rather than declaring a new resource: a
    future explicit config for this function must not silently starve the
    redrive by setting retries below 1. Declaring the resource itself is
    deferred -- see this task's report.
    """
    for path in sorted(TERRAFORM_DIR.glob("*.tf")):
        text = path.read_text()
        for chunk in text.split('resource "aws_lambda_function_event_invoke_config" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            if "aws_lambda_function.slack_boundary" not in body.split("environment", maxsplit=1)[0]:
                continue
            match = re.search(r"maximum_retry_attempts\s*=\s*(\d+)", body)
            assert match and int(match.group(1)) >= 1, (
                "an async invoke config on slack_boundary sets maximum_retry_attempts below 1 -- "
                "this would starve F's own self-invoke redrive on a propagated exception"
            )


def test_the_public_slack_lambda_carries_no_github_variable_at_all():
    """RULING 2, pinned. Reads as well as writes.

    `lambda_exec` holds no grant on the catalog or entitlement tables, and must
    not: design section 3 keeps those tables "separate from public-writable
    request/projection tables", and a read grant for a presentation
    convenience is the first step toward arguing a write is fine too. A
    GITHUB_* variable on this function promises an access it does not have,
    which fails as AccessDenied at runtime rather than here.
    """
    from pathlib import Path

    main_function = _block(Path(TERRAFORM_DIR / "lambda.tf").read_text(), "aws_lambda_function", "main")
    assignments = [line for line in main_function.splitlines() if not line.strip().startswith("#")]

    offenders = [line.strip() for line in assignments if "GITHUB_" in line]
    assert not offenders, (
        f"aws_lambda_function.main must carry no GITHUB_* variable; found {offenders}. "
        "The GitHub flow runs in the trusted boundary, which holds the grants."
    )


def test_the_main_lambda_never_holds_the_github_app_credential():
    """The picker reads the PUBLISHED SNAPSHOT, never a live GitHub call, so it
    needs no App credential. The control on the test above: that one would be
    satisfied by pasting the whole github_jit env block in, credential included.
    """
    from pathlib import Path

    main_function = _block(Path(TERRAFORM_DIR / "lambda.tf").read_text(), "aws_lambda_function", "main")

    for forbidden in ("GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY_SECRET_ARN", "GITHUB_APPS"):
        assert forbidden not in main_function, (
            f"{forbidden} must never reach the general Slack Lambda -- grants are issued "
            "by the authority and its workers, which hold the credential"
        )


def test_the_picker_gate_and_the_public_handler_invariant_are_satisfied_BY_LOCATION():
    """THE CONTRADICTION, RESOLVED -- AND THE RESOLUTION PINNED IN ITS PLACE.

    THIS TEST USED TO ASSERT THE OPPOSITE, and the change is the point. It was
    ``..._cannot_both_be_satisfied_here``, and it stated as an intended
    property that these two facts were jointly unsatisfiable:

      1. ``commands._github_enabled()`` requires ``GITHUB_CATALOG_TABLE`` in
         the environment of whichever process evaluates it.
      2. ``aws_lambda_function.main`` must set no ``GITHUB_*`` variable.

    Both are still true, and they are still unsatisfiable TOGETHER ON ``main``
    -- that half is unchanged and is re-asserted below. What Task 28 changed
    is WHICH PROCESS EVALUATES THE GATE. Every ingress that opens the picker
    or reads the catalog now answers in the trusted boundary, which holds the
    grant and the variable; ``main`` opens nothing and still carries nothing.

    THE NEW PROPERTY, in one sentence: *the gate is satisfiable exactly where
    the catalog is readable, and nowhere else.* Concretely --

      (a) ``main`` still sets no ``GITHUB_*`` variable (invariant intact);
      (b) the gate still genuinely reads ``GITHUB_CATALOG_TABLE``, so it was
          not lit by deleting the conjunct;
      (c) ``slack_boundary`` carries that variable AND ``CONFIG_TABLE``, so
          the process that now evaluates the gate can satisfy it and can also
          read the permission vocabulary the modal is built from;
      (d) all four ingress shapes are dispatched at the boundary, so no path
          that needs the catalog is left on ``main``;
      (e) and only then may ``SUBMIT_SEAM_BOUND`` be True.

    (d) is what stops this test being satisfied by a flag flip plus an env
    var: the flag is honest only if the code really moved, so the dispatch is
    asserted directly.
    """
    import re
    from pathlib import Path

    main_block = _block(Path(TERRAFORM_DIR / "lambda.tf").read_text(), "aws_lambda_function", "main")
    assignments = [line for line in main_block.splitlines() if not line.strip().startswith("#")]
    env_names = {
        match.group(1) for line in assignments for match in [re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=", line)] if match
    }

    # (a) THE INVARIANT, UNCHANGED. Resolving the contradiction by moving the
    # code must not have relaxed the thing the code was moved to respect.
    assert "GITHUB_CATALOG_TABLE" not in env_names, (
        "GITHUB_CATALOG_TABLE reappeared on aws_lambda_function.main. That is still the "
        "wrong fix: lambda_exec holds no grant on the catalog table, so the name promises "
        "an access that fails with AccessDenied. The modal-open path lives in the boundary."
    )

    # (b) The gate really does depend on that name -- asserted against the
    # SOURCE, so this cannot pass by the conjunct having been deleted.
    gate = (TERRAFORM_DIR.parents[1] / "src" / "handlers" / "commands.py").read_text()
    gate_body = gate.split("def _github_enabled(", 1)[1].split("\ndef ", 1)[0]
    code = "\n".join(line for line in gate_body.splitlines() if not line.strip().startswith("#"))
    assert "GITHUB_CATALOG_TABLE" in code, (
        "_github_enabled no longer reads GITHUB_CATALOG_TABLE -- if the conjunct was dropped "
        "to light the picker, the picker now renders on a process that cannot read the "
        "catalog, which is the dead-end the guard existed to prevent"
    )

    # (c) THE PROCESS THAT NOW EVALUATES THE GATE CAN SATISFY IT. Without this
    # the move would have relocated the dead end rather than removed it.
    boundary_block = _block(
        Path(TERRAFORM_DIR / "trusted_authority.tf").read_text(),
        "aws_lambda_function",
        "slack_boundary",
    )
    boundary_names = {
        match.group(1)
        for line in boundary_block.splitlines()
        if not line.strip().startswith("#")
        for match in [re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=", line)]
        if match
    }
    assert "GITHUB_CATALOG_TABLE" in boundary_names, (
        "the boundary must carry GITHUB_CATALOG_TABLE -- it is the process that now "
        "evaluates _github_enabled(), and without the variable the picker is dark there too"
    )
    assert "CONFIG_TABLE" in boundary_names, (
        "build_request_access_modal reads the permission vocabulary from the config table; "
        "without CONFIG_TABLE the boundary would offer GitHub and nothing else"
    )

    # (d) ALL FOUR INGRESS SHAPES ARE DISPATCHED AT THE BOUNDARY. Read from
    # the source with comments stripped, so a predicate that exists only in a
    # docstring cannot satisfy this.
    boundary_source = (TERRAFORM_DIR.parents[1] / "src" / "app_identity_boundary.py").read_text()
    boundary_code = "\n".join(line for line in boundary_source.splitlines() if not line.strip().startswith("#"))
    # Searched inside handle_slack_request's own body -- a definition alone
    # proves nothing, and two of the four share one ``or`` condition rather
    # than each having an ``if`` of its own.
    for predicate in (
        "_is_request_access_command",
        "_is_home_request_access_click",
        "_is_github_provider_selection",
        "_is_github_repository_suggestion",
    ):
        assert f"{predicate}(event)" in boundary_code.split("def handle_slack_request", 1)[1], (
            f"{predicate} is not dispatched in handle_slack_request. Every ingress that "
            "opens the picker or reads the catalog must be served by the boundary; one "
            "left on main is a dead end that SUBMIT_SEAM_BOUND would be lying about."
        )

    # (e) ONLY NOW is the flag honest.
    from src.handlers import github_jit

    assert github_jit.SUBMIT_SEAM_BOUND is True, (
        "every catalog-touching ingress is served by the boundary, so the Slack GitHub "
        "flow IS reachable and this constant must say so. A flag that under-claims stops "
        "the next person looking just as effectively as one that over-claims."
    )


def _env_assignments(block: str) -> dict[str, str]:
    variables = block.split("variables = {", maxsplit=1)[1].split("\n    }", maxsplit=1)[0]
    out = {}
    for line in variables.splitlines():
        if "=" in line and not line.strip().startswith("#"):
            name, value = line.split("=", 1)
            out[name.strip()] = value.strip()
    return out


@pytest.mark.parametrize("block_fn", [_revoke_worker_block, _reconcile_function_block])
def test_the_ops_alert_workers_are_pointed_at_the_boundary_gateway_and_the_config_table(block_fn):
    """The default alerts post through src/services/slack_client (gateway) and
    read ops_channel/admin_users through get_config_value -- neither read is
    inside the env scan's whole-module boundary, so both are pinned here."""
    env = _env_assignments(block_fn())
    assert env["SLACK_GATEWAY_FUNCTION_NAME"] == "aws_lambda_function.slack_boundary.function_name"
    assert env["CONFIG_TABLE"] == "aws_dynamodb_table.config.name"


@pytest.mark.parametrize("policy", ["github_revoke_worker_exec", "github_reconciliation_exec"])
def test_the_ops_alert_workers_may_invoke_only_the_live_boundary_alias_and_read_config(policy):
    """SET-EQUALITY on the parsed Resource list for the InvokeFunction half
    (fix round 2), the same technique test_the_sweep_holds_no_broker_invoke
    already uses -- a substring/regex denylist here passed a mutation that
    ADDED a second Resource entry (a broker lane, a bare boundary ARN, or a
    ``:$LATEST`` qualifier) ALONGSIDE the granted ``:live`` one, which is
    exactly the widening this pin exists to catch. Parsing the whole
    Resource list and comparing it for exact equality closes that gap on
    BOTH parametrizations, not just the reconciliation policy that was
    fixed first.

    TASK 22b: ``github_reconciliation_exec`` now holds a SECOND
    ``lambda:InvokeFunction`` statement (``PendingPassAuthorityInvoke``) --
    the pending pass's own re-invoke of the GitHub authority, deliberately a
    SEPARATE statement from ``OpsSlackViaBoundaryGateway`` (the brief: two
    different functions, two different reasons, no reviewer should have to
    reason about one grant to understand the other). Checking each
    statement individually against the single boundary alias would now
    FALSELY fail this policy's second, legitimate statement -- so this
    parametrization asserts the UNION of every InvokeFunction statement's
    Resource list equals exactly the expected SET, while
    ``github_revoke_worker_exec`` (which gained no second statement) keeps
    the original per-statement equality as a strictly stronger check.
    """
    block = _without_comments(_policy_block(policy))

    invokes = _statements_granting(block, "lambda:InvokeFunction")
    assert invokes, f"{policy} is missing its operator-alert invoke grant"

    expected_per_statement = {'"${aws_lambda_function.slack_boundary.arn}:live"'}
    expected_union = (
        expected_per_statement
        | {'"arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-authority"'}
        if policy == "github_reconciliation_exec"
        else expected_per_statement
    )

    union: set[str] = set()
    for statement in invokes:
        match = re.search(r"Resource\s*=\s*\[(.*?)\]", statement, re.DOTALL)
        assert match, f"no parsable Resource list in an InvokeFunction statement: {statement!r}"
        resources = [entry.strip() for entry in match.group(1).split(",") if entry.strip()]
        if policy != "github_reconciliation_exec":
            assert resources == ['"${aws_lambda_function.slack_boundary.arn}:live"'], (
                f"{policy}'s InvokeFunction Resource list is {resources} -- it must name exactly the "
                "boundary gateway's live alias and nothing else (no broker lane, no bare ARN, no other qualifier)"
            )
        union.update(resources)

    assert union == expected_union, (
        f"{policy}'s UNION of InvokeFunction Resource entries is {union} -- it must name exactly "
        f"{expected_union} and nothing else (no broker lane, no bare boundary ARN, no other qualifier)"
    )

    assert re.search(
        r"Action\s*=\s*\[\"dynamodb:GetItem\"\]\s*\n\s*Resource\s*=\s*\[aws_dynamodb_table\.config\.arn\]", block
    )
    assert "dynamodb:PutItem" not in block.split("aws_dynamodb_table.config.arn")[0].rsplit("{", 1)[-1]


def test_the_pending_index_matches_the_code_contract_exactly():
    """M3: attribute names, types, key roles and projection come from
    src/github_jit/pending.py, so the table and the code cannot drift.

    Fix round 1 (Opus review, I1): comments stripped BEFORE any assertion
    (RULE 1 in tests/terraform/_hcl.py) and the index slice bounded at its
    OWN closing brace -- exactly as test_the_due_index_is_sharded_and_keys_
    only does for the sibling table. Without both, a GSI block replaced
    outright by a one-line comment restating the old values (or any single
    field swapped for a wrong value plus a comment claiming the right one)
    still contains the expected substrings in a comment and passes
    vacuously; verified by mutation."""
    from src.github_jit import pending

    block = _no_comments(_table_block("github_authority"))
    for name, kind in (pending.PENDING_INDEX_HASH, pending.PENDING_INDEX_RANGE):
        assert re.search(rf'attribute\s*\{{\s*name\s*=\s*"{name}"\s*type\s*=\s*"{kind}"\s*\}}', block), name
    index = block.split("global_secondary_index", maxsplit=1)[1].split("\n  }", maxsplit=1)[0]
    assert re.search(rf'name\s*=\s*"{pending.PENDING_INDEX_NAME}"', index)
    assert re.search(rf'hash_key\s*=\s*"{pending.PENDING_INDEX_HASH[0]}"', index)
    assert re.search(rf'range_key\s*=\s*"{pending.PENDING_INDEX_RANGE[0]}"', index)
    assert re.search(r'projection_type\s*=\s*"KEYS_ONLY"', index)


def test_the_authority_table_declares_exactly_two_secondary_indexes():
    """Fix round 1 (Opus review, I1): counted on COMMENT-STRIPPED text with a
    regex anchored on a real `global_secondary_index {` block start, not a
    bare substring count -- a bare count matches the phrase appearing in a
    comment (e.g. one restating a deleted block) just as readily as a real
    declaration. Project 2 Task 5 adds `github-subject-index` as the second
    (AWS allows one GSI creation per apply, and this is the only one in R0)."""
    block = _no_comments(_table_block("github_authority"))
    assert len(re.findall(r"^\s*global_secondary_index\s*\{", block, re.MULTILINE)) == 2


def test_the_authority_table_has_the_subject_index_exactly():
    block = _no_comments(_table_block("github_authority"))
    bodies = re.findall(r"^\s*global_secondary_index\s*\{(.*?)^\s*\}", block, re.MULTILINE | re.DOTALL)
    assert len(bodies) == 2
    subject = [b for b in bodies if "github-subject-index" in b]
    assert len(subject) == 1
    index = subject[0]
    assert re.search(r'name\s*=\s*"github-subject-index"', index)
    assert re.search(r'hash_key\s*=\s*"identity_github_user_id"', index)
    assert re.search(r'range_key\s*=\s*"requested_at"', index)
    assert re.search(r'projection_type\s*=\s*"KEYS_ONLY"', index)
    for name in ("identity_github_user_id", "requested_at"):
        assert re.search(rf'attribute\s*\{{\s*name\s*=\s*"{name}"\s*type\s*=\s*"S"\s*\}}', block), name


def test_only_the_boundary_may_query_the_subject_index():
    holders = _roles_holding("dynamodb:Query", on_resource="/index/github-subject-index")
    assert holders, "the subject-index Query pin found no statements -- it is passing vacuously"
    # _roles_holding reports the ROLE; slack_boundary_authority is the policy on slack_boundary_exec.
    assert holders == {"slack_boundary_exec"}, sorted(holders)


def test_the_boundary_holds_no_table_wide_query_on_authority():
    text = _no_comments(_github_jit_tf())
    chunk = text.split('resource "aws_iam_role_policy" "slack_boundary_authority"', maxsplit=1)[1]
    body = chunk.split("\nresource ", maxsplit=1)[0]
    statements = _statements_granting(body, "dynamodb:Query")
    assert statements
    seen: list[str] = []
    for statement in statements:
        # EVERY reference to the table ARN (interpolated or bare) must be the
        # subject index; no exemption for the `${...}` form, which is the form
        # the statement is actually written in.
        references = re.findall(r"aws_dynamodb_table\.github_authority\.arn(.{0,40})", statement)
        seen.extend(references)
        for tail in references:
            assert tail.startswith("}/index/github-subject-index") or tail.startswith("/index/github-subject-index"), (
                statement
            )
    assert seen, "no Query statement references the authority table -- this pin is vacuous"


def test_the_subject_index_statement_grants_exactly_query():
    text = _no_comments(_github_jit_tf())
    chunk = text.split('resource "aws_iam_role_policy" "slack_boundary_authority"', maxsplit=1)[1]
    body = chunk.split("\nresource ", maxsplit=1)[0]
    statements = [
        statement
        for statement in _statements_granting(body, "dynamodb:Query")
        if "/index/github-subject-index" in statement
    ]
    assert len(statements) == 1, statements
    assert re.search(r"Action\s*=\s*\[\s*\"dynamodb:Query\"\s*\]", statements[0]), statements[0]


def test_the_authority_table_keeps_its_protections():
    """Fix round 1 (Opus review, I1): comment-stripped, so a
    `deletion_protection_enabled = false` hidden behind a comment claiming
    `true` cannot satisfy this by the comment text alone."""
    block = _no_comments(_table_block("github_authority"))
    assert "deletion_protection_enabled = true" in block
    assert re.search(r"point_in_time_recovery\s*\{\s*enabled\s*=\s*true", block)


# ---------------------------------------------------------------------------
# TASK 24: the authority's async-invoke failure destination, its DLQ alarm,
# the boundary's config_blocked metric filter, and the two ignore_changes
# additions on the count-0 grant-lane functions.
# ---------------------------------------------------------------------------


def _authority_count_expression() -> str:
    """The `count = ...` line of aws_lambda_function.github_authority,
    comment-free -- the invoke config, the DLQ and its alarm must all be
    gated by this EXACT expression, not a hand-copied restatement of it."""
    block = _no_comments(_block(_github_jit_tf(), "aws_lambda_function", "github_authority"))
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1, f"github_authority has {len(lines)} count lines"
    return lines[0]


def test_the_authorize_dlq_exists_and_is_gated_like_the_authority():
    """The async-invoke failure destination's DLQ, same shape as
    github_grant_dlq/github_revoke_dlq (retention, SSE), gated by the SAME
    expression as the function whose failures it catches."""
    text = _github_jit_tf()
    block = _no_comments(_block(text, "aws_sqs_queue", "github_authorize_dlq"))

    assert 'name                      = "cloud-access-bot-github-authorize-dlq"' in block
    assert "message_retention_seconds = 1209600" in block
    assert "sqs_managed_sse_enabled   = true" in block

    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1
    assert lines[0] == _authority_count_expression()


def test_the_authority_has_an_async_invoke_failure_destination():
    """`aws_lambda_function_event_invoke_config.github_authority`: the two
    exact numbers the brief pins verbatim, pointed at the authorize DLQ, and
    gated by the SAME expression as the function itself.

    TASK 24 FIX ROUND 1 (OPUS REVIEW, M-1): a bare substring check
    (`"maximum_retry_attempts       = 2" in block`) also passes for
    `= 20`, `= 200`, etc. -- the digit is a substring of a substring.
    Anchored with `\\s*$` (end of line, comment-stripped) so only the EXACT
    declared value matches; also depends on `github_authority_exec`'s IAM
    policy (M-2), since the async-invoke destination write assumes that
    role.
    """
    text = _github_jit_tf()
    block = _no_comments(_block(text, "aws_lambda_function_event_invoke_config", "github_authority"))

    assert "function_name = aws_lambda_function.github_authority[0].function_name" in block
    assert re.search(r"maximum_retry_attempts\s*=\s*2\s*$", block, re.MULTILINE), block
    assert re.search(r"maximum_event_age_in_seconds\s*=\s*900\s*$", block, re.MULTILINE), block
    assert "aws_sqs_queue.github_authorize_dlq[0].arn" in block
    assert "depends_on = [aws_iam_role_policy.github_authority_exec]" in block

    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1
    assert lines[0] == _authority_count_expression()


def test_the_numeric_pins_reject_a_mutated_digit():
    """TASK 24 FIX ROUND 1 (OPUS REVIEW, M-1): the exact mutations the
    review reported surviving -- `maximum_retry_attempts = 20` and
    `maximum_event_age_in_seconds = 9000` -- proven directly against the
    anchored regex rather than only against today's real HCL, so the fix
    is pinned even if the surrounding block text changes shape later.

    THE OLD FORM'S BLINDNESS IS RECORDED TOO (the RED-for-the-record the
    review's finding was actually about): the pre-fix assertion was a bare
    substring check, `"maximum_retry_attempts       = 2" in block`, which is
    ALSO a substring of the mutated `"... = 20"` line -- so it silently
    accepted the mutation. That is proven directly below rather than merely
    asserted in prose.
    """
    mutated_retry = "  maximum_retry_attempts       = 20"
    mutated_age = "  maximum_event_age_in_seconds       = 9000"

    # THE PRE-FIX FORM, blind by construction: a substring of the mutated
    # line still contains the substring of the correct value.
    assert "maximum_retry_attempts       = 2" in mutated_retry, (
        "the old substring check no longer demonstrates its own blindness -- "
        "re-verify this test still describes the real pre-fix regression"
    )
    assert "maximum_event_age_in_seconds       = 900" in mutated_age, (
        "the old substring check no longer demonstrates its own blindness -- "
        "re-verify this test still describes the real pre-fix regression"
    )

    # THE FIXED, ANCHORED FORM correctly rejects both mutations.
    assert not re.search(r"maximum_retry_attempts\s*=\s*2\s*$", mutated_retry, re.MULTILINE)
    assert not re.search(r"maximum_event_age_in_seconds\s*=\s*900\s*$", mutated_age, re.MULTILINE)
    # AND THE REAL VALUES STILL MATCH.
    assert re.search(r"maximum_retry_attempts\s*=\s*2\s*$", "  maximum_retry_attempts       = 2", re.MULTILINE)
    assert re.search(
        r"maximum_event_age_in_seconds\s*=\s*900\s*$", "  maximum_event_age_in_seconds       = 900", re.MULTILINE
    )


def test_the_authorize_dlq_has_an_alarm_that_fires_on_ONE_message():
    """Same shape as github_grant_dlq_depth/github_revoke_dlq_depth
    (:1373-1416): threshold 0, notBreaching, ops_email, dimensioned on the
    real queue."""
    text = _github_jit_tf()
    block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", "github_authorize_dlq_depth"))

    assert "GreaterThanThreshold" in block
    assert re.search(r"threshold\s*=\s*0", block)
    assert "ApproximateNumberOfMessagesVisible" in block
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', block)
    assert "aws_sns_topic.ops_email.arn" in block
    assert "aws_sqs_queue.github_authorize_dlq[0].name" in block

    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1
    assert lines[0] == _authority_count_expression()


def test_the_direct_reference_arm_catches_a_second_role_on_the_authorize_dlq():
    """TASK 24 FIX ROUND 1 (OPUS REVIEW, I-1): the exact two mutations the
    review reported surviving, proven directly against the helper rather
    than the whole IAM-scan set-equality test (faster, and pins the helper's
    OWN contract rather than only its emergent behaviour over today's real
    HCL).

    Before this fix, ``_resource_list_is_for_the_grant_queue`` hardcoded its
    direct-reference regexes to ``aws_sqs_queue\\.github_grant...``
    regardless of ``queue_name``, so a role policy statement holding
    ``sqs:SendMessage`` with ``Resource = [aws_sqs_queue.github_authorize_dlq[0].arn]``
    (or the ``one(aws_sqs_queue.github_authorize_dlq[*].arn)`` form) passed
    this check SILENTLY when called with
    ``queue_name="cloud-access-bot-github-authorize-dlq"`` -- the direct
    reference never even mentions that string, so only the direct-reference
    arm could have caught it, and that arm was blind to any queue but the
    grant queue.
    """
    # NO outer brackets -- `_extract_resource_list` strips them before this
    # helper ever sees a `Resource` value (TASK 24 FIX ROUND 1: the review
    # correctly noted that the pipeline never hands this function a
    # bracket-wrapped string, so testing against one risked passing for a
    # reason that does not occur in the real call path).
    mutation_bracket = "aws_sqs_queue.github_authorize_dlq[0].arn"
    mutation_one = "one(aws_sqs_queue.github_authorize_dlq[*].arn)"

    for mutated_resource_text in (mutation_bracket, mutation_one):
        assert _resource_list_is_for_the_grant_queue(
            mutated_resource_text,
            queue_name="cloud-access-bot-github-authorize-dlq",
            resource_name="github_authorize_dlq",
        ), f"a direct reference to the authorize DLQ was not recognised: {mutated_resource_text!r}"

    # NO FALSE POSITIVE: the SAME two shapes, naming the GRANT queue's
    # resource instead, must NOT be recognised as reaching the authorize
    # DLQ -- proves the parameterization is not a blanket "any direct
    # reference passes" widening.
    for mutated_resource_text in (
        "aws_sqs_queue.github_grant[0].arn",
        "one(aws_sqs_queue.github_grant[*].arn)",
    ):
        assert not _resource_list_is_for_the_grant_queue(
            mutated_resource_text,
            queue_name="cloud-access-bot-github-authorize-dlq",
            resource_name="github_authorize_dlq",
        ), (
            f"a direct reference to a DIFFERENT queue's resource wrongly matched the authorize DLQ: {mutated_resource_text!r}"
        )


def test_a_second_role_with_a_direct_reference_fails_the_authorize_dlq_sender_pin(monkeypatch):
    """TASK 24 FIX ROUND 1 (OPUS REVIEW, I-1), THE END-TO-END VERSION: the
    review's own mutation, run through the WHOLE pipeline
    (`_grant_queue_sqs_holders` -> `_statements_granting` ->
    `_extract_resource_list` -> `_resource_list_is_for_the_grant_queue`)
    against a SYNTHETIC second policy appended to the real file's text via
    `monkeypatch` (never written to disk, never touching the real
    ``github_jit.tf``), rather than only unit-testing the helper in
    isolation. This is the level the review's finding was stated at: "a role
    policy on github_reconciliation_exec with
    ``Resource = [aws_sqs_queue.github_authorize_dlq[0].arn]``" survived.

    ``github_reconciliation_exec`` (not ``github_reconcile_exec``, which
    does not exist in this file) is a REAL role that already legitimately
    holds `sqs:SendMessage` elsewhere (spec 6.1/6.2's invoker/sender sets;
    see ``PendingPassAuthorityInvoke`` above) -- exactly the kind of role a
    reviewer would plausibly worry about being over-granted next, which is
    why the review picked it as the mutation target.

    The synthetic statement is indented to match
    ``tests.test_terraform_security._statements_granting``'s split pattern
    (``"\\n      {"``, six spaces) exactly, or the mutation would be
    invisible to the scan for a reason that has nothing to do with the fix
    being tested.
    """
    from tests.terraform import test_github_jit as _module

    real_files = _every_tf_file()
    for ref in (
        "aws_sqs_queue.github_authorize_dlq[0].arn",
        "one(aws_sqs_queue.github_authorize_dlq[*].arn)",
    ):
        mutant_github_jit_tf = (
            real_files["github_jit.tf"]
            + f"""
resource "aws_iam_role_policy" "mutant_test_only" {{
  name = "mutant-test-only"
  role = aws_iam_role.github_reconciliation_exec.id

  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [
      {{
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = [{ref}]
      }},
    ]
  }})
}}
"""
        )
        mutant_files = {**real_files, "github_jit.tf": mutant_github_jit_tf}
        monkeypatch.setattr(_module, "_every_tf_file", lambda mutant_files=mutant_files: mutant_files)

        senders = _grant_queue_sqs_holders(
            "sqs:SendMessage",
            queue_name="cloud-access-bot-github-authorize-dlq",
            resource_name="github_authorize_dlq",
        )
        assert "github_reconciliation_exec" in senders, (
            f"the sender pin did not catch a second role granted via {ref!r} -- got senders: {sorted(senders)}"
        )
        monkeypatch.undo()


def test_only_the_authority_role_may_sendmessage_to_the_authorize_dlq():
    """The async-invoke failure destination is written with the FUNCTION's
    OWN role (AWS's async-invoke machinery assumes the function's execution
    role to deliver to the destination) -- so github_authority_exec must be
    the sender, and the ONLY one, matched by real resource identity via the
    same `_grant_queue_sqs_holders` helper the grant-queue sender pin uses
    (parameterized by both `queue_name` and, as of fix round 1, the
    terraform `resource_name`, not re-implemented)."""
    queue_block = _block(_github_jit_tf(), "aws_sqs_queue", "github_authorize_dlq")
    queue_name = queue_block.split('name                      = "', maxsplit=1)[1].split('"', maxsplit=1)[0]
    assert queue_name == "cloud-access-bot-github-authorize-dlq"

    senders = _grant_queue_sqs_holders("sqs:SendMessage", queue_name=queue_name, resource_name="github_authorize_dlq")
    assert senders, "the sender pin found no statements -- it is passing vacuously"
    assert senders == {"github_authority_exec"}, (
        f"only the authority's own role may send to its DLQ, got: {sorted(senders)}"
    )
    assert _grant_queue_sqs_holders("sqs:*", queue_name=queue_name, resource_name="github_authorize_dlq") == set(), (
        "a role holds sqs:* on the authorize DLQ -- that widens the sender set beyond "
        "what the SendMessage-only pin can see"
    )

    for name_suffix, text in _every_tf_file().items():
        for chunk in text.split('resource "aws_sqs_queue_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            assert "github_authorize_dlq" not in body, (
                f"an aws_sqs_queue_policy in {name_suffix} references the authorize DLQ -- "
                "a resource-based policy can grant SendMessage outside the IAM role scan entirely"
            )


def test_the_authority_role_sends_to_the_real_authorize_dlq_with_no_wildcard():
    """The companion pin for the constructed ARN, mirroring
    test_the_authority_sends_to_the_real_grant_queue: the DLQ is
    count-gated, so the (not count-gated) github_authority_exec role policy
    must build the ARN as a string rather than referencing the resource."""
    policy = _policy_block("github_authority_exec")
    assert ':cloud-access-bot-github-authorize-dlq"' in policy, (
        "the authority's DLQ SendMessage grant does not name the real queue by its constructed ARN"
    )


def test_the_config_blocked_pattern_matches_the_token_submission_dispatch_logs():
    """Task 13 carry: the pattern is the SUBSTRING
    `github_jit.submission.config_blocked`, pinned against the source with
    `ast` (as the brief requires) rather than hand-copied, so it covers
    every `reason=...` value the module logs under that prefix -- including
    both the generic classification-refusal log line (:467) and the
    unexpected-exception log line (:426), which differ only in their
    `reason=` value.
    """
    import ast
    import os

    source = (TERRAFORM_DIR.parents[1] / "src" / "security" / "submission_dispatch.py").read_text()
    tree = ast.parse(source)

    logged_strings: list[str] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("warning", "error", "info")
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            logged_strings.append(node.args[0].value)

    config_blocked_strings = [s for s in logged_strings if s.startswith("github_jit.submission.config_blocked")]
    assert len(config_blocked_strings) >= 2, (
        f"expected at least the exception-path and classification-refusal log lines; found: {config_blocked_strings}"
    )

    # DERIVED, not hand-copied: the shared prefix of every logged string
    # under this event, which is exactly what the terraform pattern must
    # equal for a substring filter to cover all of them.
    common_pattern = os.path.commonprefix(config_blocked_strings).split(" reason=")[0]
    assert common_pattern == "github_jit.submission.config_blocked", common_pattern

    # TASK 24 FIX ROUND 1 (OPUS REVIEW, I-2): CloudWatch Logs' filter-pattern
    # syntax requires a term containing non-alphanumeric characters (the
    # dots here) to be QUOTED, matching this file's own
    # github_sync_partial_failure precedent
    # (`"?\"github_jit.catalog.sync_failed\" ..."`) -- an unquoted term is
    # parsed token-by-token on word boundaries, which for a dotted event
    # name does not mean what an HCL string literal containing dots visually
    # suggests it means.
    # The HCL string literal's VALUE must be the CloudWatch-quoted form
    # (a literal double-quote character on each side of the token) --
    # written in HCL as `pattern = "\"github_jit....\""`.
    quoted_pattern_literal = f'"\\"{common_pattern}\\""'
    filter_block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_config_blocked"))
    assert (
        f"pattern        = {quoted_pattern_literal}" in filter_block
        or f"pattern = {quoted_pattern_literal}" in filter_block
    ), f"expected the quoted CloudWatch filter pattern {quoted_pattern_literal!r} in:\n{filter_block}"


def test_the_config_blocked_filter_is_on_the_boundarys_declared_log_group_and_not_gated():
    """The boundary IS declared (logs.tf:67, aws_cloudwatch_log_group.slack_boundary)
    and is NOT count-gated -- so this filter references that resource
    directly (no `[0]`) and itself carries no `count` line."""
    filter_block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_config_blocked"))

    assert "log_group_name = aws_cloudwatch_log_group.slack_boundary.name" in filter_block
    assert "aws_cloudwatch_log_group.slack_boundary[0]" not in filter_block
    lines = [line.strip() for line in filter_block.splitlines() if line.strip().startswith("count")]
    assert lines == [], f"github_config_blocked must not be count-gated, found: {lines}"

    assert "default_value = 0" in filter_block


def test_the_config_blocked_filter_has_an_alarm_to_ops_email():
    text = _github_jit_tf()
    alarm_block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", "github_config_blocked"))

    assert "aws_sns_topic.ops_email.arn" in alarm_block
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', alarm_block)
    assert "GreaterThanThreshold" in alarm_block
    assert re.search(r"threshold\s*=\s*0", alarm_block)
    assert "aws_cloudwatch_log_metric_filter.github_config_blocked" in alarm_block

    lines = [line.strip() for line in alarm_block.splitlines() if line.strip().startswith("count")]
    assert lines == [], f"github_config_blocked alarm must not be count-gated, found: {lines}"


def test_the_decision_request_policy_error_pattern_matches_the_token_decision_dispatch_logs():
    """Pinned against the source with `ast`, quoted the same way as
    `github_config_blocked` (CloudWatch Logs requires quoting a
    non-alphanumeric term).
    """
    import ast

    source = (TERRAFORM_DIR.parents[1] / "src" / "security" / "decision_dispatch.py").read_text()
    tree = ast.parse(source)

    logged_strings: list[str] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("warning", "error", "info")
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            logged_strings.append(node.args[0].value)

    matches = [s for s in logged_strings if s.startswith("security.decision.request_policy_error")]
    assert len(matches) == 1, (
        f"expected exactly one request_policy_error log line in decision_dispatch.py; found: {matches}"
    )
    token = matches[0].split(" exception_class=")[0]
    assert token == "security.decision.request_policy_error", token

    quoted_pattern_literal = f'"\\"{token}\\""'
    filter_block = _no_comments(
        _block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_decision_request_policy_error")
    )
    assert (
        f"pattern        = {quoted_pattern_literal}" in filter_block
        or f"pattern = {quoted_pattern_literal}" in filter_block
    ), f"expected the quoted CloudWatch filter pattern {quoted_pattern_literal!r} in:\n{filter_block}"


def test_the_decision_request_policy_error_filter_is_on_the_boundarys_declared_log_group_and_not_gated():
    """Same shape as github_config_blocked: the boundary IS declared
    (logs.tf:67) and is NOT count-gated, so this filter references that
    resource directly (no `[0]`) and itself carries no `count` line."""
    filter_block = _no_comments(
        _block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_decision_request_policy_error")
    )

    assert "log_group_name = aws_cloudwatch_log_group.slack_boundary.name" in filter_block
    assert "aws_cloudwatch_log_group.slack_boundary[0]" not in filter_block
    lines = [line.strip() for line in filter_block.splitlines() if line.strip().startswith("count")]
    assert lines == [], f"github_decision_request_policy_error must not be count-gated, found: {lines}"

    assert "default_value = 0" in filter_block


def test_the_decision_request_policy_error_filter_has_an_alarm_to_ops_email():
    text = _github_jit_tf()
    alarm_block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", "github_decision_request_policy_error"))

    assert "aws_sns_topic.ops_email.arn" in alarm_block
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', alarm_block)
    assert "GreaterThanThreshold" in alarm_block
    assert re.search(r"threshold\s*=\s*0", alarm_block)
    assert "aws_cloudwatch_log_metric_filter.github_decision_request_policy_error" in alarm_block

    lines = [line.strip() for line in alarm_block.splitlines() if line.strip().startswith("count")]
    assert lines == [], f"github_decision_request_policy_error alarm must not be count-gated, found: {lines}"


def test_the_authority_log_group_is_declared_and_gated_like_the_function():
    """Branch A: the group is DECLARED (not left to Lambda auto-creation,
    which would fail the metric filter's apply -- github_jit.tf's own
    earlier note on github_revoke_worker's group makes the same point),
    named to match the function's real name, retained the SAME as the
    sibling github_revoke_worker group (DERIVED from that group's own
    block, not hand-copied, so a future retention change to the sibling
    is either matched here or fails loudly), and gated by the EXACT SAME
    expression as aws_lambda_function.github_authority -- not a hand-copied
    restatement of it.

    MUTATION-PROVEN (scratch text, never the real file): dropping the
    `count` line entirely leaves zero count lines where this test requires
    exactly one -- caught. No `ignore_changes`: neither sibling log group
    (github_revoke_worker, github_reconcile) carries one, so this one must
    match them rather than invent a new precedent.
    """
    text = _github_jit_tf()
    block = _no_comments(_block(text, "aws_cloudwatch_log_group", "github_authority"))

    sibling_block = _no_comments(_block(text, "aws_cloudwatch_log_group", "github_revoke_worker"))
    sibling_retention = re.search(r"retention_in_days\s*=\s*(\d+)", sibling_block).group(1)

    assert 'name              = "/aws/lambda/${var.project_name}-github-authority"' in block
    assert re.search(rf"retention_in_days\s*=\s*{sibling_retention}\s*$", block, re.MULTILINE), (
        f"expected the same retention as github_revoke_worker ({sibling_retention} days): {block}"
    )

    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1
    assert lines[0] == _authority_count_expression()

    # NO `ignore_changes`: neither sibling log group
    # (github_revoke_worker, github_reconcile) carries one, so this one
    # must match them rather than invent a new precedent.
    assert "lifecycle" not in block, "no sibling github log group carries a lifecycle block; this must match them"


def test_the_dispatch_failed_pattern_matches_the_token_authority_logs():
    """The FIXED token `github_jit.authority.dispatch_failed`
    (`src/app_github_authority.py::_log_dispatch_failed`), pinned via `ast`
    rather than hand-copied, quoted the same way as the boundary filters
    (CloudWatch requires quoting a dotted, non-alphanumeric term).

    ONE FILTER COVERS dispatch_exhausted, dispatch_expired AND every
    alerted grant_refused:* resolution (ruling P5): `_log_dispatch_failed`
    is called unconditionally at all three closed-row exits
    (dispatch_expired at app_github_authority.py:412, dispatch_exhausted
    at :428) and at the alerted grant_refused branch (:380), and it logs
    the SAME fixed prefix regardless of `reason` (`reason=%s` is a
    template parameter, not part of the matched substring) -- so a single
    CloudWatch substring filter on the fixed prefix already matches every
    one of those log lines. No second filter, and no src change, is
    needed.

    MUTATION-PROVEN (scratch text, never the real file): the UNQUOTED form
    of the pattern (`"github_jit.authority.dispatch_failed"`, no inner
    escaped quotes) does not satisfy the assertion below, which requires
    the CloudWatch-quoted literal -- an unquoted dotted term would be
    parsed token-by-token by CloudWatch rather than as one substring.
    """
    import ast

    source = (TERRAFORM_DIR.parents[1] / "src" / "app_github_authority.py").read_text()
    tree = ast.parse(source)

    # THE FIXED TOKEN, read from the ONE function that logs it
    # (`_log_dispatch_failed`), rather than hand-copied.
    dispatch_failed_calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_log_dispatch_failed":
            for call in ast.walk(node):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr in ("warning", "error", "info")
                    and call.args
                    and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, str)
                ):
                    dispatch_failed_calls.append(call.args[0].value)
    assert len(dispatch_failed_calls) == 1, (
        f"expected exactly one log call inside _log_dispatch_failed; found: {dispatch_failed_calls}"
    )
    token = dispatch_failed_calls[0].split(" reason=")[0]
    assert token == "github_jit.authority.dispatch_failed", token

    # EVERY CLOSED-ROW SITE (P5) ROUTES THROUGH THAT SAME FUNCTION: proven
    # by counting call sites of `_log_dispatch_failed` itself, rather than
    # trusting the docstring's claim -- a call-site count of zero for
    # dispatch_expired or dispatch_exhausted would mean that close logs NO
    # fixed token at all, which this test must not silently pass over.
    call_site_reasons = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_log_dispatch_failed"
            and len(node.args) == 2
        ):
            reason_arg = node.args[1]
            if isinstance(reason_arg, ast.Constant) and isinstance(reason_arg.value, str):
                call_site_reasons.append(reason_arg.value)
            elif isinstance(reason_arg, ast.JoinedStr):
                # An f-string like f"grant_refused:{resolution_reason}" --
                # the literal prefix is enough to prove THIS call site
                # exists and is reachable; the interpolated suffix varies.
                literal_prefix = "".join(v.value for v in reason_arg.values if isinstance(v, ast.Constant))
                call_site_reasons.append(literal_prefix)

    assert "dispatch_expired" in call_site_reasons, (
        f"no call site logs dispatch_expired through _log_dispatch_failed; found call sites: {call_site_reasons}"
    )
    assert "dispatch_exhausted" in call_site_reasons, (
        f"no call site logs dispatch_exhausted through _log_dispatch_failed; found call sites: {call_site_reasons}"
    )
    assert any(r.startswith("grant_refused:") for r in call_site_reasons), (
        f"no call site logs an alerted grant_refused reason through _log_dispatch_failed; "
        f"found call sites: {call_site_reasons}"
    )

    quoted_pattern_literal = f'"\\"{token}\\""'
    filter_block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_dispatch_failed"))
    assert (
        f"pattern        = {quoted_pattern_literal}" in filter_block
        or f"pattern = {quoted_pattern_literal}" in filter_block
    ), f"expected the quoted CloudWatch filter pattern {quoted_pattern_literal!r} in:\n{filter_block}"


def test_the_dispatch_failed_filter_is_on_the_declared_authority_group_and_gated():
    """Branch A: the filter references the DECLARED
    `aws_cloudwatch_log_group.github_authority[0].name` -- never a
    constructed string (that would be Branch B) -- and is count-gated by
    the SAME expression as the function and its own log group.

    MUTATION-PROVEN (scratch text, never the real file):
    - A filter naming the group by its LITERAL string
      (`"/aws/lambda/cloud-access-bot-github-authority"`) instead of the
      declared reference fails the assertion below, whether or not a
      comment happens to sit nearby.
    - THE ADVERSARIAL VARIANT, specifically: a `#`-commented line
      RESTATING the exact real assignment verbatim directly above the
      literal mutation. Checked WITHOUT `_no_comments` first: the
      substring search finds the real reference text inside the comment
      and passes VACUOUSLY (a defect this repo's own house style calls
      out -- see `_hcl.py`'s module docstring, "that second failure
      happened four times in one build"). Checked WITH `_no_comments` (as
      this test actually does): the comment is stripped, only the
      literal string remains, and the assertion correctly fails --
      proving `_no_comments` is load-bearing for this exact check, not
      decorative.
    - Dropping the `count` line leaves zero count lines where exactly one
      is required -- caught the same way as the log group's own count
      pin.
    """
    filter_block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_dispatch_failed"))

    assert "log_group_name = aws_cloudwatch_log_group.github_authority[0].name" in filter_block
    assert "/aws/lambda/${aws_lambda_function.github_authority" not in filter_block, (
        "Branch B's constructed log group name must not appear -- D24 resolved to Branch A"
    )
    assert "default_value = 0" in filter_block

    lines = [line.strip() for line in filter_block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1
    assert lines[0] == _authority_count_expression()


def test_the_dispatch_failed_filter_has_an_alarm_to_ops_email():
    text = _github_jit_tf()
    alarm_block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", "github_dispatch_failed"))

    assert "aws_sns_topic.ops_email.arn" in alarm_block
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', alarm_block)
    assert "GreaterThanThreshold" in alarm_block
    assert re.search(r"threshold\s*=\s*0", alarm_block)
    assert "aws_cloudwatch_log_metric_filter.github_dispatch_failed" in alarm_block

    lines = [line.strip() for line in alarm_block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1
    assert lines[0] == _authority_count_expression()


def test_the_grant_gated_and_team_broker_functions_ignore_tag_drift():
    """Ruling 4 / brief item: `ignore_changes = [tags, tags_all]` on
    aws_lambda_function.github_grant_worker and
    aws_lambda_function.github_broker_grant (both `count = 0` today via the
    grant flag, so this is harmless now and correct at creation) and on the
    two team brokers and the two team workers, which are new functions too --
    NOT on any of the other
    deployed GitHub functions.

    THE NEGATIVE HALF IS DERIVED, not a hand-picked sample of three: it is
    every OTHER function in test_github_jit_deploy.py's own GITHUB_FUNCTIONS
    (the module's canonical list of every GitHub Lambda), so a function
    added to that list later is covered here automatically.
    """
    from tests.terraform.test_github_jit_deploy import GITHUB_FUNCTIONS
    from tests.terraform.test_github_jit_deploy import GRANT_FUNCTIONS

    assert set(GRANT_FUNCTIONS) == {"github_grant_worker", "github_broker_grant"}

    ignoring = {*GRANT_FUNCTIONS, *TEAM_BROKERS, "github_team_grant_worker", "github_team_revoke_worker"}
    for function in ignoring:
        block = _no_comments(_block(_github_jit_tf(), "aws_lambda_function", function))
        assert re.search(r"lifecycle\s*\{[^}]*ignore_changes\s*=\s*\[tags,\s*tags_all\]", block), function

    # Ruling 4's other half: the DEPLOYED github functions must NOT gain this.
    for function in set(GITHUB_FUNCTIONS) - ignoring:
        block = _no_comments(_block(_github_jit_tf(), "aws_lambda_function", function))
        assert "ignore_changes" not in block, (
            f"{function} is a deployed GitHub function and must not carry ignore_changes (Ruling 4)"
        )


# ===========================================================================
# STUCK IN-FLIGHT OPERATIONS: the detector's Scan grant, the two stale-blocker
# metric filters, and the two alarms (blocked request; sustained sweep backlog).
# ===========================================================================


def _filter_token(filter_name: str) -> str:
    """The quoted token a metric filter's ``pattern`` matches, read from the
    HCL. DERIVED, so a rename in either place fails a test."""
    block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", filter_name))
    match = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', block)
    assert match, f"{filter_name} has no quoted-token pattern:\n{block}"
    return match.group(1)


def test_the_sweep_may_scan_the_entitlement_table_and_only_scan():
    """THE DETECTOR'S ONE NEW GRANT. A Scan of the base table (the due index
    cannot find a row with no due attributes). Its OWN statement, so the
    kill-switch statement keeps exactly one Scan grant per role, scoped to the
    BASE TABLE ARN only (not the index, not a wildcard), and granting nothing
    else. Moto authorizes everything, so only this pin sees a missing grant."""
    policy = _without_comments(_policy_block("github_reconciliation_exec"))

    scans = _statements_granting(policy, "dynamodb:Scan")
    entitlement_scans = [s for s in scans if "aws_dynamodb_table.github_entitlements.arn" in s]
    assert len(entitlement_scans) == 1, f"expected exactly one Scan statement on the entitlement table: {scans}"
    (statement,) = entitlement_scans

    assert set(re.findall(r'"(dynamodb:[A-Za-z]+)"', statement)) == {"dynamodb:Scan"}
    resources = re.search(r"Resource\s*=\s*\[(.*?)\]", statement, re.DOTALL).group(1)
    assert [entry.strip() for entry in resources.split(",") if entry.strip()] == [
        "aws_dynamodb_table.github_entitlements.arn"
    ], "the Scan is scoped to the base table; the due-index is Query-only and must not gain Scan"
    assert "kill_switches" not in statement
    # The other Scan on this role is the kill-switch read, untouched.
    assert [s for s in scans if "aws_dynamodb_table.kill_switches.arn" in s] and len(scans) == 2


def test_the_sweep_still_cannot_scan_any_other_github_table():
    policy = _without_comments(_policy_block("github_reconciliation_exec"))
    for statement in _statements_granting(policy, "dynamodb:Scan"):
        for forbidden in ("github_authority.arn", "github_authority_audit.arn", "github_catalog.arn"):
            assert forbidden not in statement, f"the sweep was granted Scan on {forbidden}"


def test_the_stale_blocker_tokens_match_the_code():
    """A rename in code must fail a test rather than silently mute an alarm."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[2] / "src"
    for filter_name, module in (
        ("github_grant_blocked_by_stale_operation", root / "github_jit" / "grant.py"),
        ("github_revoke_blocked_by_stale_operation", root / "github_jit" / "revoke.py"),
    ):
        token = _filter_token(filter_name)
        source = module.read_text()
        assert f'"{token} ' in source, f"{module.name} never logs {token!r} at the start of a log format string"
        # ERROR-level, not WARNING: the line is the page.
        assert re.search(rf'logger\.error\(\s*"{re.escape(token)} ', source), (
            f"{module.name} must log {token!r} through logger.error"
        )


def test_the_sustained_backlog_alarm_names_the_unknown_kind_backlog():
    text = _no_comments(_github_jit_tf())
    alarm = _block(text, "aws_cloudwatch_metric_alarm", "github_reconcile_backlog_sustained")
    description = re.search(r'alarm_description\s*=\s*"((?:[^"\\]|\\.)*)"', alarm).group(1)

    token = "github_jit.reconcile.unsupported_backlog"
    assert f"look for {token}" in description
    assert len(description) <= 1024
    source = (TERRAFORM_DIR.parents[1] / "src/github_jit/reconcile.py").read_text()
    assert f'"{token} ' in source, "the named log line was renamed"


def test_the_pass_degraded_pattern_matches_the_token_the_handler_logs():
    import pathlib

    source = (pathlib.Path(__file__).resolve().parents[2] / "src" / "app_github_reconcile.py").read_text()
    token = _filter_token("github_reconcile_pass_degraded")

    assert re.search(rf'logger\.error\(\s*"{re.escape(token)} ', source), (
        f"app_github_reconcile.py must log {token!r} through logger.error"
    )


def test_the_stale_blocker_filters_are_gated_and_on_the_right_groups():
    """The GRANT worker's log group exists live but is NOT declared in
    terraform (declaring it would fail apply with ResourceAlreadyExists), so
    the grant filter names it as a constructed string -- the
    ``github_sync_partial_failure`` precedent -- and is gated exactly like the
    function it watches. The revoke filter uses the DECLARED revoke-worker
    group."""
    tf = _github_jit_tf()
    grant = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_grant_blocked_by_stale_operation"))
    revoke = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_revoke_blocked_by_stale_operation"))

    grant_counts = [line.strip() for line in grant.splitlines() if line.strip().startswith("count")]
    assert grant_counts == ["count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0"]
    assert 'log_group_name = "/aws/lambda/${var.project_name}-github-grant-worker"' in grant
    assert "aws_cloudwatch_log_group.github_grant_worker" not in grant, "the grant worker's log group is undeclared"

    revoke_counts = [line.strip() for line in revoke.splitlines() if line.strip().startswith("count")]
    assert revoke_counts == ["count = var.flag_github_jit_workers_enabled ? 1 : 0"]
    assert "log_group_name = aws_cloudwatch_log_group.github_revoke_worker[0].name" in revoke

    for block in (grant, revoke):
        assert "default_value = 0" in block
        assert 'name          = "GitHubBlockedByStaleOperation"' in block
        assert 'namespace     = "CloudAccessBot/GitHubJit"' in block


def test_the_pass_degraded_filter_is_on_the_declared_reconcile_group():
    block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_log_metric_filter", "github_reconcile_pass_degraded"))

    assert "log_group_name = aws_cloudwatch_log_group.github_reconcile[0].name" in block
    assert "default_value = 0" in block
    counts = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert counts == ["count = var.flag_github_jit_workers_enabled ? 1 : 0"]


def test_the_new_alarms_page_ops_email():
    text = _github_jit_tf()

    blocked = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", "github_blocked_by_stale_operation"))
    assert "alarm_actions      = [aws_sns_topic.ops_email.arn]" in blocked
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', blocked)
    assert "GreaterThanThreshold" in blocked
    assert re.search(r"threshold\s*=\s*0", blocked)
    assert re.search(r"evaluation_periods\s*=\s*1\b", blocked)
    assert re.search(r"period\s*=\s*300", blocked)
    assert re.search(r'statistic\s*=\s*"Sum"', blocked)
    # Both filters feed the one metric; the revoke filter is present whenever the alarm is.
    assert "aws_cloudwatch_log_metric_filter.github_revoke_blocked_by_stale_operation[0]" in blocked
    counts = [line.strip() for line in blocked.splitlines() if line.strip().startswith("count")]
    assert counts == ["count = var.flag_github_jit_workers_enabled ? 1 : 0"]

    backlog = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", "github_reconcile_backlog_sustained"))
    assert "alarm_actions      = [aws_sns_topic.ops_email.arn]" in backlog
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', backlog)
    assert re.search(r"evaluation_periods\s*=\s*12\b", backlog)
    assert re.search(r"datapoints_to_alarm\s*=\s*10\b", backlog)
    assert re.search(r"period\s*=\s*300", backlog)
    assert "GreaterThanThreshold" in backlog
    assert "aws_cloudwatch_log_metric_filter.github_reconcile_pass_degraded[0]" in backlog


def test_both_blocked_filters_feed_the_one_metric_the_alarm_watches():
    tf = _github_jit_tf()
    names = set()
    for filter_name in ("github_grant_blocked_by_stale_operation", "github_revoke_blocked_by_stale_operation"):
        block = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", filter_name))
        names.add(
            (
                re.search(r'name\s*=\s*"(GitHub\w+)"', block).group(1),
                re.search(r'namespace\s*=\s*"([^"]+)"', block).group(1),
            )
        )
    assert names == {("GitHubBlockedByStaleOperation", "CloudAccessBot/GitHubJit")}


def test_stuck_age_exceeds_every_lease_holders_lifetime():
    """The detector may reap a lease-less row only because nothing legitimate
    can still hold it. ``STUCK_IN_FLIGHT_AGE`` must exceed the longest lifetime
    of any holder PLUS the quarantine window PLUS two sweep intervals (one
    failed alert delivery defers a settle by a pass), all DERIVED from the
    declared values so a later timeout increase cannot silently break it."""
    import pathlib

    from src.github_jit.entitlement_store import STUCK_IN_FLIGHT_AGE

    tf = _no_comments(_github_jit_tf())
    timeouts = []
    for function in ("github_grant_worker", "github_revoke_worker"):
        block = _block(tf, "aws_lambda_function", function)
        timeouts.append(int(re.search(r"\n\s*timeout\s*=\s*(\d+)", block).group(1)))
    assert len(timeouts) == 2

    schedule = _block(tf, "aws_scheduler_schedule", "github_reconcile")
    interval = int(re.search(r"cron\(\*/(\d+) ", schedule).group(1)) * 60

    source = (pathlib.Path(__file__).resolve().parents[2] / "src" / "app_github_reconcile.py").read_text()
    quarantine = int(re.search(r"ambiguous_call_quarantine_seconds=(\d+)", source).group(1))

    needed = max(timeouts) + quarantine + 2 * interval
    assert STUCK_IN_FLIGHT_AGE.total_seconds() > needed, (
        f"STUCK_IN_FLIGHT_AGE ({STUCK_IN_FLIGHT_AGE}) must exceed worker timeout + quarantine + two sweep "
        f"intervals = {needed}s, or the detector could reap a row a live holder still owns"
    )


# ---------------------------------------------------------------------------
# The two team brokers
# ---------------------------------------------------------------------------

TEAM_BROKERS = ("github_team_broker_grant", "github_team_broker_revoke")
_WORKERS_AND_GRANT = "var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0"
_WORKERS = "var.flag_github_jit_workers_enabled ? 1 : 0"


def _braced_blocks(text: str) -> list[tuple[int, int]]:
    """Every ``{...}`` span. Braces inside strings do not count."""
    spans, opened, position = [], [], 0
    while position < len(text):
        char = text[position]
        if char == '"':
            position += 1
            while position < len(text) and text[position] not in '"\n':
                position += 2 if text[position] == "\\" else 1
        elif char == "{":
            opened.append(position)
        elif char == "}" and opened:
            spans.append((opened.pop(), position + 1))
        position += 1
    return spans


def _iam_statements(chunk: str) -> list[str]:
    """The innermost block around each ``Action``, however the list is laid out."""
    spans = _braced_blocks(chunk)
    found = set()
    for match in re.finditer(r"(?<![\w.])(?:Action|actions)\s*=", chunk):
        around = [span for span in spans if span[0] < match.start() < span[1]]
        if around:
            found.add(min(around, key=lambda span: span[1] - span[0]))
    return [chunk[start:end] for start, end in sorted(found)]


def _expression(text: str) -> str:
    """The whole value that starts ``text``: brackets balanced, however many lines."""
    depth, position = 0, 0
    while position < len(text):
        char = text[position]
        if char == '"':
            position += 1
            while position < len(text) and text[position] not in '"\n':
                position += 2 if text[position] == "\\" else 1
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char in ",\n" and depth == 0:
            break
        position += 1
    return text[:position]


def _expressions(statement: str, keys: str) -> list[str]:
    """What is assigned to any of ``keys``."""
    return [_expression(statement[match.end() :]) for match in re.finditer(rf"(?<![\w.])(?:{keys})\s*=\s*", statement)]


def _strings(expression: str) -> list[str]:
    return re.findall(r'"((?:[^"\\]|\\.)*)"', expression)


def _values(statement: str, keys: str) -> list[str]:
    """Every quoted string anywhere in what is assigned to any of ``keys``."""
    return [value for expression in _expressions(statement, keys) for value in _strings(expression)]


def _refers(expression: str) -> bool:
    bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expression)
    return bool(re.search(r"\b(?:aws_\w+|local|var|data|module)\.\w+", bare))


def _is_readable(statement: str, keys: str) -> bool:
    expressions = _expressions(statement, keys)
    return bool(expressions) and all(_strings(e) or _refers(e) for e in expressions)


def _allows_invoke(statement: str) -> bool:
    if re.search(r'(?:Effect|effect)\s*=\s*"Deny"', statement):
        return False
    # An action that is not spelled out here may be an invoke.
    if not _is_readable(statement, "Action|actions") or any(
        _refers(e) for e in _expressions(statement, "Action|actions")
    ):
        return True
    # IAM matches actions without regard to case, with ``*`` and ``?``.
    return any(fnmatchcase("lambda:invokefunction", a.lower()) for a in _values(statement, "Action|actions"))


def _covers(entry: str, arn: str) -> bool:
    """Whether a Resource entry reaches ``arn``, qualified or not."""
    known = {"project_name": "cloud-access-bot", "aws_region": "us-east-1", "aws_account_id": "111111111111"}
    for name, value in known.items():
        entry = entry.replace(f"${{var.{name}}}", value)
    head, separator, tail = entry.partition(":function:")
    if separator:
        # Before the name an unknown value may be any region or account.
        entry = re.sub(r"\$\{[^}]*\}", "*", head) + separator + tail
    entry = re.sub(r"\$\{[^}]*\}", "<unknown>", entry)
    return fnmatchcase(arn, entry) or fnmatchcase(f"{arn}:live", entry)


def _is_only_a_permissions_boundary(chunk: str) -> bool:
    """A boundary caps a role's rights and grants none."""
    match = re.match(r'resource "aws_iam_policy" "(\w+)"', chunk)
    if not match:
        return False
    everything = "\n".join(_no_comments(text) for text in _every_tf_file().values())
    reference = rf"aws_iam_policy\.{match.group(1)}\.arn"
    return bool(re.search(rf"permissions_boundary\s*=\s*{reference}", everything)) and not re.search(
        rf"policy_arn\s*=\s*{reference}", everything
    )


def test_only_team_brokers_and_their_workers_name_the_team_brokers():
    """Each team worker may invoke its own broker and no other. Nothing else may
    invoke either team broker.

    Inline statements only: an AWS managed policy is not expanded, and
    ``cab-ci-deploy`` holds AdministratorAccess.
    """
    functions = set(re.findall(r'resource "aws_lambda_function" "(github_team_broker_\w+)"', _github_jit_tf()))
    assert functions == set(TEAM_BROKERS)

    arn = "arn:aws:lambda:us-east-1:111111111111:function:cloud-access-bot-github-{}"
    teams = {lane: arn.format(f"team-broker-{lane}") for lane in ("grant", "revoke")}
    a_real_grant_is_seen = False
    holders = []
    for name, text in _every_tf_file().items():
        for chunk in _per_resource(_no_comments(text)):
            if _is_only_a_permissions_boundary(chunk):
                continue
            for statement in _iam_statements(chunk):
                if not _allows_invoke(statement):
                    continue
                for keys in ("Action|actions", "Resource|resources"):
                    where = f"cannot read {keys} in {name}, {chunk.splitlines()[0]}"
                    assert _is_readable(statement, keys), f"{where}: {statement}"
                entries = _values(statement, "Resource|resources")
                a_real_grant_is_seen |= any(_covers(entry, arn.format("broker-grant")) for entry in entries)
                reached = {lane for lane, team in teams.items() if any(_covers(entry, team) for entry in entries)}
                named = "github-team-broker" in statement or "github_team_broker" in statement
                if reached or named:
                    holders.append((chunk, statement, reached, entries))
    assert a_real_grant_is_seen, "the grant worker's invoke was not seen -- the pin is blind"

    assert len(holders) == 2, [chunk.splitlines()[0] for chunk, *_ in holders]
    by_policy = {
        chunk.splitlines()[0]: (chunk, statement, reached, entries) for chunk, statement, reached, entries in holders
    }
    for lane in ("grant", "revoke"):
        worker = f"github_team_{lane}_worker"
        chunk, statement, reached, entries = by_policy[f'resource "aws_iam_role_policy" "{worker}_broker_invoke" {{']
        assert re.findall(r"(?m)^\s*role\s*=\s*(\S+)", chunk) == [f"aws_iam_role.{worker}_exec.id"]
        assert reached == {lane}
        assert _values(statement, "Action|actions") == ["lambda:InvokeFunction"]
        assert entries == [
            "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:"
            f"${{var.project_name}}-github-team-broker-{lane}"
        ]


TEAM_BROKER_FAILURE_TOKENS = {
    "github_jit.team_broker_handler.failed",
    "github_jit.team_broker.failed",
    "github_jit.team_broker.no_token",
}


def _logged_event_names() -> set[str]:
    """The first word of every message the team broker code logs at INFO or above."""
    import ast

    names = set()
    for module in ("app_github_team_broker.py", "github_jit/team_broker.py"):
        for node in ast.walk(ast.parse((TERRAFORM_DIR.parents[1] / "src" / module).read_text())):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "logger"
                and node.func.attr in ("info", "warning", "error", "critical")
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                names.add(node.args[0].value.split(" ", maxsplit=1)[0])
    return names


def test_a_failing_team_grant_broker_raises_an_alarm():
    """The handler answers instead of raising, so ``Errors`` never counts these."""
    text = _no_comments(_github_jit_tf())
    filter_block = _block(text, "aws_cloudwatch_log_metric_filter", "github_team_broker_grant_failed")
    alarm = _block(text, "aws_cloudwatch_metric_alarm", "github_team_broker_grant_failed")

    pattern = re.search(r'pattern\s*=\s*"((?:[^"\\]|\\.)*)"', filter_block).group(1).replace('\\"', '"')
    terms = re.findall(r'\?"([^"]+)"', pattern)
    assert pattern == " ".join(f'?"{term}"' for term in terms), "every term must be an OR term"
    assert set(terms) == TEAM_BROKER_FAILURE_TOKENS
    assert TEAM_BROKER_FAILURE_TOKENS <= _logged_event_names(), "a filtered log line was renamed"

    reference = "aws_cloudwatch_log_metric_filter.github_team_broker_grant_failed[0].metric_transformation[0]"
    for body, line in (
        (filter_block, rf"count\s*=\s*{re.escape(_WORKERS_AND_GRANT)}"),
        (filter_block, r"log_group_name\s*=\s*aws_cloudwatch_log_group\.github_team_broker_grant\[0\]\.name"),
        (filter_block, r'value\s*=\s*"1"'),
        (filter_block, r"default_value\s*=\s*0\b"),
        (alarm, rf"count\s*=\s*{re.escape(_WORKERS_AND_GRANT)}"),
        (alarm, rf"metric_name\s*=\s*{re.escape(reference)}\.name"),
        (alarm, rf"namespace\s*=\s*{re.escape(reference)}\.namespace"),
        (alarm, r'comparison_operator\s*=\s*"GreaterThanThreshold"'),
        (alarm, r"evaluation_periods\s*=\s*1\b"),
        (alarm, r"threshold\s*=\s*0\b"),
        (alarm, r"period\s*=\s*300\b"),
        (alarm, r'statistic\s*=\s*"Sum"'),
        (alarm, r'treat_missing_data\s*=\s*"notBreaching"'),
        (alarm, r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]"),
    ):
        assert re.search(line, body), line


def _statement(actions, resource):
    return (tuple(f'"{action}"' for action in actions), resource)


@pytest.mark.parametrize(
    ("function", "count", "environment", "statements"),
    [
        (
            "github_team_broker_grant",
            _WORKERS_AND_GRANT,
            {
                "GITHUB_TEAM_ORGANIZATION_ID",
                "GITHUB_BLOCKED_TEAM_IDS",
                "GITHUB_BLOCKED_TEAM_NAME_RULES",
                "GITHUB_APPS",
                "GITHUB_ORGANIZATIONS",
                "POLICY_AUTHORITY_TABLE",
                "GITHUB_AUTHORITY_TABLE",
                "GITHUB_TEAM_ENTITLEMENTS_TABLE",
                "KILL_SWITCHES_TABLE",
            },
            [
                _statement(["dynamodb:Scan", "dynamodb:DescribeTable"], "[aws_dynamodb_table.kill_switches.arn]"),
                _statement(["dynamodb:GetItem"], "[aws_dynamodb_table.github_authority.arn]"),
                _statement(["dynamodb:GetItem"], "[aws_dynamodb_table.github_team_entitlements.arn]"),
                _statement(["dynamodb:GetItem"], "[aws_dynamodb_table.policy_authority.arn]"),
                _statement(["secretsmanager:GetSecretValue"], "local.github_app_secret_arns"),
            ],
        ),
        (
            "github_team_broker_revoke",
            _WORKERS,
            {
                "GITHUB_TEAM_ORGANIZATION_ID",
                "GITHUB_BLOCKED_TEAM_IDS",
                "GITHUB_BLOCKED_TEAM_NAME_RULES",
                "GITHUB_APPS",
                "GITHUB_ORGANIZATIONS",
                "POLICY_AUTHORITY_TABLE",
                "GITHUB_TEAM_ENTITLEMENTS_TABLE",
                "KILL_SWITCHES_TABLE",
            },
            [
                _statement(["dynamodb:Scan", "dynamodb:DescribeTable"], "[aws_dynamodb_table.kill_switches.arn]"),
                _statement(["dynamodb:GetItem"], "[aws_dynamodb_table.github_team_entitlements.arn]"),
                _statement(["dynamodb:GetItem"], "[aws_dynamodb_table.policy_authority.arn]"),
                _statement(["secretsmanager:GetSecretValue"], "local.github_app_secret_arns"),
            ],
        ),
    ],
)
def test_a_team_broker_is_exactly_what_was_agreed(function, count, environment, statements):
    from tests.terraform._hcl import env_names

    text = _no_comments(_github_jit_tf())
    lane = function.rsplit("_", maxsplit=1)[1]
    body = _block(text, "aws_lambda_function", function)
    for line in (
        rf"count\s*=\s*{re.escape(count)}",
        rf'function_name\s*=\s*"\$\{{var\.project_name\}}-github-team-broker-{lane}"',
        rf"role\s*=\s*aws_iam_role\.{function}_exec\.arn",
        r"timeout\s*=\s*45\b",
        r"memory_size\s*=\s*256\b",
        r"reserved_concurrent_executions\s*=\s*2\b",
        rf'command\s*=\s*\["src\.app_github_team_broker\.{lane}_lambda_handler"\]',
        r"ignore_changes\s*=\s*\[tags, tags_all\]",
    ):
        assert re.search(line, body), line
    assert env_names(text, function) == environment

    policy = _block(text, "aws_iam_role_policy", f"{function}_exec")
    assert re.search(rf"role\s*=\s*aws_iam_role\.{function}_exec\.id", policy)
    granted = re.findall(r"Action\s*=\s*\[([^\]]*)\]\s*Resource\s*=\s*([^\n]+)", policy)
    assert [(tuple(a.strip().split(", ")), r.strip()) for a, r in granted] == statements
    assert policy.count("Effect") == len(statements)

    alarm = _block(text, "aws_cloudwatch_metric_alarm", f"{function}_errors")
    assert re.search(r"ok_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", alarm)

    for source in _every_tf_file().values():
        source = _no_comments(source)
        for kind in ("aws_lambda_event_source_mapping", "aws_lambda_alias", "aws_lambda_permission"):
            for chunk in source.split(f'resource "{kind}" ')[1:]:
                assert "github_team_broker" not in chunk.split("\nresource ", maxsplit=1)[0], kind
        assert not re.search(r'"aws_lambda_provisioned_concurrency_config" "github_team', source)


# ---------------------------------------------------------------------------
# The team grant worker
# ---------------------------------------------------------------------------

_TEAM_GRANT_HANDLER = "app_github_team_grant.py"
_TEAM_GRANT_ENVIRONMENT = {
    "GITHUB_TEAM_ORGANIZATION_ID",
    "GITHUB_BLOCKED_TEAM_IDS",
    "GITHUB_BLOCKED_TEAM_NAME_RULES",
    "FLAG_GITHUB_JIT_GRANT_ENABLED",
    "FLAG_GITHUB_JIT_TEAM_REQUESTS",
    "KILL_SWITCHES_TABLE",
    "GITHUB_AUTHORITY_TABLE",
    "GITHUB_AUTHORITY_AUDIT_TABLE",
    "GITHUB_TEAM_ENTITLEMENTS_TABLE",
    "GITHUB_AUTHORIZATION_KEY_ID",
    "GITHUB_TEAM_GRANT_BROKER_FUNCTION_NAME",
    "GITHUB_TEAM_REVOKE_QUEUE_ARN",
    "GITHUB_TEAM_EXPIRY_SCHEDULER_ROLE_ARN",
    "SCHEDULE_GROUP",
    "SLACK_GATEWAY_FUNCTION_NAME",
}


def test_the_team_grant_worker_environment_is_exactly_what_it_reads():
    from tests.terraform._hcl import env_names

    required = _env_vars_the_sync_handler_reads(_TEAM_GRANT_HANDLER)

    assert "GITHUB_TEAM_ENTITLEMENTS_TABLE" in required, "the get_table_name derivation has gone blind"
    assert "SLACK_GATEWAY_FUNCTION_NAME" in required, "the walk no longer reaches the follow-up nudge"
    assert not required - RUNTIME_PROVIDED_ENV - _TEAM_GRANT_ENVIRONMENT
    assert env_names(_github_jit_tf(), "github_team_grant_worker") == _TEAM_GRANT_ENVIRONMENT
    worker = _no_comments(_block(_github_jit_tf(), "aws_lambda_function", "github_team_grant_worker"))
    assert re.search(r"^\s*SCHEDULE_GROUP\s*=\s*var\.project_name$", worker, re.M)


def test_the_team_grant_worker_holds_exactly_what_its_code_calls():
    policy = _no_comments(_block(_github_jit_tf(), "aws_iam_role_policy", "github_team_grant_worker_exec"))
    granted = {
        (tuple(sorted(_values(s, "Action|actions"))), " ".join(re.findall(r"Resource\s*=\s*(.+)", s)))
        for s in _iam_statements(policy)
    }
    scheduler_arn = (
        "arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/github-team-expiry-*"
    )
    queue_arn = "arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-team-grant"

    assert granted == {
        (("dynamodb:DescribeTable", "dynamodb:Scan"), "[aws_dynamodb_table.kill_switches.arn]"),
        (("dynamodb:GetItem",), "[aws_dynamodb_table.github_authority.arn]"),
        (
            ("dynamodb:ConditionCheckItem", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"),
            "[aws_dynamodb_table.github_team_entitlements.arn]",
        ),
        (("dynamodb:PutItem",), "[aws_dynamodb_table.github_authority_audit.arn]"),
        (("kms:Verify",), "[aws_kms_key.github_authorization.arn]"),
        (("sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ReceiveMessage"), f'["{queue_arn}"]'),
        (("scheduler:CreateSchedule", "scheduler:GetSchedule"), f'["{scheduler_arn}"]'),
        (("iam:PassRole",), "[aws_iam_role.github_team_expiry_scheduler.arn]"),
        (("lambda:InvokeFunction",), '["${aws_lambda_function.slack_boundary.arn}:live"]'),
    }
    assert '"iam:PassedToService" = "scheduler.amazonaws.com"' in policy
    queue = _block(_github_jit_tf(), "aws_sqs_queue", "github_team_grant")
    assert 'name                       = "cloud-access-bot-github-team-grant"' in queue
    assert _roles_holding("iam:PassRole", on_resource="aws_iam_role.github_team_expiry_scheduler.arn") == {
        "github_team_grant_worker_exec"
    }


def test_the_team_expiry_scheduler_may_only_enqueue_on_the_team_revoke_queue():
    role = _no_comments(_block(_github_jit_tf(), "aws_iam_role", "github_team_expiry_scheduler"))
    assert 'Principal = { Service = "scheduler.amazonaws.com" }' in role

    policy = _no_comments(_block(_github_jit_tf(), "aws_iam_role_policy", "github_team_expiry_scheduler_send"))
    [statement] = _iam_statements(policy)
    assert _values(statement, "Action|actions") == ["sqs:SendMessage"]
    assert _values(statement, "Resource|resources") == [
        "arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-team-revoke"
    ]
    queue = _block(_github_jit_tf(), "aws_sqs_queue", "github_team_revoke")
    assert 'name                       = "cloud-access-bot-github-team-revoke"' in queue


def test_the_team_grant_worker_is_shaped_and_gated_as_designed():
    text = _no_comments(_github_jit_tf())
    function = _block(text, "aws_lambda_function", "github_team_grant_worker")
    for line in (
        r"timeout\s*=\s*100",
        r"memory_size\s*=\s*512",
        r"reserved_concurrent_executions\s*=\s*2",
        r'command\s*=\s*\["src\.app_github_team_grant\.lambda_handler"\]',
        r"ignore_changes\s*=\s*\[tags, tags_all\]",
    ):
        assert re.search(line, function), line
    mapping = _block(text, "aws_lambda_event_source_mapping", "github_team_grant_worker")
    assert "aws_sqs_queue.github_team_grant[0].arn" in mapping
    assert "aws_lambda_function.github_team_grant_worker[0].arn" in mapping
    assert re.search(r"batch_size\s*=\s*1\b", mapping)
    assert 'function_response_types = ["ReportBatchItemFailures"]' in mapping
    for kind, name in (
        ("aws_lambda_function", "github_team_grant_worker"),
        ("aws_lambda_event_source_mapping", "github_team_grant_worker"),
        ("aws_cloudwatch_log_group", "github_team_grant_worker"),
        ("aws_cloudwatch_metric_alarm", "github_team_grant_worker_errors"),
    ):
        assert _WORKERS_AND_GRANT in _block(text, kind, name), name


@pytest.mark.parametrize(
    ("name", "token"),
    [
        ("github_team_grant_invitation", "github_jit.team_grant.invitation_detected"),
        ("github_team_grant_unclear", "github_jit.team_grant.unclear"),
    ],
)
def test_each_team_grant_alert_token_has_an_alarm(name, token):
    text = _no_comments(_github_jit_tf())
    filter_block = _block(text, "aws_cloudwatch_log_metric_filter", name)
    alarm = _block(text, "aws_cloudwatch_metric_alarm", name)

    assert re.search(r'pattern\s*=\s*"\\"(.+)\\""', filter_block).group(1) == token
    assert "aws_cloudwatch_log_group.github_team_grant_worker[0].name" in filter_block
    source = (TERRAFORM_DIR.parents[1] / "src/github_jit/team_grant.py").read_text()
    assert re.search(rf'logger\.error\(\s*"{re.escape(token)} ', source), "a filtered log line was renamed"
    reference = f"aws_cloudwatch_log_metric_filter.{name}[0].metric_transformation[0]"
    assert f"{reference}.name" in alarm and f"{reference}.namespace" in alarm
    assert "aws_sns_topic.ops_email.arn" in alarm
    assert _WORKERS_AND_GRANT in filter_block and _WORKERS_AND_GRANT in alarm


def test_a_team_add_that_cannot_work_raises_an_alarm():
    """The handler deletes a failed add, so ``Errors`` never counts it. The terms
    are tied to the log lines in ``tests/github_jit/test_app_github_team_grant.py``."""
    text = _no_comments(_github_jit_tf())
    filter_block = _block(text, "aws_cloudwatch_log_metric_filter", "github_team_grant_add_failed")
    alarm = _block(text, "aws_cloudwatch_metric_alarm", "github_team_grant_add_failed")

    reference = "aws_cloudwatch_log_metric_filter.github_team_grant_add_failed[0].metric_transformation[0]"
    for body, line in (
        (filter_block, rf"count\s*=\s*{re.escape(_WORKERS_AND_GRANT)}"),
        (filter_block, r"log_group_name\s*=\s*aws_cloudwatch_log_group\.github_team_grant_worker\[0\]\.name"),
        (filter_block, r'value\s*=\s*"1"'),
        (filter_block, r"default_value\s*=\s*0\b"),
        (alarm, rf"count\s*=\s*{re.escape(_WORKERS_AND_GRANT)}"),
        (alarm, rf"metric_name\s*=\s*{re.escape(reference)}\.name"),
        (alarm, rf"namespace\s*=\s*{re.escape(reference)}\.namespace"),
        (alarm, r'comparison_operator\s*=\s*"GreaterThanThreshold"'),
        (alarm, r"evaluation_periods\s*=\s*1\b"),
        (alarm, r"threshold\s*=\s*0\b"),
        (alarm, r"period\s*=\s*300\b"),
        (alarm, r'statistic\s*=\s*"Sum"'),
        (alarm, r'treat_missing_data\s*=\s*"notBreaching"'),
        (alarm, r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]"),
    ):
        assert re.search(line, body), line


# ---------------------------------------------------------------------------
# The team revoke worker
# ---------------------------------------------------------------------------

_TEAM_REVOKE_HANDLER = "app_github_team_revoke.py"
_TEAM_REVOKE_ENVIRONMENT = {
    "GITHUB_TEAM_ORGANIZATION_ID",
    "GITHUB_BLOCKED_TEAM_IDS",
    "GITHUB_BLOCKED_TEAM_NAME_RULES",
    "KILL_SWITCHES_TABLE",
    "GITHUB_TEAM_ENTITLEMENTS_TABLE",
    "GITHUB_TEAM_REVOKE_BROKER_FUNCTION_NAME",
    "SLACK_GATEWAY_FUNCTION_NAME",
}


def test_the_team_revoke_worker_environment_is_exactly_what_it_reads():
    from tests.terraform._hcl import env_names

    required = _env_vars_the_sync_handler_reads(_TEAM_REVOKE_HANDLER)

    assert "GITHUB_TEAM_ENTITLEMENTS_TABLE" in required, "the get_table_name derivation has gone blind"
    assert "SLACK_GATEWAY_FUNCTION_NAME" in required, "the walk no longer reaches the follow-up nudge"
    assert not required - RUNTIME_PROVIDED_ENV - _TEAM_REVOKE_ENVIRONMENT
    assert env_names(_github_jit_tf(), "github_team_revoke_worker") == _TEAM_REVOKE_ENVIRONMENT


def test_the_team_revoke_worker_holds_exactly_what_its_code_calls():
    """No PutItem: a removal only updates rows that exist."""
    policy = _no_comments(_block(_github_jit_tf(), "aws_iam_role_policy", "github_team_revoke_worker_exec"))
    granted = {
        (tuple(sorted(_values(s, "Action|actions"))), " ".join(re.findall(r"Resource\s*=\s*(.+)", s)))
        for s in _iam_statements(policy)
    }
    queue_arn = "arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-team-revoke"

    assert granted == {
        (("dynamodb:DescribeTable", "dynamodb:Scan"), "[aws_dynamodb_table.kill_switches.arn]"),
        (("dynamodb:GetItem", "dynamodb:UpdateItem"), "[aws_dynamodb_table.github_team_entitlements.arn]"),
        (("sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ReceiveMessage"), f'["{queue_arn}"]'),
        (("lambda:InvokeFunction",), '["${aws_lambda_function.slack_boundary.arn}:live"]'),
    }


def test_the_team_revoke_worker_is_shaped_and_gated_as_designed():
    text = _no_comments(_github_jit_tf())
    function = _block(text, "aws_lambda_function", "github_team_revoke_worker")
    for line in (
        r'function_name\s*=\s*"\$\{var\.project_name\}-github-team-revoke-worker"',
        r"role\s*=\s*aws_iam_role\.github_team_revoke_worker_exec\.arn",
        r"timeout\s*=\s*60\b",
        r"memory_size\s*=\s*512\b",
        r"reserved_concurrent_executions\s*=\s*2\b",
        r'command\s*=\s*\["src\.app_github_team_revoke\.lambda_handler"\]',
        r"ignore_changes\s*=\s*\[tags, tags_all\]",
    ):
        assert re.search(line, function), line
    mapping = _block(text, "aws_lambda_event_source_mapping", "github_team_revoke_worker")
    assert "aws_sqs_queue.github_team_revoke[0].arn" in mapping
    assert "aws_lambda_function.github_team_revoke_worker[0].arn" in mapping
    assert re.search(r"batch_size\s*=\s*1\b", mapping)
    assert 'function_response_types = ["ReportBatchItemFailures"]' in mapping
    for kind, name in (
        ("aws_lambda_function", "github_team_revoke_worker"),
        ("aws_lambda_event_source_mapping", "github_team_revoke_worker"),
        ("aws_cloudwatch_log_group", "github_team_revoke_worker"),
        ("aws_cloudwatch_metric_alarm", "github_team_revoke_worker_errors"),
        ("aws_cloudwatch_log_metric_filter", "github_team_revoke_cleanup"),
        ("aws_cloudwatch_metric_alarm", "github_team_revoke_cleanup"),
    ):
        body = _block(text, kind, name)
        assert re.search(rf"count\s*=\s*{re.escape(_WORKERS)}", body), name
        assert "flag_github_jit_grant_enabled" not in body, name


def test_the_team_revoke_cleanup_alert_has_an_alarm():
    text = _no_comments(_github_jit_tf())
    filter_block = _block(text, "aws_cloudwatch_log_metric_filter", "github_team_revoke_cleanup")
    alarm = _block(text, "aws_cloudwatch_metric_alarm", "github_team_revoke_cleanup")
    token = "github_jit.team_revoke.cleanup_alert"

    assert re.search(r'pattern\s*=\s*"\\"(.+)\\""', filter_block).group(1) == token
    source = (TERRAFORM_DIR.parents[1] / "src/github_jit/team_revoke.py").read_text()
    assert re.search(rf'logger\.error\(\s*"{re.escape(token)} ', source), "a filtered log line was renamed"
    reference = "aws_cloudwatch_log_metric_filter.github_team_revoke_cleanup[0].metric_transformation[0]"
    for body, line in (
        (filter_block, r"log_group_name\s*=\s*aws_cloudwatch_log_group\.github_team_revoke_worker\[0\]\.name"),
        (filter_block, r'value\s*=\s*"1"'),
        (filter_block, r"default_value\s*=\s*0\b"),
        (alarm, rf"metric_name\s*=\s*{re.escape(reference)}\.name"),
        (alarm, rf"namespace\s*=\s*{re.escape(reference)}\.namespace"),
        (alarm, r'comparison_operator\s*=\s*"GreaterThanThreshold"'),
        (alarm, r"evaluation_periods\s*=\s*1\b"),
        (alarm, r"threshold\s*=\s*0\b"),
        (alarm, r"period\s*=\s*900\b"),
        (alarm, r'statistic\s*=\s*"Sum"'),
        (alarm, r'treat_missing_data\s*=\s*"notBreaching"'),
        (alarm, r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]"),
    ):
        assert re.search(line, body), line


def _seconds(function: str) -> int:
    body = _no_comments(_block(_github_jit_tf(), "aws_lambda_function", function))
    return int(re.search(r"(?m)^\s*timeout\s*=\s*(\d+)", body).group(1))


def test_the_lease_outlives_the_worker():
    """A second delivery may act on a grant once its lease has run out."""
    from src.github_jit import team_entitlement_store as store

    assert store._REMOVING_DUE.total_seconds() == 300
    assert _seconds("github_team_revoke_worker") < store._REMOVING_DUE.total_seconds()
    assert _seconds("github_team_grant_worker") < store._ADDING_DUE.total_seconds()


@pytest.mark.parametrize("lane", ["grant", "revoke"])
def test_team_queue_visibility_covers_the_worker(lane):
    queue = _no_comments(_block(_github_jit_tf(), "aws_sqs_queue", f"github_team_{lane}"))
    visibility = int(re.search(r"visibility_timeout_seconds\s*=\s*(\d+)", queue).group(1))

    assert visibility >= 6 * _seconds(f"github_team_{lane}_worker")


@pytest.mark.parametrize("lane", ["grant", "revoke"])
def test_a_team_queue_never_drives_more_than_the_worker_reserves(lane):
    """A throttled delivery uses up a receive and waits out the visibility."""
    text = _no_comments(_github_jit_tf())
    worker = f"github_team_{lane}_worker"
    function = _block(text, "aws_lambda_function", worker)
    mapping = _block(text, "aws_lambda_event_source_mapping", worker)

    [reserved] = re.findall(r"reserved_concurrent_executions\s*=\s*(\d+)", function)
    assert re.findall(r"scaling_config\s*\{\s*maximum_concurrency\s*=\s*(\d+)\s*\}", mapping) == [reserved]
