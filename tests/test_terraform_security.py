import re
from pathlib import Path

TERRAFORM_DIR = Path(__file__).parents[1] / "infrastructure" / "terraform"


def test_terraform_does_not_read_ssm_secret_values_into_state():
    ssm_tf = (TERRAFORM_DIR / "ssm.tf").read_text()

    assert 'data "aws_ssm_parameter"' not in ssm_tf


def test_provider_assumption_lives_only_on_the_worker_roles():
    """2026-09-01 minimal public-exposure reduction (spec §4-5, Task 6, the
    one-way gate): successor to test_assume_org_role_policy_is_scoped_and_guarded.
    aws_iam_role_policy.assume_org_role and .api_assume_org_role are DELETED --
    provider assumption now lives ONLY on the two private worker roles'
    guarded policies in grant_worker.tf. See
    tests/terraform/test_public_role_exposure_invariants.py::
    test_no_public_role_can_assume_any_provider_role for the stronger,
    absence-focused assertion this one complements.
    """
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    assert 'resource "aws_iam_role_policy" "assume_org_role"' not in iam_tf
    assert 'resource "aws_iam_role_policy" "api_assume_org_role"' not in iam_tf

    grant_worker_tf = (TERRAFORM_DIR / "grant_worker.tf").read_text()

    for policy_name, role_attr in (
        ("grant_worker_assume_org_role", "aws_iam_role.grant_worker_exec.id"),
        ("revoke_assume_org_role", "aws_iam_role.revoke_exec.id"),
    ):
        block = grant_worker_tf.split(f'resource "aws_iam_role_policy" "{policy_name}"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]
        # Guarded so an empty var doesn't create a broken/wildcard statement.
        assert 'count = var.aws_org_role_arn != "" ? 1 : 0' in block, policy_name
        assert f"role = {role_attr}" in block or f"role  = {role_attr}" in block, policy_name
        assert 'Action   = "sts:AssumeRole"' in block, policy_name
        assert "Resource = var.aws_org_role_arn" in block, policy_name
        assume_role_statement = block.split("Statement = [{", maxsplit=1)[1]
        assert 'Resource = "*"' not in assume_role_statement, policy_name


def test_lambda_exec_policy_grants_access_to_aws_users_table():
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    lambda_exec_policy = iam_tf.split('resource "aws_iam_role_policy" "lambda_exec_policy"', maxsplit=1)[1].split(
        'resource "aws_iam_role" "scheduler_role"', maxsplit=1
    )[0]

    assert "aws_dynamodb_table.aws_users.arn" in lambda_exec_policy


def test_lambda_exec_policy_forward_provisions_tombstone_putitem_on_both_tables():
    """Review follow-up 2 (Task 14 addendum), widened in the Task 16 review
    round. lambda_exec (shared by main and revoke) needs PutItem on BOTH
    tombstone tables, for two independent forward-provisioned reasons:

    1. TOKEN-FAMILY: Task 18 has not shipped yet, but process_scim_deprovision
       (the SCIM de-provision sweep) runs under lambda_exec today, and Task 18
       will make that sweep tombstone a departed employee's TOKEN FAMILY --
       their ability to mint future agent tokens at all -- the moment it
       lands. This grant must already exist so that first de-provision after
       Task 18 ships doesn't AccessDeny silently: a departed employee's
       connector must not re-vend.

    2. GRANT: core.grants.revoke's agent_session branch (Task 16) tombstones
       the individual grant after a successful revoke, and
       src/services/scim_deprovision.py calls that same revoke() from inside
       the revoke Lambda -- i.e. under lambda_exec. list_active_grants()
       excludes agent_session rows today so the sweep doesn't reach that
       branch in practice yet, but the grant must be forward-provisioned now
       for the same silent-AccessDeny reason as (1).

    Union over every statement naming either tombstone ARN (not a single
    statement lookup), matching the pattern api_policy's own tombstone test
    uses below: the actions actually available to lambda_exec against these
    two tables is the union of every statement that mentions them, and that
    union must equal exactly {"dynamodb:PutItem"} -- lambda_exec must never
    gain the ability to un-tombstone anything, same deny-only authority
    api_policy is held to.
    """
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    lambda_exec_policy = iam_tf.split('resource "aws_iam_role_policy" "lambda_exec_policy"', maxsplit=1)[1].split(
        'resource "aws_iam_role" "scheduler_role"', maxsplit=1
    )[0]

    tombstone_arns = (
        "aws_dynamodb_table.grant_tombstones.arn",
        "aws_dynamodb_table.token_family_tombstones.arn",
    )

    actions = set()
    for chunk in lambda_exec_policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if any(arn in statement for arn in tombstone_arns):
            actions.update(re.findall(r'"(dynamodb:\w+)"', statement))

    assert actions, "lambda_exec_policy must grant something on the tombstone tables"
    assert actions == {"dynamodb:PutItem"}, (
        "lambda_exec's forward-provisioned grant on the tombstone tables must be "
        f"exactly dynamodb:PutItem, got: {sorted(actions)}"
    )
    for arn in tombstone_arns:
        assert arn in lambda_exec_policy, f"lambda_exec_policy must grant PutItem on {arn}"


def _api_policy_block() -> str:
    """The api_policy resource body PLUS everything appended after it in
    iam.tf -- the split runs to the next `aws_iam_role` (not
    `aws_iam_role_policy`) resource, and none exists after api_policy today.

    Since the rollout split, that appended tail includes
    aws_iam_role_policy.api_worker_invoke (the agent_vend/grant_worker invoke
    grants staged out of api_policy so §2's seam-enabling apply can land them
    without also landing §4's one-way gate -- see
    tests/terraform/test_public_role_exposure_invariants.py). This span is
    therefore best read as "everything api_role is granted in iam.tf," which
    is what the tests using it actually mean; the marker is kept for the day
    something else is appended after api_worker_invoke."""
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    return iam_tf.split('resource "aws_iam_role_policy" "api_policy"', maxsplit=1)[1].split(
        'resource "aws_iam_role" ', maxsplit=1
    )[0]


def _statements_granting(policy: str, action: str) -> list[str]:
    """Every `{ ... }` statement in `policy` whose Action list contains `action`.

    Split on the statement opener rather than scanning for the action and
    reading forward, so a statement is judged by its OWN Resource list and
    never by the next statement's.
    """
    matches = []
    for chunk in policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if f'"{action}"' in statement:
            matches.append(statement)
    return matches


def test_api_role_is_separate_from_the_bot_execution_role():
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()

    assert 'resource "aws_iam_role" "api_role"' in iam_tf
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()
    assert "aws_iam_role.api_role.arn" in api_tf
    # lambda_exec holds PutItem/UpdateItem/DeleteItem on the request table.
    assert "aws_iam_role.lambda_exec.arn" not in api_tf


# PHASE 4 SUPERSEDES THE READ-ONLY GUARDS BELOW.
#
# Through phase 3a the API was a reader and these tests asserted it could not
# write at all. Phase 4 deliberately made it a write surface (POST /v1/requests
# plus admin approve/deny/revoke), so "no writes" is no longer the invariant to
# defend. The rules were not deleted -- each is replaced by a successor that
# pins the NEW boundary at least as tightly: writes are enumerated per-table,
# and everything outside that enumeration is still forbidden. Widening the
# policy further must fail here.


def test_api_policy_writes_are_enumerated_and_nothing_more():
    """Phase 4 grants writes, but only the ones a traced code path needs.

    Successor to the phase-3a "cannot mutate anything" rule. DeleteItem and
    BatchWriteItem remain forbidden outright: revocation clears attributes
    with an UpdateItem REMOVE (never a row delete), and the only
    Scan/BatchWrite over the Slack cache is dynamo.sync_users(), which runs in
    the revoke Lambda under lambda_exec -- not here.

    Phase 5 (scoped API keys) is the first legitimate exception to the
    blanket Scan ban: list_api_keys() scans the api_keys table (expected to
    stay small -- tens of rows), and that Scan grant is confined by
    test_api_policy_scan_is_confined_to_api_keys_and_the_scim_directory
    below, which is the enumerated-scope successor this docstring's own
    pattern calls for. Scan on every OTHER table remains forbidden here.

    PHASE 6 widens both rules, following that same pattern:

    - DeleteItem stops being a blanket ban and becomes a scoped allowlist of
      {scim_users, scim_groups}. The reasoning above still holds everywhere
      else -- request revocation REMOVEs attributes via UpdateItem and never
      deletes a row -- but SCIM DELETE /Users/{id} and /Groups/{id} really do
      remove a directory row (src/api/scim/store.py delete_user/delete_group).
      An outright ban could only have been kept by pretending the IdP does not
      delete users.
    - Scan gains scim_users and scim_groups: the SCIM list routes page over the
      whole directory (scan_scim_user_items/scan_scim_group_items), which no
      index can turn into a keyed Query.

    BatchWriteItem stays banned outright, unchanged: nothing in the API bulk-
    writes, and sync_users() still belongs to the revoke Lambda alone.

    TASK 15 widens the DeleteItem allowlist to include role_policies, and the
    Scan allowlist to include role_policies and scim_tokens -- the widening
    this file's own docstrings already named as Task 15's ("Task 15's admin
    policy routes will need PutItem/DeleteItem on role_policies; that is a
    deliberate widening of this set, not an oversight to be patched around").
    ``src/api/routers/policies.py`` (since replaced by
    ``src/api/routers/rules.py``, the single ordered-ruleset CRUD surface)
    originally routed DELETE /v1/policies/{policy_id} and GET /v1/policies
    over this table;
    src/api/routers/scim_admin.py routes GET /v1/scim-tokens ->
    list_scim_tokens (a scan). Both remain SET-EQUALITIES, never relaxed into
    denylists or substring checks -- the same discipline task 14b applied.

    scim_tokens deliberately does NOT join the DeleteItem set: revoking a SCIM
    token flips a `revoked` flag via UpdateItem rather than removing the row,
    so a credential's existence and its revocation both stay auditable.

    2026-08-13 (MCP OAuth) widens the Scan allowlist to include oauth_clients,
    oauth_flows and oauth_tokens -- the two revoke-sweep paths (kill every
    token for a session_id on refresh rotation, kill every token for an email
    on SCIM de-provision) are Scans by design, per dynamodb.tf's comment on why
    no GSI backs either. DeleteItem stays untouched: these three tables have no
    DeleteItem grant at all (TTL does the GC).

    Approval workflows (2026-08-16) widens both allowlists to include
    workflows: DELETE /v1/workflows/{workflow_id} -> core.workflows.delete_workflow
    (DeleteItem) and GET /v1/workflows -> list_workflows, also reached by the
    /order route's read-before-rewrite (Scan). The table is tens of rows with
    no GSI, so the Scan is bounded by construction (see dynamodb.tf).
    """
    api_policy = _api_policy_block()

    assert "dynamodb:BatchWriteItem" not in api_policy, "API policy must not grant dynamodb:BatchWriteItem"

    # Set-equality over the UNION of every DeleteItem statement, not a
    # per-statement check: a per-statement rule passes vacuously when the grant
    # is deleted, and a denylist would miss a table added to dynamodb.tf later.
    delete_targets = set()
    for statement in _statements_granting(api_policy, "dynamodb:DeleteItem"):
        # The request table is reachable for DeleteItem only under the slot-key
        # condition (test_the_api_role_may_delete_only_confirmation_slot_rows).
        if '"dynamodb:LeadingKeys" = ["agent-slot#*"]' in statement:
            continue
        delete_targets.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))
    # BLOCKER 1 (WRITE SIDE): role_policies removed. The ruleset's authoring
    # moved to the trusted boundary, and the boundary's own grant is PutItem
    # ONLY -- the projection overwrites one fixed row and never deletes, which
    # tests/terraform/test_trusted_authority_terraform.py pins separately. So
    # after this change NO role in the tree may delete the ruleset document
    # the AWS path fail-closes on.
    # BLOCKER 1 (WRITE SIDE), SECOND SLICE: ``workflows`` left this policy too.
    # Its DeleteItem now lives in aws_iam_role_policy.api_legacy_admin_writes
    # (admin_write_cutover.tf), which exists only while
    # var.admin_write_cutover_stage < 2 -- so the grant is STAGED rather than
    # gone, and test_the_legacy_admin_write_grants_are_stage_gated below pins
    # both its contents and the stage expression. Asserting the set here
    # WITHOUT workflows is what makes the move visible: if someone re-adds the
    # write to api_policy, this equality fails rather than silently tolerating
    # two writers.
    assert delete_targets == {"scim_users", "scim_groups"}, (
        "dynamodb:DeleteItem is permitted on the two SCIM directory tables and "
        "nowhere else in api_policy. role_policies left when ruleset authoring "
        "moved to the trusted boundary; workflows left when its authoring did, "
        f"into the stage-gated api_legacy_admin_writes, got: {sorted(delete_targets)}"
    )

    scan_targets = set()
    for statement in _statements_granting(api_policy, "dynamodb:Scan"):
        scan_targets.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))
    assert scan_targets == {
        "api_keys",
        "scim_users",
        "scim_groups",
        "role_policies",
        "scim_tokens",
        # GITHUB JIT TASK 7: oauth_clients/oauth_flows/oauth_tokens are GONE
        # from this role. Writing the token table means writing a session
        # row naming anyone; the grant moved to the trusted boundary.
        "workflows",
        # PLAN 4 TASK 3 -- the deliberate widening this docstring's pattern
        # calls for, and the ONE entry here that is not an API feature.
        # src/core/kill_switches.py Scans the whole table (no key is known
        # ahead of a read; the operator writes a row to kill a flag), at most
        # once per 30s per warm sandbox. EVERY exec role backing a function
        # that carries KILL_SWITCHES_TABLE holds the same grant -- without it
        # the read is AccessDenied, which the cache fail-softs to "not
        # killed": an un-killable function that looks healthy. The grant is
        # its own statement of exactly {Scan, DescribeTable} on this table
        # alone, which tests/terraform/test_flag_contracts.py pins per role;
        # the WRITE allowlist below is deliberately NOT widened, because a
        # subtract-only operational store the API could write is not
        # subtract-only.
        "kill_switches",
    }, (
        "dynamodb:Scan must be granted only on api_keys, the two SCIM "
        "directory tables, role_policies (GET /v1/policies), scim_tokens "
        "(GET /v1/scim-tokens), the three MCP OAuth tables (revoke-sweep "
        "paths), and workflows (GET /v1/workflows, and the /order route's "
        f"read-before-rewrite), got: {sorted(scan_targets)}"
    )


def test_api_policy_scan_is_confined_to_api_keys_and_the_scim_directory():
    """The tables api_policy may Scan, and no other.

    Phase 5 established api_keys as the single exception: list_api_keys()
    (src/core/api_keys.py -> src/services/dynamo.py) scans rather than queries
    by key. PHASE 6 adds the two SCIM directory tables, and only those: the
    SCIM list routes (GET /scim/v2/Users, /Groups) page over the entire
    directory via scan_scim_user_items/scan_scim_group_items, which is
    inherent to SCIM list semantics rather than a missing index.

    TASK 15 adds role_policies and scim_tokens -- the two exclusions the
    previous version of this docstring named as "grants a later task must widen
    deliberately, here and in iam.tf". Both routers now exist:
      - role_policies: GET /v1/policies (src/api/routers/policies.py, since
        replaced by src/api/routers/rules.py) originally scanned the table
        for its listing. The eligibility hot path is a single keyed GetItem
        by the ruleset document's reserved key
        (core.policies.load_ruleset_snapshot).
      - scim_tokens: GET /v1/scim-tokens and the has_active_token field of
        GET /v1/scim/health (src/api/routers/scim_admin.py) call
        list_scim_tokens, which scans. authenticate_scim_token -- the per-SCIM
        -request path -- is still a keyed GetItem by token_id.
    Both tables hold tens of rows at most, so neither scan is unbounded.

    Everything else still stays Scan-free by construction, and this stays a
    SET-EQUALITY: a denylist of known-safe tables would silently pass a Scan
    grant on a table added to dynamodb.tf later.

    Set-equality over the union of the Scan statements, like
    test_api_policy_write_targets_are_only_requests_audit_and_slack_cache and
    the docstring pattern this whole file argues for -- a denylist of
    known-safe tables would silently pass a Scan grant on a table added to
    dynamodb.tf later, the same blind spot a denylist always has.

    2026-08-13 (MCP OAuth) adds oauth_clients, oauth_flows and oauth_tokens:
    the revoke-all-for-session and revoke-all-for-email sweeps are Scans by
    design (see dynamodb.tf), never on the per-request hot path.
    """
    api_policy = _api_policy_block()

    scan_statements = _statements_granting(api_policy, "dynamodb:Scan")
    assert scan_statements, "api_policy must grant dynamodb:Scan for list_api_keys()"
    tables = set()
    for statement in scan_statements:
        tables.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))
    assert tables == {
        "api_keys",
        "scim_users",
        "scim_groups",
        "role_policies",
        "scim_tokens",
        # GITHUB JIT TASK 7: oauth_clients/oauth_flows/oauth_tokens are GONE
        # from this role. Writing the token table means writing a session
        # row naming anyone; the grant moved to the trusted boundary.
        "workflows",
        # PLAN 4 TASK 3 -- the deliberate widening this docstring's pattern
        # calls for, and the ONE entry here that is not an API feature.
        # src/core/kill_switches.py Scans the whole table (no key is known
        # ahead of a read; the operator writes a row to kill a flag), at most
        # once per 30s per warm sandbox. EVERY exec role backing a function
        # that carries KILL_SWITCHES_TABLE holds the same grant -- without it
        # the read is AccessDenied, which the cache fail-softs to "not
        # killed": an un-killable function that looks healthy. The grant is
        # its own statement of exactly {Scan, DescribeTable} on this table
        # alone, which tests/terraform/test_flag_contracts.py pins per role;
        # the WRITE allowlist below is deliberately NOT widened, because a
        # subtract-only operational store the API could write is not
        # subtract-only.
        "kill_switches",
    }, (
        "dynamodb:Scan must be granted on exactly "
        "{'api_keys', 'scim_users', 'scim_groups', 'role_policies', "
        "'scim_tokens', 'oauth_clients', 'oauth_flows', 'oauth_tokens'}, "
        f"got: {sorted(tables)}"
    )


def test_api_policy_write_targets_are_only_requests_audit_and_slack_cache():
    """Every table the API may write, and no other.

    Successor to "PutItem is scoped to the audit table only", and a TRUE
    ALLOWLIST: it extracts the set of tables actually named in the write
    statements and asserts set EQUALITY against the permitted set. A
    denylist of known-bad tables would silently pass a write grant on a table
    added to dynamodb.tf later (or anything future) -- the
    original rule it replaces was an allowlist, so its successor must be one
    too or the guard gets weaker.

    Accounts and Config are the load-bearing exclusions: approve READS both to
    validate the role policy, so a write grant there would let an API bug edit
    an account's available_roles or flip auto_approve.

    Phase 5 adds api_keys: src/core/api_keys.py mints, revokes, and touches
    scoped API keys via PutItem/UpdateItem on that table alone.

    Phase 6 adds scim_users and scim_groups, and ONLY those two. The IdP is the
    writer of record for the directory, so the SCIM routers create users and
    groups (PutItem), rename them, flip active, and maintain both sides of the
    membership index (UpdateItem) -- src/api/scim/store.py.

    TASK 15 adds role_policies and scim_tokens -- the deliberate widening the
    previous version of this docstring named ("Task 15's admin policy routes
    will need PutItem/DeleteItem on role_policies; that is a deliberate
    widening of this set"). Both are admin-authoring surfaces that now exist:
    src/api/routers/policies.py (since replaced by src/api/routers/rules.py,
    the single ordered-ruleset CRUD surface) originally wrote role_policies
    via PutItem, and src/api/routers/scim_admin.py writes scim_tokens
    (PutItem to mint, UpdateItem to flip `revoked`).

    Accounts and Config remain the load-bearing exclusions, unchanged: approve
    READS both to validate the role policy, so a write grant there would let an
    API bug edit an account's available_roles or flip auto_approve.

    role_policies is the one entry here that edits the rules constraining the
    API itself, so the iam.tf grant is deliberately narrower than this test
    can see: PutItem and DeleteItem only, no UpdateItem. The current writer
    (core.policies.save_ruleset via policy_store.put_ruleset_record) rewrites
    the whole validated ruleset document conditionally on its version, which
    is what keeps the scim_id check on every rule's principal.groups
    unbypassable -- a partial UpdateItem could append a displayName to a
    rule's groups without revalidating.

    This stays a TRUE ALLOWLIST (set equality); a denylist would silently pass
    a write grant on a table added to dynamodb.tf later.

    2026-08-13 (MCP OAuth) also adds oauth_clients, oauth_flows and
    oauth_tokens: PutItem for client registration/flow creation/token
    issuance, UpdateItem for flow single-use marking, token revocation and the
    rate bucket (src/api routes brokering the JumpCloud login -- spec section
    3). No DeleteItem grant on any of the three: TTL does the GC.

    Approval workflows (2026-08-16) adds workflows: PutItem via
    src/api/routers/workflows.py's put_workflow (POST, PUT, and each row of
    PUT /order), the validating writer -- same reasoning as role_policies
    above, no UpdateItem, since put_workflow rewrites a whole validated row
    and a partial UpdateItem could clear the last condition on a targeted
    rule, turning it into one that auto-approves every request in the
    organization.
    """
    api_policy = _api_policy_block()

    permitted = {
        "access_requests",
        "audit_log",
        "slack_users",
        # Legacy key writes are isolated in the stage-0 cutover policy.
        "scim_users",
        "scim_groups",
        # BLOCKER 1 (WRITE SIDE): role_policies is GONE from this set. The
        # ordered ruleset is the document the GitHub authority evaluates, and
        # authoring it moved to the trusted boundary
        # (src/security/admin_authoring.py), which writes the protected
        # document and then the public projection. This role keeps GetItem and
        # Scan -- the console still READS the ruleset here, and the
        # AWS/Tencent/Alicloud eligibility path reads the projection -- but it
        # can no longer write the rules that constrain it.
        #
        # BLOCKER 1 (WRITE SIDE), SECOND SLICE: workflows and config have now
        # left this set too, and for the same reason role_policies did -- both
        # documents are GitHub authorization inputs read from PROTECTED
        # storage, so an admin edit that landed only here returned 200 over a
        # change GitHub never saw.
        #
        # THEY ARE STAGED, NOT SIMPLY DELETED. Both grants live in
        # aws_iam_role_policy.api_legacy_admin_writes (admin_write_cutover.tf)
        # while var.admin_write_cutover_stage < 2, so an operator can grant the
        # boundary, deploy, verify, and only then revoke. Their contents and
        # the stage expression are pinned by
        # test_the_legacy_admin_write_grants_are_stage_gated below; dropping
        # them from THIS set is what makes a re-addition to api_policy fail.
        "scim_tokens",
        "grant_tombstones",
        "token_family_tombstones",
        # AWS sandbox lease lane (Plan 2, Task 1): the api creates leases and
        # records extension requests through src/core/sandbox/leases.py. One
        # standalone policy resource (aws_iam_role_policy.api_sandbox_leases)
        # whose exact actions, no Scan and no other role are pinned by
        # tests/terraform/test_sandbox_leases_iam_matrix.py.
        "sandbox_leases",
    }

    referenced = set()
    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem"):
        for statement in _statements_granting(api_policy, action):
            referenced.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))

    assert referenced == permitted, (
        "the API's write statements must name exactly these tables.\n"
        f"  unexpected write targets: {sorted(referenced - permitted)}\n"
        f"  missing write targets:    {sorted(permitted - referenced)}"
    )


def test_api_policy_tombstone_grant_is_putitem_and_getitem_only():
    """Phase 2 agent access (2026-08-25 spec 3.9): 'public-tier roles:
    dynamodb:PutItem only -- no UpdateItem, DeleteItem, BatchWriteItem, TTL
    administration, or table management'. The spec is explicit this is not
    negotiable: 'a replacement PutItem still leaves a row -> still denied', so
    the public api_policy must never gain the ability to un-tombstone
    anything. That WRITE-shape invariant is what "deny-only authority" means
    here -- it says nothing about reads, since no read can ever un-tombstone
    a row.

    dynamodb:GetItem is also required (Task 18 fix): mcp_agent_tools.
    get_agent_session_credentials calls tombstones.is_token_family_tombstoned
    before invoking the vending worker, and agent_grants._find_dedupe_
    candidate calls tombstones.is_grant_tombstoned while deciding whether to
    reuse an approved row -- both run on the API Lambda, so without this
    grant every vend call and every dedupe-hit request would AccessDenied.
    Still no Query/Scan/UpdateItem/DeleteItem/BatchWriteItem -- exactly
    {"dynamodb:PutItem", "dynamodb:GetItem"}, nothing more.

    Union over every statement naming either tombstone ARN, not a single
    statement lookup -- the earlier docstrings in this file establish why a
    per-statement check is the wrong shape (it passes vacuously if the grant
    moves to a second statement later): the actions actually available to the
    API against these two tables is the union of every statement that
    mentions them, and that union must equal exactly
    {"dynamodb:PutItem", "dynamodb:GetItem"}.
    """
    api_policy = _api_policy_block()

    tombstone_arns = (
        "aws_dynamodb_table.grant_tombstones.arn",
        "aws_dynamodb_table.token_family_tombstones.arn",
    )

    actions = set()
    for chunk in api_policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if any(arn in statement for arn in tombstone_arns):
            actions.update(re.findall(r'"(dynamodb:\w+)"', statement))

    assert actions, "api_policy must grant something on the tombstone tables"
    assert actions == {"dynamodb:PutItem", "dynamodb:GetItem"}, (
        "the public api_policy must be able to do exactly dynamodb:PutItem "
        "and dynamodb:GetItem on the tombstone tables and nothing else, got: "
        f"{sorted(actions)}"
    )


def test_api_policy_invoke_grant_reaches_agent_vend_and_nothing_wider():
    """Phase 2 agent access: the API's only reach into the private vending
    worker. ARN-scoped to agent_vend alone -- never a wildcard, and this
    statement must never also name main (the same discipline
    tests/test_terraform_scim.py's test_the_invoke_grant_never_reaches_the_bot_function
    already holds the revoke/self-invoke grant to)."""
    api_policy = _api_policy_block()

    statements = _statements_granting(api_policy, "lambda:InvokeFunction")
    assert statements, "api_policy must grant lambda:InvokeFunction"

    targets = set()
    for statement in statements:
        assert 'Resource = "*"' not in statement
        targets.update(re.findall(r"aws_lambda_function\.(\w+)\.arn", statement))

    assert "agent_vend" in targets, targets
    assert "main" not in targets, targets


def test_api_policy_agent_vend_invoke_grant_covers_the_qualified_call():
    """Review follow-up 3: the unqualified ARN alone would be an AccessDenied
    the moment Task 18's caller ever passes a Qualifier. This file's own
    comment on the revoke/self-invoke grant already documents the mechanism
    (Lambda authorizes Invoke by matching BOTH FunctionName and Qualifier), so
    the ':*' form is included defensively even though Task 18 doesn't exist
    yet -- the same lesson tests/test_terraform_scim.py's
    test_the_invoke_grant_covers_the_qualified_call pins for the revoke ARN."""
    api_policy = _api_policy_block()

    statements = _statements_granting(api_policy, "lambda:InvokeFunction")
    assert any('"${aws_lambda_function.agent_vend.arn}:*"' in statement for statement in statements), (
        "the agent_vend invoke grant must include the qualified "
        '"${aws_lambda_function.agent_vend.arn}:*" form, or a Qualifier-carrying '
        "invoke from Task 18's caller would be denied"
    )


def test_agent_vending_tables_have_no_ttl():
    """Spec 3.9's single load-bearing invariant: 'No DynamoDB TTL on tombstone
    tables (a TTL attribute on a replaced row would let expiry-based deletion
    resurrect access)'. A future 'add TTL for cost' edit is the realistic
    regression this guards against -- sliced to each table's own resource
    block so a ttl block added to some OTHER table in this file could never
    make this pass vacuously."""
    agent_vending_tf = (TERRAFORM_DIR / "agent_vending.tf").read_text()

    for table in ("grant_tombstones", "token_family_tombstones"):
        block = agent_vending_tf.split(f'resource "aws_dynamodb_table" "{table}"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]
        assert "ttl {" not in block, f"{table} must never carry a TTL block (spec 3.9)"


def test_agent_vend_exec_role_is_the_sole_assume_role_holder_for_cab_agent_vendor():
    """D5: 'private vending worker assumes per-account cab-agent-vendor. No
    PolicyArns'. Pins that agent_vend_exec is the only IAM entity in this repo
    trusted with that sts:AssumeRole, and that its grant is scoped to the role
    NAME (wildcarded only on account), never '*' outright."""
    agent_vending_tf = (TERRAFORM_DIR / "agent_vending.tf").read_text()

    assert "arn:aws:iam::*:role/cab-agent-vendor" in agent_vending_tf

    for other_tf in ("iam.tf", "lambda.tf"):
        content = (TERRAFORM_DIR / other_tf).read_text()
        assert "cab-agent-vendor" not in content, (
            f"{other_tf} must not reference cab-agent-vendor -- agent_vend_exec is the sole assume-role holder (D5)"
        )


def test_agent_vend_exec_cab_agent_vendor_statement_grants_exactly_the_sts_triple():
    """Review follow-up 1: spec 3.7's AssumeRole call also sets session tags
    (requester_ref, request_id, agent) and SourceIdentity (the SCIM-subject
    hash) -- both are separate IAM actions from sts:AssumeRole itself, and STS
    AccessDenies the whole call if either is attempted without its matching
    grant. Pinned as an exact set on the statement naming the
    cab-agent-vendor resource specifically (not the whole policy body), so a
    stray sts:* grant added elsewhere in this role could never make this pass
    vacuously, and so this statement's scope can never silently widen past
    the three actions spec 3.7 actually calls."""
    agent_vending_tf = (TERRAFORM_DIR / "agent_vending.tf").read_text()

    for chunk in agent_vending_tf.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if "arn:aws:iam::*:role/cab-agent-vendor" in statement:
            actions = set(re.findall(r'"(sts:\w+)"', statement))
            assert actions == {"sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"}, (
                "the cab-agent-vendor statement must grant exactly "
                "{sts:AssumeRole, sts:TagSession, sts:SetSourceIdentity} -- spec 3.7's "
                f"AssumeRole call sets session tags and SourceIdentity too, got: {sorted(actions)}"
            )
            break
    else:
        raise AssertionError("no statement in agent_vending.tf names the cab-agent-vendor resource")


def test_agent_vend_has_no_public_invoke_permission_and_no_wider_role_grants():
    """Nothing public may invoke agent_vend except api_role's identity-based
    grant (pinned above). No aws_lambda_permission resource-based policy
    exists for it, and neither lambda_exec_policy (the shared Slack
    bot/revoke role) nor scheduler_policy ever names its ARN."""
    agent_vending_tf = (TERRAFORM_DIR / "agent_vending.tf").read_text()
    assert 'resource "aws_lambda_permission"' not in agent_vending_tf

    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    lambda_exec_policy = iam_tf.split('resource "aws_iam_role_policy" "lambda_exec_policy"', maxsplit=1)[1].split(
        'resource "aws_iam_role" "scheduler_role"', maxsplit=1
    )[0]
    assert "agent_vend" not in lambda_exec_policy

    scheduler_policy = iam_tf.split('resource "aws_iam_role_policy" "scheduler_policy"', maxsplit=1)[1].split(
        'resource "aws_iam_role" "api_role"', maxsplit=1
    )[0]
    assert "agent_vend" not in scheduler_policy


def test_api_policy_grants_read_on_the_indexes_it_queries():
    """Index ARNs are separate resources from the table ARN: granting only the
    table makes every GSI Query an AccessDeniedException."""
    api_policy = _api_policy_block()

    assert '"${aws_dynamodb_table.access_requests.arn}/index/*"' in api_policy
    assert '"${aws_dynamodb_table.accounts.arn}/index/*"' in api_policy
    assert "aws_dynamodb_table.audit_log.arn" in api_policy
    assert "aws_dynamodb_table.accounts.arn" in api_policy
    assert "aws_dynamodb_table.config.arn" in api_policy


def test_api_policy_scheduler_and_passrole_are_narrowly_scoped():
    """Successor to "no scheduler, no PassRole".

    Phase 4 needs both -- approving a time-limited role arms the revocation
    timer and revoking tears it down -- so the rule becomes SCOPE rather than
    absence. Schedules are confined to this project's group and PassRole to the
    single scheduler role; a wildcard on either is the real danger, because
    PassRole on "*" is a privilege-escalation primitive.
    """
    api_policy = _api_policy_block()

    scheduler_statements = _statements_granting(api_policy, "scheduler:CreateSchedule")
    assert scheduler_statements, "api_policy must grant scheduler:CreateSchedule"
    for statement in scheduler_statements:
        assert "schedule/${var.project_name}/*" in statement
        assert 'Resource = "*"' not in statement

    passrole_statements = _statements_granting(api_policy, "iam:PassRole")
    assert passrole_statements, "create_schedule passes Target.RoleArn"
    for statement in passrole_statements:
        assert "aws_iam_role.scheduler_role.arn" in statement
        assert 'Resource = "*"' not in statement

    # PHASE 6 WIDENS THIS FROM A BAN TO A SCOPE, for the same reason phase 4
    # turned "no scheduler, no PassRole" above into one. The ban's premise --
    # "no API path invokes a function" -- stopped being true: the SCIM routers
    # call services/scim_deprovision.enqueue_scim_deprovision, which invokes the
    # REVOKE Lambda to run the de-provisioning sweep. Both call sites swallow
    # the failure by design (the SCIM response must never depend on the sweep),
    # so an AccessDenied here is SILENT: the IdP gets its 204 and the revocation
    # never runs. Absence was therefore not enforceable as a safety property.
    #
    # What is asserted instead is the property that actually matters: the grant
    # exists, it is ARN-scoped rather than a wildcard, and it never reaches the
    # Slack bot.
    #
    # DELIBERATELY NOT A SET-EQUALITY, and this is the one place in this file
    # where that is the right call. The API has TWO legitimate invoke targets,
    # not one: the revoke function, and ITSELF -- core.approvals calls
    # enqueue_grant_reconciliation (services/grant_reconciliation.py:49), which
    # invokes AWS_LAMBDA_FUNCTION_NAME, and the API approve path reaches it via
    # src/api/routers/admin_actions.py and src/api/mcp_tools.py. A {"revoke"}
    # allowlist would therefore be over-tight TODAY, and would turn the day
    # someone grants the missing self-invoke into exactly the shipped-test
    # deadlock that blocked task 14. The sibling guard
    # test_the_invoke_grant_never_reaches_the_bot_function in
    # tests/test_terraform_scim.py reasons this out at length; this matches it
    # rather than contradicting it from across the suite.
    #
    # The escalation risk here is not "how many functions" but "WHICH": an
    # invoke grant on main would let an API bug drive the Slack handler, and
    # that is pinned exactly.
    invoke_statements = _statements_granting(api_policy, "lambda:InvokeFunction")
    assert invoke_statements, (
        "api_policy must grant lambda:InvokeFunction on the revoke function; "
        "without it enqueue_scim_deprovision gets AccessDenied and SCIM "
        "offboarding silently never runs."
    )
    targets = set()
    for statement in invoke_statements:
        # ARN-scoped, never "*": a wildcard would let the API invoke any
        # function in the account, including the Slack bot.
        assert 'Resource = "*"' not in statement
        targets.update(re.findall(r"aws_lambda_function\.(\w+)\.arn", statement))
    assert "revoke" in targets, targets
    assert "main" not in targets, targets




def test_api_policy_ssm_access_is_scoped_or_absent():
    """2026-09-01 minimal public-exposure reduction (spec §4-5, Task 6, the
    one-way gate) turns this from a wildcard-tolerant guard into a
    wildcard-REJECTING one: the /cloud-access-bot/* wildcard is replaced by an
    explicit allowlist of app secrets only (Slack bot token, signing secret,
    JumpCloud broker client secret) -- provider secrets moved to the worker
    roles in grant_worker.tf.

    The wildcard check still applies to the SSM STATEMENT rather than to the
    whole policy. Whole-policy was sound only while no SSM grant existed; the
    policy has always carried a legitimate `Resource = "*"` on
    ecr:GetAuthorizationToken, which is the one action that cannot be scoped
    to a repository ARN. Checking the whole policy would therefore fail on
    that pre-existing statement and say nothing about SSM -- the real risk
    being a token grant widened back to /cloud-access-bot/*.
    """
    api_policy = _api_policy_block()

    # Comment lines stripped first: as of GITHUB JIT TASK 7 this role has NO
    # SSM grant at all (the JumpCloud broker secret moved to the boundary with
    # the OAuth flow), and the comment recording that removal names the
    # action. Matching raw text would see the comment, find no statement, and
    # fail -- reporting an absence as a parse error.
    statements_only = "\n".join(line for line in api_policy.splitlines() if not line.strip().startswith("#"))

    if "ssm:GetParameter" not in statements_only:
        return

    statements = _statements_granting(statements_only, "ssm:GetParameter")
    assert statements, "ssm:GetParameter present but not in a parseable statement"
    for statement in statements:
        assert "parameter/cloud-access-bot/*" not in statement
        assert "local.slack_ssm_parameter_arns" in statement or "jumpcloud_broker_client_secret" in statement
        assert 'Resource = "*"' not in statement


def test_local_dev_bypass_is_never_set_in_terraform():
    """The bypass is inert in Lambda by construction; it must also never be configured."""
    for tf_file in TERRAFORM_DIR.glob("*.tf"):
        assert "LOCAL_DEV_BYPASS" not in tf_file.read_text(), tf_file.name


def test_apigw_account_has_a_cloudwatch_role_for_rest_access_logging():
    """`aws apigateway get-account` returned cloudwatchRoleArn: null (verified
    2026-08-18), and the Prod stage's access_log_settings (below) fails its
    apply without one: "CloudWatch Logs role ARN must be set in account
    settings". This is an ACCOUNT-GLOBAL (per-region) setting, so it is pinned
    here rather than folded into the stage/method-settings test below.

    Slice-scoped to the aws_api_gateway_account resource's own body (not a
    file-wide substring check) so the cloudwatch_role_arn assertion is bound to
    THIS resource, matching the file's established slicing style (e.g.
    _alarm_block, _api_policy_block above).
    """
    api_tf = (TERRAFORM_DIR / "api_gateway.tf").read_text()

    assert 'resource "aws_iam_role" "apigateway_cloudwatch"' in api_tf
    role_block = api_tf.split('resource "aws_iam_role" "apigateway_cloudwatch"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]
    assert 'Principal = { Service = "apigateway.amazonaws.com" }' in role_block
    assert 'Action    = "sts:AssumeRole"' in role_block

    assert 'resource "aws_iam_role_policy_attachment" "apigateway_cloudwatch"' in api_tf
    attachment_block = api_tf.split('resource "aws_iam_role_policy_attachment" "apigateway_cloudwatch"', maxsplit=1)[
        1
    ].split("\nresource ", maxsplit=1)[0]
    assert "aws_iam_role.apigateway_cloudwatch.name" in attachment_block
    assert (
        'policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs"' in attachment_block
    )

    assert 'resource "aws_api_gateway_account" "main"' in api_tf
    account_block = api_tf.split('resource "aws_api_gateway_account" "main"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]
    assert "cloudwatch_role_arn = aws_iam_role.apigateway_cloudwatch.arn" in account_block
    assert "aws_iam_role_policy_attachment.apigateway_cloudwatch" in account_block.split("depends_on", maxsplit=1)[1]


def test_slack_rest_api_is_regional_for_waf_attachment():
    api_tf = (TERRAFORM_DIR / "api_gateway.tf").read_text()
    # WAFv2 associates only with REGIONAL REST API stages -- EDGE (the old
    # implicit default) cannot carry a web ACL.
    assert 'types = ["REGIONAL"]' in api_tf


def test_slack_ingress_common_rules_only_count_request_bodies():
    """Slack echoes the whole form, with a free-text reason, in the request body."""
    waf_tf = (TERRAFORM_DIR / "waf.tf").read_text()
    common = waf_tf.split('name     = "aws-common-rules"', maxsplit=1)[1].split("visibility_config {", maxsplit=1)[0]
    counted = re.findall(r'rule_action_override \{\s*name = "(\w+)"\s*action_to_use \{\s*count \{\}', common)
    assert sorted(counted) == [
        "CrossSiteScripting_BODY",
        "EC2MetaDataSSRF_BODY",
        "GenericLFI_BODY",
        "GenericRFI_BODY",
        "SizeRestrictions_BODY",
    ]
    # The group as a whole still blocks.
    assert re.search(r"override_action \{\s*none \{\}", common)


def test_slack_ingress_has_a_waf_with_rate_limit_and_managed_rules():
    waf_tf = (TERRAFORM_DIR / "waf.tf").read_text()
    assert 'resource "aws_wafv2_web_acl" "slack_ingress"' in waf_tf
    assert 'scope = "REGIONAL"' in waf_tf
    assert "rate_based_statement" in waf_tf
    assert 'aggregate_key_type = "IP"' in waf_tf
    assert "AWSManagedRulesAmazonIpReputationList" in waf_tf
    assert "AWSManagedRulesCommonRuleSet" in waf_tf
    assert 'resource "aws_wafv2_web_acl_association" "slack_prod"' in waf_tf
    assert "aws_api_gateway_stage.prod.arn" in waf_tf
    assert 'resource "aws_wafv2_web_acl_logging_configuration"' in waf_tf

    # Load-bearing values, not just presence: a posture regression (rate limit
    # loosened, priorities reordered, COUNT flipped silently) must fail here.
    # Word-boundary regex, not a bare substring: "2000" is a substring of
    # "20000", "1" of "10", etc, so a plain `in` check would pass right
    # through a tenfold-looser rate limit or a renumbered rule.
    #
    # Each rule is sliced from its own `name = "..."` marker (so `priority`
    # falls INSIDE the slice, not before it) to its own `visibility_config {`
    # marker -- ending at the NEXT rule's name would sweep in that next rule's
    # leading comment, and rule 3's comment text literally contains both
    # `count {}` and `none {}`, which would make an assert against the wrong
    # rule's slice pass vacuously. Binding priority to rule identity this way
    # means a reordering (e.g. swapping rule 2's and rule 3's priorities)
    # fails here instead of two file-wide `in` checks both still finding a
    # "priority = 2" and a "priority = 3" somewhere in the file.
    rate_limit_rule = waf_tf.split('name     = "per-ip-rate-limit"', maxsplit=1)[1].split(
        "visibility_config {", maxsplit=1
    )[0]
    assert re.search(r"priority = 1\b", rate_limit_rule)
    assert re.search(r"limit\s+=\s+2000\b", rate_limit_rule)

    ip_reputation_rule = waf_tf.split('name     = "aws-ip-reputation"', maxsplit=1)[1].split(
        "visibility_config {", maxsplit=1
    )[0]
    assert re.search(r"priority = 2\b", ip_reputation_rule)
    assert "override_action" in ip_reputation_rule
    assert "none {}" in ip_reputation_rule

    common_rules_rule = waf_tf.split('name     = "aws-common-rules"', maxsplit=1)[1].split(
        "visibility_config {", maxsplit=1
    )[0]
    assert re.search(r"priority = 3\b", common_rules_rule)
    # The group keeps its block actions; the named body overrides are pinned above.
    assert re.search(r"override_action \{\s*none \{\}", common_rules_rule)
    assert not re.search(r"override_action \{\s*count", common_rules_rule)

    # WAF logging REQUIRES the destination log group's NAME ATTRIBUTE to carry
    # this exact prefix -- AWS rejects the logging configuration with a
    # WAFInvalidParameterException otherwise. Sliced to the waf_slack log
    # group resource body (not a file-wide check): the explanatory comment
    # directly above that resource also contains the literal string
    # '"aws-waf-logs-"', so a file-wide substring check would pass even if
    # the actual `name = ...` assignment were renamed off the prefix.
    waf_log_group = waf_tf.split('resource "aws_cloudwatch_log_group" "waf_slack"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]
    assert re.search(r'name\s+=\s+"aws-waf-logs-', waf_log_group)


def test_every_lambda_reserves_concurrency_so_revoke_cannot_be_starved():
    """No reservations = one shared pool = a public-API flood can starve the
    revoke worker, so expired grants OUTLIVE their TTL (2026-08-17 audit F3).
    Set-equality on exact values so a silent removal or edit fails the build.

    Both grant_worker and revoke reserve ten slots for their own work,
    plus ten synchronous waits for the GCP lane and five for Azure.
    tests/terraform/test_capacity_budget.py checks the account-wide floor.
    """
    expected = {
        "lambda.tf": {"main": 50, "revoke": 25},
        "api_v1.tf": {"api": 60},
        "agent_vending.tf": {"agent_vend": 10},
        "grant_worker.tf": {"grant_worker": 25},
    }
    for filename, functions in expected.items():
        content = (TERRAFORM_DIR / filename).read_text()
        for label, value in functions.items():
            block = content.split(f'resource "aws_lambda_function" "{label}"', maxsplit=1)[1].split(
                "\nresource ", maxsplit=1
            )[0]
            assert f"reserved_concurrent_executions = {value}" in block, (label, value)


def test_slack_stage_is_throttled_and_access_logged():
    api_tf = (TERRAFORM_DIR / "api_gateway.tf").read_text()
    assert 'resource "aws_api_gateway_method_settings" "prod_all"' in api_tf
    assert "throttling_rate_limit" in api_tf
    assert "access_log_settings" in api_tf

    # Load-bearing throttle values, not just the setting names' presence.
    # Word-boundary regex: "50" is a substring of "500" and "100" of "1000",
    # so a plain `in` check would pass through a tenfold-looser throttle.
    assert re.search(r"throttling_rate_limit\s+=\s+50\b", api_tf)
    assert re.search(r"throttling_burst_limit\s+=\s+100\b", api_tf)


def test_http_api_routes_are_split_per_surface_with_throttles():
    """HTTP API v2 matches most-specific-first, so per-route throttling is only
    possible when the anonymous /oauth surface, the bulk /scim/v2 surface, and
    the unknown-path catch-all are distinct routes -- a lone catch-all cannot
    give them different throttles from the authenticated /v1 and /mcp surfaces.

    Each of the four new route resources is sliced from its own
    `resource "aws_apigatewayv2_route" "<name>"` marker to the next `resource`
    marker, so route_key and target are checked against the SAME block rather
    than anywhere-in-file (which would pass even if, say, the mcp route's
    target were accidentally left pointing at a different integration further
    down the file). The pre-existing catch-all route resource must be
    untouched by this split -- it still catches /.well-known/*, /docs 404s,
    and GET /mcp 405s.
    """
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()

    for route_key in (
        '"ANY /v1/{proxy+}"',
        '"POST /mcp"',
        '"ANY /oauth/{proxy+}"',
        '"ANY /scim/v2/{proxy+}"',
        '"ANY /{proxy+}"',  # catch-all must SURVIVE (discovery/docs paths)
    ):
        assert route_key in api_tf

    # The pre-existing catch-all route resource is untouched: still the same
    # resource name, same route_key, same shared-integration target.
    #
    # Equality checks below use a whitespace-tolerant regex (`route_key\s+=`,
    # `target\s+=`) rather than a literal aligned string: `terraform fmt`
    # re-aligns the `=` column to the widest key in a block, and adding this
    # split's new route resources changes nothing about THIS block's own
    # alignment, but a hardcoded single-space literal is still one stray fmt
    # pass away from an assertion failure with no signal about why.
    catchall_route = api_tf.split('resource "aws_apigatewayv2_route" "api_v1_proxy"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]
    assert re.search(r'route_key\s+=\s+"ANY /\{proxy\+\}"', catchall_route)
    assert re.search(r'target\s+=\s+"integrations/\$\{aws_apigatewayv2_integration\.api_v1\.id\}"', catchall_route)

    # Each new per-surface route resource is sliced to its own block, so its
    # route_key AND its target (the shared integration -- the whole point of
    # the split is stage-level throttles, not a new integration) are bound
    # together rather than found anywhere in the file. The route_key VALUES
    # (quoted strings) are fmt-invariant -- `terraform fmt` never touches
    # quoted content -- so they double as both membership checks and safe
    # split markers; only the `=` column spacing around them can move.
    per_surface_routes = {
        "api_v1_v1": r"ANY /v1/\{proxy\+\}",
        "api_v1_mcp": r"POST /mcp",
        "api_v1_oauth": r"ANY /oauth/\{proxy\+\}",
        "api_v1_scim": r"ANY /scim/v2/\{proxy\+\}",
    }
    for resource_name, route_key_pattern in per_surface_routes.items():
        marker = f'resource "aws_apigatewayv2_route" "{resource_name}"'
        assert marker in api_tf, resource_name
        route_block = api_tf.split(marker, maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
        assert re.search(rf'route_key\s+=\s+"{route_key_pattern}"', route_block), resource_name
        assert re.search(r'target\s+=\s+"integrations/\$\{aws_apigatewayv2_integration\.api_v1\.id\}"', route_block), (
            resource_name
        )

    # Bound to the stage resource's own block (not to EOF -- unbounded would
    # sweep in aws_lambda_permission.api_v1_invoke below it).
    stage = api_tf.split('resource "aws_apigatewayv2_stage" "api_v1_default"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]

    # The stage's default_route_settings (100/200) survives unchanged and now
    # implicitly governs /v1 and /mcp (no route_settings block of their own).
    # Sliced to its own block -- not a file-wide search -- since the claim is
    # specifically that THIS block is untouched, and "50"/"100" both also
    # appear as substrings of the oauth/scim/catch-all throttle numbers'
    # surrounding text in other forms elsewhere in the file.
    default_settings = stage.split("default_route_settings {", maxsplit=1)[1].split("}", maxsplit=1)[0]
    assert re.search(r"throttling_rate_limit\s+=\s+100\b", default_settings)
    assert re.search(r"throttling_burst_limit\s+=\s+200\b", default_settings)

    # Exactly 3 real route_settings blocks -- NOT `stage.count("route_settings")`,
    # which also matches inside "default_route_settings" (1 + 2 real blocks
    # would already satisfy a >= 3 threshold on that miscount). Anchored to
    # the block-opening line so it only counts actual route_settings {
    # resources, not the substring.
    assert len(re.findall(r"^\s*route_settings \{", stage, re.MULTILINE)) == 3
    assert re.search(r'route_key\s+=\s+"ANY /oauth/\{proxy\+\}"', stage)
    assert re.search(r'route_key\s+=\s+"ANY /\{proxy\+\}"', stage)

    # Bind each route_settings block's throttle NUMBERS to its own route_key,
    # not just "somewhere in the stage" -- otherwise a copy-paste that gave
    # /scim the catch-all's 2/4 (or vice versa) would still pass a file-wide
    # regex. Each block is sliced from its own route_key VALUE -- the bare
    # quoted string, e.g. '"ANY /oauth/{proxy+}"', never the aligned
    # `route_key              = ` prefix -- to the next `route_settings {` (or
    # the stage's closing brace via access_log_settings, which is the block
    # that follows the last route_settings entry) so the throttle lines
    # checked are the ones that actually belong to that route_key. The quoted
    # value is fmt-invariant: `terraform fmt` only ever moves the whitespace
    # BEFORE the `=`, never anything inside a string literal, so re-aligning
    # this block's keys (e.g. if a longer key were added later) cannot shift
    # the split point the way the previous aligned-string markers could.
    oauth_settings = stage.split('"ANY /oauth/{proxy+}"', maxsplit=1)[1].split("route_settings {", maxsplit=1)[0]
    assert re.search(r"throttling_burst_limit\s*=\s*10\b", oauth_settings)
    assert re.search(r"throttling_rate_limit\s*=\s*5\b", oauth_settings)

    scim_settings = stage.split('"ANY /scim/v2/{proxy+}"', maxsplit=1)[1].split("route_settings {", maxsplit=1)[0]
    assert re.search(r"throttling_burst_limit\s*=\s*50\b", scim_settings)
    assert re.search(r"throttling_rate_limit\s*=\s*25\b", scim_settings)

    # The catch-all's route_settings block is NOT positionally the last one in
    # the stage by coincidence of file order alone -- split on ITS OWN
    # route_key value (not on a fixed sibling marker like
    # `access_log_settings {`, which would silently become wrong if another
    # route_settings block were ever inserted after it) and only fall through
    # to the stage's next real boundary.
    catchall_settings = stage.split('"ANY /{proxy+}"', maxsplit=1)[1].split("access_log_settings {", maxsplit=1)[0]
    assert re.search(r"throttling_burst_limit\s*=\s*4\b", catchall_settings)
    assert re.search(r"throttling_rate_limit\s*=\s*2\b", catchall_settings)


def _alarm_block(alarms_tf: str, resource_label: str) -> str:
    """The body of resource "aws_cloudwatch_metric_alarm" "<resource_label>",
    sliced from its own marker to the next `\nresource ` -- never to EOF or to
    another alarm's marker, so a value pin binds to the alarm it names."""
    marker = f'resource "aws_cloudwatch_metric_alarm" "{resource_label}"'
    return alarms_tf.split(marker, maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]


def test_apigw_5xx_alarm_names_the_real_rest_api():
    """apigw_5xx alarmed on ApiName = var.project_name, but the REST API's
    actual `name` (api_gateway.tf) is "${var.project_name}-api" -- a bare
    project_name ApiName dimension matches no metric stream and the alarm
    silently never fires (2026-08-17 audit F8)."""
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    api_tf = (TERRAFORM_DIR / "api_gateway.tf").read_text()
    assert 'name        = "${var.project_name}-api"' in api_tf

    block = _alarm_block(alarms_tf, "apigw_5xx")
    assert 'ApiName = "${var.project_name}-api"' in block


def test_dynamodb_throttle_alarms_use_metrics_published_by_table_name():
    """ReadThrottleEvents and WriteThrottleEvents exist per TableName alone
    (ThrottledRequests also needs Operation). for_each over the tables whose
    throttling has a security consequence, summing the two with missing as zero."""
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    block = _alarm_block(alarms_tf, "dynamodb_throttles")

    assert "for_each" in block
    assert "TableName = each.value" in block

    # Set-equality over the for_each keys, not just "for_each is present":
    # the whole point of this alarm's rewrite is which tables are covered.
    # Bound to the for_each's own `{ ... }` map (up to the closing brace before
    # `alarm_name`) so a key added to some unrelated map elsewhere in the
    # block could never be swept in.
    for_each_map = block.split("for_each = {", maxsplit=1)[1].split("}", maxsplit=1)[0]
    keys = set(re.findall(r"^\s*(\w+)\s*=\s*aws_dynamodb_table\.\w+\.name", for_each_map, re.MULTILINE))
    assert keys == {
        "access_requests",
        "accounts",
        "config",
        "api_keys",
        "oauth_clients",
        "oauth_flows",
        "oauth_tokens",
    }, (
        "dynamodb_throttles for_each must cover exactly the grant ledger, "
        "config posture, credentials, and the three MCP OAuth tables "
        f"(anonymous endpoints write these) -- got {sorted(keys)}"
    )

    # metric_name/namespace/threshold are bound to THIS alarm's own block, not
    # anywhere in the file (waf_blocked_requests below also has a Sum
    # statistic and a numeric threshold, for instance).
    assert '{ reads = "ReadThrottleEvents", writes = "WriteThrottleEvents" }' in block
    assert re.search(r'expression\s+=\s+"SUM\(\[FILL\(reads, 0\), FILL\(writes, 0\)\]\)"', block)
    assert re.search(r'namespace\s+=\s+"AWS/DynamoDB"', block)
    assert re.search(r'treat_missing_data\s+=\s+"notBreaching"', block)
    assert "ThrottledRequests" not in block
    assert re.search(r"threshold\s+=\s+5\b", block)


def test_security_signal_alarms_exist():
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    for resource in (
        '"waf_blocked_requests"',
        '"api_v1_4xx"',
        '"apigw_rest_4xx"',
        '"revoke_throttles"',
        '"api_lambda_throttles"',
    ):
        assert f'resource "aws_cloudwatch_metric_alarm" {resource}' in alarms_tf


def test_waf_blocked_requests_alarm_is_scoped_to_the_slack_web_acl():
    """Binds metric_name/namespace/threshold/dimensions to THIS alarm's own
    block, and treat_missing_data so a WAF metric gap (e.g. right after
    apply, before any traffic) doesn't spuriously alarm."""
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    waf_tf = (TERRAFORM_DIR / "waf.tf").read_text()
    assert 'resource "aws_wafv2_web_acl" "slack_ingress"' in waf_tf

    block = _alarm_block(alarms_tf, "waf_blocked_requests")
    assert 'metric_name         = "BlockedRequests"' in block
    assert 'namespace           = "AWS/WAFV2"' in block
    assert re.search(r"threshold\s+=\s+100\b", block)
    assert 'treat_missing_data  = "notBreaching"' in block
    assert "WebACL = aws_wafv2_web_acl.slack_ingress.name" in block
    assert "Region = var.aws_region" in block
    # For an ACL-level BlockedRequests alarm, dropping Rule resolves NO metric
    # stream at all -- this is the same inert-alarm class this task exists to
    # eliminate, so it is pinned exactly like the other two dimensions.
    assert 'Rule   = "ALL"' in block


def test_api_v1_4xx_alarm_is_scoped_to_the_http_api():
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    block = _alarm_block(alarms_tf, "api_v1_4xx")
    assert 'metric_name         = "4xx"' in block
    assert 'namespace           = "AWS/ApiGateway"' in block
    assert re.search(r"threshold\s+=\s+300\b", block)
    assert re.search(r"period\s+=\s+900\b", block)
    assert re.search(r"evaluation_periods\s+=\s+2\b", block)
    assert 'treat_missing_data  = "notBreaching"' in block
    assert "ApiId = aws_apigatewayv2_api.api_v1.id" in block


def test_apigw_rest_4xx_alarm_is_scoped_to_the_real_rest_api():
    """Same ApiName fix as apigw_5xx applies here: the REST API's name is
    "${var.project_name}-api", not bare var.project_name."""
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    block = _alarm_block(alarms_tf, "apigw_rest_4xx")
    assert 'metric_name         = "4XXError"' in block
    assert 'namespace           = "AWS/ApiGateway"' in block
    assert re.search(r"threshold\s+=\s+50\b", block)
    assert 'treat_missing_data  = "notBreaching"' in block
    assert 'ApiName = "${var.project_name}-api"' in block


def test_revoke_throttles_alarm_is_scoped_to_the_revoke_function():
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    block = _alarm_block(alarms_tf, "revoke_throttles")
    assert 'metric_name         = "Throttles"' in block
    assert 'namespace           = "AWS/Lambda"' in block
    assert re.search(r"threshold\s+=\s+0\b", block)
    assert 'treat_missing_data  = "notBreaching"' in block
    assert 'FunctionName = "${var.project_name}-revoke"' in block


def test_api_lambda_throttles_alarm_is_scoped_to_the_api_function():
    """Mirrors revoke_throttles, scoped to the api Lambda (Task 8's
    reservation resize, 2026-08-17 review item 5): reservation throttling on
    this function surfaces to HTTP API callers as a 5xx, not a 429, so this
    alarm is the only direct signal for it."""
    alarms_tf = (TERRAFORM_DIR / "alarms.tf").read_text()
    block = _alarm_block(alarms_tf, "api_lambda_throttles")
    assert 'metric_name         = "Throttles"' in block
    assert 'namespace           = "AWS/Lambda"' in block
    assert re.search(r"threshold\s+=\s+0\b", block)
    assert 'treat_missing_data  = "notBreaching"' in block
    assert 'FunctionName = "${var.project_name}-api"' in block


def test_api_lambda_does_not_enable_docs():
    """/docs + /openapi.json are off in Lambda unless this override is set;
    only test fixtures may set it (src/api/app.py::create_app)."""
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()
    assert "API_DOCS_ENABLED" not in api_tf


def test_api_lambda_env_has_main_lambda_alias_arn_for_grant_reconciliation():
    """Regression pin for the live 2026-08-17 grant_pending stall: the API
    Lambda's approve path (MCP approve_request, POST /v1/requests/{id}/approve,
    and auto-approve workflows) enqueues delayed grant reconciliation
    (src/services/grant_reconciliation.py) which reads MAIN_LAMBDA_ALIAS_ARN
    for generation >= 1. Without it, target_arn_present is False and every
    reconciliation attempt falls back to an immediate self-invoke instead of a
    backed-off delayed schedule, burning all retry generations in ~1 second."""
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()
    block = api_tf.split('resource "aws_lambda_function" "api"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]

    # Same deterministic ARN string used by main and revoke's own
    # MAIN_LAMBDA_ALIAS_ARN in lambda.tf -- always the :live alias.
    assert (
        'MAIN_LAMBDA_ALIAS_ARN = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:'
        'function:${var.main_lambda_function_name}:live"'
    ) in block


def test_api_lambda_env_has_agent_oauth_client_ids_wired():
    """Regression pin for the agent-access final-review finding (IMP-1):
    without this env var wired, AGENT_OAUTH_CLIENT_IDS is never set in
    production, so src/api/oauth/store.py's _agent_client_ids() always
    returns empty and no token is ever stamped agent_context=True --
    src/api/principal.py:144-150's override (which strips an agent
    connector's token down to OAUTH_BASE_SCOPES, denying it ADMIN_SCOPE even
    for an admin-email caller) never fires, silently leaving an
    admin-authorized agent connector holding full admin. docs/runbooks/
    agent-connector-registration.md section 2 documents this wiring."""
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()
    block = api_tf.split('resource "aws_lambda_function" "api"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
    assert "AGENT_OAUTH_CLIENT_IDS = var.agent_oauth_client_ids" in block


# ---------------------------------------------------------------------------
# BLOCKER 1 (WRITE SIDE): the staged admin-write IAM cutover.
# ---------------------------------------------------------------------------
#
# MOTO AUTHORIZES EVERYTHING, so no functional test in this repository can see
# an IAM grant appear or disappear. Only a pin that parses the .tf source can,
# and only with COMMENTS STRIPPED: the statements below discuss "PutItem" and
# "DeleteItem" at length in their prose, so a naive substring check would match
# the comment and pass whether or not the action is granted. That is the
# green-for-the-wrong-reason failure this branch has hit repeatedly.


def _cutover_tf() -> str:
    return (TERRAFORM_DIR / "admin_write_cutover.tf").read_text()


def _cutover_block(header: str) -> str:
    """One top-level resource block, from its header to the next one.

    admin_write_cutover.tf holds exactly two resources, so splitting on the
    next ``resource "`` at column 0 is unambiguous. A local helper rather than
    an import: this module has no block extractor of its own (``_api_policy
    _block`` deliberately runs to the next ``aws_iam_role``, which would
    swallow both resources here).
    """
    body = _cutover_tf().split(header, maxsplit=1)[1]
    return body.split('\nresource "', maxsplit=1)[0]


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _cutover_resource(name: str) -> str:
    """One resource block from admin_write_cutover.tf, comments REMOVED."""
    return _strip_comments(_cutover_block(f'resource "aws_iam_role_policy" "{name}"'))


def test_the_boundary_projection_grants_are_stage_gated():
    """Stage 1 grants the boundary; it holds nothing before that.

    THE OWNER'S REQUIREMENT: "add boundary permissions, deploy and verify the
    new write routing, then remove general-handler permissions. Don't rely on
    ordering within a single Terraform apply." The count expression is what
    makes the grant separately appliable, so the EXPRESSION is pinned and not
    merely the grant's existence.
    """
    block = _cutover_resource("boundary_admin_projection")
    assert "count = var.admin_write_cutover_stage >= 1 ? 1 : 0" in block, (
        "the boundary projection grant is not gated on stage >= 1, so it cannot be "
        "applied as its own step before the revocation"
    )

    # The workflows projection needs BOTH actions: the protected document is one
    # list, the public table is one row per workflow, so removing a rule means
    # deleting its public row. Without DeleteItem a deleted rule keeps
    # auto-approving on the AWS/Tencent/Alicloud path.
    workflows = [s for s in block.split("{") if "aws_dynamodb_table.workflows.arn" in s]
    assert workflows, "the boundary projection grants nothing on workflows"
    granted = {a for s in workflows for a in ("dynamodb:PutItem", "dynamodb:DeleteItem") if f'"{a}"' in s}
    assert granted == {"dynamodb:PutItem", "dynamodb:DeleteItem"}, (
        "the boundary must both write and DELETE public workflow rows; without "
        f"DeleteItem a deleted rule still fires for AWS, got: {sorted(granted)}"
    )


def test_the_boundary_config_projection_is_confined_to_the_auto_approve_key():
    """The config table also holds ops_channel and the rest of the operational
    configuration. The boundary's authoring path writes exactly ONE item in it,
    so an unconditioned PutItem would hand it the whole table to satisfy a
    one-key writer.
    """
    block = _cutover_resource("boundary_admin_projection")
    config = [s for s in block.split("{") if "aws_dynamodb_table.config.arn" in s]
    assert config, "the boundary projection grants nothing on config"

    scoped = _cutover_resource("boundary_admin_projection")
    assert '"dynamodb:LeadingKeys" = ["auto_approve"]' in scoped, (
        "the boundary's config PutItem is not confined to config_key=auto_approve"
    )
    # ForAllValues, not bare StringEquals: LeadingKeys is multi-valued, and
    # StringEquals alone is satisfied by a request touching one allowed key
    # among others.
    assert '"ForAllValues:StringEquals"' in scoped


def test_the_legacy_admin_write_grants_are_stage_gated_and_disappear_at_stage_2():
    """Stage 2 revokes the general API, as its own apply.

    THE INVERTED GATE IS THE POINT: the grants live in a resource that is
    DESTROYED at stage 2, so the revocation appears in the plan as a discrete
    resource deletion rather than as a diff buried inside a large jsonencode.
    """
    block = _cutover_resource("api_legacy_admin_writes")
    assert "count = var.admin_write_cutover_stage < 2 ? 1 : 0" in block, (
        "the general API's legacy write grants are not gated on stage < 2, so the "
        "revocation cannot be applied separately from the boundary grant"
    )

    targets = set()
    for statement in block.split("{"):
        if '"dynamodb:PutItem"' in statement or '"dynamodb:DeleteItem"' in statement:
            targets.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))
    assert targets == {"workflows", "config"}, (
        "the staged legacy grant must restore EXACTLY the two tables whose authoring "
        "is migrating -- anything more is a widening smuggled in behind a rollout "
        f"flag, got: {sorted(targets)}"
    )


def test_the_api_role_may_delete_only_confirmation_slot_rows():
    """The api function releases owner-confirmation slots (dynamo.release_agent_dm_slot), which live
    in the request table. The grant must not reach any request row.
    """
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    block = iam_tf.split('resource "aws_iam_role_policy" "api_agent_slot_release"', 1)[1].split("\nresource ", 1)[0]
    flat = "".join(block.split())

    assert "role=aws_iam_role.api_role.id" in flat
    assert flat.count('Effect="Allow"') == 1
    assert 'Action=["dynamodb:DeleteItem"]' in flat
    assert "Resource=aws_dynamodb_table.access_requests.arn" in flat
    assert '"ForAllValues:StringLike"={"dynamodb:LeadingKeys"=["agent-slot#*"]}' in flat
    assert '"Null"={"dynamodb:LeadingKeys"="false"}' in flat


def test_the_default_stage_is_pre_cutover():
    """DEFAULT 0 BECAUSE THAT IS THE TRUTH ABOUT PRODUCTION: nothing in this
    scheme has been applied. A default of 2 would mean an apply run for an
    unrelated reason silently performs the revocation.
    """
    variables = (TERRAFORM_DIR / "variables.tf").read_text()
    block = variables.split('variable "admin_write_cutover_stage"', maxsplit=1)[1]
    assert "default     = 0" in block, "the cutover must default to the pre-cutover stage"
    assert "contains([0, 1, 2], var.admin_write_cutover_stage)" in block, (
        "the stage must be validated to the three defined values"
    )


def test_api_policy_itself_no_longer_writes_the_migrating_tables():
    """The staged resource must be the ONLY place these grants live.

    If api_policy still carried them, stage 2 would destroy the staged resource
    and change nothing -- a revocation that looks applied and revokes nothing,
    which is the same false-completion shape as the divergence this blocker
    closes.
    """
    api_policy = _strip_comments(_api_policy_block())
    for table in ("workflows", "config"):
        for statement in api_policy.split("\n      {"):
            body = statement.split("\n      }", maxsplit=1)[0]
            if f"aws_dynamodb_table.{table}.arn" not in body:
                continue
            for action in ('"dynamodb:PutItem"', '"dynamodb:DeleteItem"'):
                assert action not in body, (
                    f"api_policy still grants {action} on {table}; the stage-2 revocation "
                    "would then be a no-op because the grant survives in this policy"
                )
