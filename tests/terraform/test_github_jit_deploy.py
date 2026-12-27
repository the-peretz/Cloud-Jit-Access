"""Task 24 -- the DEPLOYMENT invariants for the GitHub JIT lane.

Everything here defends one of four properties the brief names, and each is
a property that no Python test and no moto fixture can observe:

1.  **The authority Lambda EXISTS and carries every variable its code reads.**
    Tasks 9/10 shipped ``src/app_github_authority.py`` with no
    ``aws_lambda_function`` at all, and pinned its environment with an AST
    enumeration explicitly labelled "replace me when Task 24 attaches the
    function". Task 22 already paid for the other half of this defect: the
    ``main`` Slack Lambda had zero ``GITHUB_*`` variables, so the picker was
    dark in production while every Python test passed. This module replaces
    that placeholder with a scan of the REAL ``environment { variables }``
    block, derived from what the handler's import closure actually READS.

2.  **Disabling new work does not disable cleanup.** ``accept_requests`` and
    ``grant_enabled`` gate INTAKE and GRANTING. The expiry, revocation and
    reconciliation surface is gated by neither. A kill switch that also
    stopped revocation would strand live access permanently -- the exact
    failure this feature exists to prevent -- so each flag is varied
    INDEPENDENTLY below (a test that moves two flags together pins neither).

3.  **Deployments are pinned to immutable digests, not tags.** A tag
    resolves to whatever manifest the registry last cached; a digest is
    content-addressed.

4.  **No App key value is ever in Terraform, and no worker is publicly
    reachable.**

TWO RULES EVERY ASSERTION HERE FOLLOWS, both bought with defects:

*   **Comments are STRIPPED before any source-text assertion.** Four
    occurrences in this build of a test passing on the guard's own prose --
    the most recent INSIDE the test written to prevent it. ``_no_comments``
    is not optional tidiness.
*   **Every per-resource search is BOUNDED to the resource block.** A grep
    that finds the right string in the wrong resource reads as coverage and
    is worse than no hit: ``GITHUB_CATALOG_TABLE`` really does appear in
    ``lambda.tf``, inside ``aws_lambda_function.revoke`` and not ``main``.
"""

import ast
import re
from pathlib import Path

from tests.terraform._env_closure import (
    delegated_table_env_vars,
    direct_env_reads,
    first_party_imports,
    import_closure,
    table_env_vars,
)
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import env_block as _shared_env_block
from tests.terraform._hcl import env_names as _shared_env_names
from tests.terraform._hcl import no_comments as _no_comments
from tests.terraform._hcl import tf_text as _tf
from tests.test_terraform_security import _statements_granting

REPO_ROOT = Path(__file__).parents[2]
TERRAFORM_DIR = REPO_ROOT / "infrastructure" / "terraform"
SRC_DIR = REPO_ROOT / "src"
MAKEFILE = REPO_ROOT / "Makefile"

#: The handler whose environment this module pins.
AUTHORITY_HANDLER = "app_github_authority.py"

#: Every GitHub Lambda this lane deploys, by Terraform resource name. The
#: BROKER SET IS DELIBERATELY EXACTLY THREE: ``src/github_jit/broker.py``
#: keys its installation-token cache on
#: ``(installation_id, repository_ids, sorted(permissions))`` and OMITS the
#: lane, so grant and revoke keys for the same repository are identical. What
#: keeps them apart is that they are three separate deployed processes with
#: three separate caches. Collapsing them would silently make the cache
#: lane-crossing -- silently, because a reused cached token is exactly what a
#: cache looks like. tests/terraform/test_github_jit.py pins the set; this
#: module only consumes it.
GITHUB_FUNCTIONS = (
    "github_authority",
    "github_grant_worker",
    "github_revoke_worker",
    "github_sync",
    "github_reconcile",
    "github_broker_grant",
    "github_broker_revoke",
    "github_broker_sync",
)

#: The subset that performs CLEANUP. Property 2 above is about exactly these:
#: they may not be gated on either intake flag.
CLEANUP_FUNCTIONS = ("github_revoke_worker", "github_reconcile", "github_broker_revoke")

#: The subset that performs NEW WORK.
GRANT_FUNCTIONS = ("github_grant_worker", "github_broker_grant")


# ---------------------------------------------------------------------------
# Helpers. Delegated to tests/terraform/_hcl.py (Task 5) -- both exist
# because a defect was shipped without them; see that module's docstring
# for the two rules. Local one-argument wrappers are kept so the ~40
# existing call sites below (which always read github_jit.tf) are untouched.
# (imported at the top of this file)
# ---------------------------------------------------------------------------


def _github_jit_tf() -> str:
    return _tf("github_jit.tf")


def _function_block(name: str) -> str:
    """One GitHub Lambda's body, COMMENT-FREE and bounded to the resource."""
    return _no_comments(_block(_github_jit_tf(), "aws_lambda_function", name))


def _env_block(name: str) -> str:
    """One GitHub Lambda's environment block; this module always reads
    github_jit.tf, so the shared (text, name) helper is wrapped down to the
    one-argument shape the ~40 call sites below already use."""
    return _shared_env_block(_github_jit_tf(), name)


def _env_names(name: str) -> set[str]:
    return _shared_env_names(_github_jit_tf(), name)


# ---------------------------------------------------------------------------
# 1. THE AUTHORITY LAMBDA EXISTS, AND ITS ENVIRONMENT IS DERIVED FROM SOURCE
# ---------------------------------------------------------------------------


def _authority_import_closure() -> tuple[set[str], set[str]]:
    """The scan boundary is the handler plus ``github_jit/**`` and
    ``core/**``: the modules whose environment reads are this function's own.
    See tests/terraform/_env_closure.py for why closure != scanned.

    Table names reached through ``src/services/dynamo.py`` are resolved
    separately, by following the DELEGATE FUNCTIONS actually called rather
    than by scanning that module whole -- see ``_delegated_table_env_vars``.
    """
    return import_closure(AUTHORITY_HANDLER, ("github_jit/", "core/"))


def _direct_env_reads() -> set[str]:
    return direct_env_reads(_authority_import_closure()[1])


def _direct_table_env_vars() -> set[str]:
    return table_env_vars(_authority_import_closure()[1])


def _delegated_table_env_vars() -> set[str]:
    """Table variables reached through ``src/services/dynamo.py`` delegates.

    See ``tests/terraform/_env_closure.py::delegated_table_env_vars`` for the
    full reasoning -- this is a thin wrapper over the promoted helper, bound
    to the authority handler's own scan boundary.
    """
    return delegated_table_env_vars(_authority_import_closure()[1])


def _env_vars_the_authority_reads() -> set[str]:
    """The full required set, DERIVED FROM SOURCE rather than from what
    happens to be set.

    The direction matters and is the whole reason this is a scan and not a
    list. A hand-maintained list is satisfied by the configuration as it
    stands today and stays green when a later commit adds a read -- which is
    precisely how Task 22 shipped a dark picker. ``AWS_REGION`` is dropped
    because the Lambda runtime supplies it.
    """
    return (_direct_env_reads() | _direct_table_env_vars() | _delegated_table_env_vars()) - {"AWS_REGION"}


def test_the_authority_handler_has_a_lambda_function_at_last():
    """Tasks 9, 10, 17 and 20 all recorded this as Task 24's job:
    ``github_authority_exec`` was an IAM role with no function attached, so
    the execution half of the authority -- ``reevaluate_before_execution``
    followed by ``claim_intent_for_execution``, the only code that may mint a
    signed authorization -- had nowhere to run.

    Bounded to the function's own block and checked on the ROLE as well as
    the name: a function by this name running as some other role would be a
    different security boundary wearing the right label.
    """
    block = _function_block("github_authority")

    assert 'function_name = "${var.project_name}-github-authority"' in block
    assert "role          = aws_iam_role.github_authority_exec.arn" in block
    assert 'command = ["src.app_github_authority.lambda_handler"]' in block


def test_the_authority_environment_covers_every_variable_its_code_reads():
    """THE REPLACEMENT for
    ``test_every_env_var_the_authority_handler_reads_is_enumerated_for_task_24``,
    which was an AST enumeration against a hand-written list precisely
    because there was no environment block to scan. There is one now.

    DERIVED, NOT LISTED. A variable added to the handler tomorrow without a
    matching Terraform assignment fails HERE, which is the only place it can
    fail: moto authorizes every call, and ``get_table_name`` silently falls
    back to a default table name rather than raising, so the runtime symptom
    of a missing one is an authority that refuses every request while
    claiming the intent does not exist.
    """
    required = _env_vars_the_authority_reads()
    # A derivation that found nothing would make this test vacuous, and the
    # scan boundary is exactly the kind of thing a refactor silently empties.
    assert len(required) >= 8, f"the scan collapsed -- derived only {sorted(required)}"

    configured = _env_names("github_authority")
    assert required <= configured, f"unset on the authority function: {sorted(required - configured)}"


def test_the_authority_environment_names_the_signing_key_and_the_authority_tables():
    """The four variables whose absence has a SILENT failure mode, asserted
    against the terraform expressions rather than only as names.

    ``GITHUB_AUTHORIZATION_KEY_ID`` must be the KMS key this role alone may
    ``kms:Sign`` with; the three table variables must be the protected
    tables, not the public projections. A name present but pointing at the
    wrong resource is exactly the shape ``_block`` exists to catch.
    """
    env = _env_block("github_authority")

    assert "GITHUB_AUTHORIZATION_KEY_ID = aws_kms_key.github_authorization.key_id" in env
    assert "GITHUB_AUTHORITY_TABLE       = aws_dynamodb_table.github_authority.name" in env
    assert "GITHUB_AUTHORITY_AUDIT_TABLE = aws_dynamodb_table.github_authority_audit.name" in env
    assert "POLICY_AUTHORITY_TABLE       = aws_dynamodb_table.policy_authority.name" in env


def test_the_authority_holds_no_github_app_credential_variable():
    """The authority SIGNS; it never calls GitHub. It holds no App id and no
    secret ARN, and it holds no broker-invoke variable either -- minting a
    token is the broker's job and reaching GitHub is the workers'.

    Comment-free, because the function's own comments explain which
    variables are deliberately absent. Asserted on the parsed ASSIGNMENT set
    rather than by substring for the same reason.
    """
    assigned = _env_names("github_authority")

    for forbidden in (
        "GITHUB_APP_ID",
        "GITHUB_APP_PRIVATE_KEY_SECRET_ARN",
        "GITHUB_GRANT_BROKER_FUNCTION_NAME",
        "GITHUB_REVOKE_BROKER_FUNCTION_NAME",
        "GITHUB_SYNC_BROKER_FUNCTION_NAME",
    ):
        assert forbidden not in assigned, forbidden


def test_the_authority_may_invoke_exactly_the_boundarys_live_alias():
    """Task 19a: ``followup_nudge.nudge`` (landing on this role in Task 19b)
    fires F via ``InvocationType="Event"``, ``Qualifier="live"`` -- so the
    authority's role must hold ``lambda:InvokeFunction`` on exactly
    ``${aws_lambda_function.slack_boundary.arn}:live``, the same ARN shape
    Task 18d granted the boundary for its OWN self-invoke and the same shape
    the reconciliation sweep already holds for operator alerts
    (``test_the_sweep_holds_no_broker_invoke`` in test_github_jit.py).

    SET-EQUALITY on the parsed Resource list, not substring presence: a
    second Resource entry alongside the boundary's live alias (a bare ARN, a
    broker lane, a ``:$LATEST`` qualifier) must fail here even though the
    correct string is still present somewhere in the statement.
    """
    policy = _authority_policy()

    invokes = _statements_granting(policy, "lambda:InvokeFunction")
    assert invokes, "the authority holds no lambda:InvokeFunction statement at all"
    for statement in invokes:
        match = re.search(r"Resource\s*=\s*\[(.*?)\]", statement, re.DOTALL)
        assert match, f"no parsable Resource list in an InvokeFunction statement: {statement!r}"
        resources = [entry.strip() for entry in match.group(1).split(",") if entry.strip()]
        assert resources == ['"${aws_lambda_function.slack_boundary.arn}:live"'], (
            f"the authority's InvokeFunction Resource list is {resources} -- it must name exactly "
            "the boundary's live alias and nothing else"
        )


def _authority_policy() -> str:
    """The authority role's data policy, COMMENT-FREE.

    Comment-free because the statements below are asserted by ACTION and by
    which table reference appears beside them, and this policy's comments name
    both -- at length, including the very action names these tests look for.
    """
    return _no_comments(_block(_github_jit_tf(), "aws_iam_role_policy", "github_authority_exec"))


def _actions_on(policy: str, table: str) -> set[str]:
    """Every IAM action the policy grants on ONE table.

    Statement-bounded via ``_statements_granting``'s technique (split on the
    statement opener, judge each statement by its OWN Resource list) so an
    action granted on the audit table can never read as granted on the
    authority table. The GSI ARN is matched too: a statement naming only
    ``.../index/due-index`` grants on the index, not the base table.
    """
    found: set[str] = set()
    for chunk in policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if re.search(rf"aws_dynamodb_table\.{table}\.arn", statement):
            found.update(re.findall(r'"(dynamodb:\w+|kms:\w+|sqs:\w+)"', statement))
    return found


def test_the_authority_may_condition_check_the_cancellation_row():
    """A REAL DEFECT THIS TASK FOUND, and the exact class the brief names.

    ``AuthorityStore.claim_intent_for_execution`` and
    ``issue_authorization_generation`` are each ONE ``transact_write_items``
    carrying a ``ConditionCheck`` on the ``EVIDENCE#cancellation`` row -- the
    atomic half of "a cancellation landing between a worker's read and its
    claim must lose". DynamoDB authorizes a transaction PER COMPONENT ACTION,
    and a ``ConditionCheck`` requires ``dynamodb:ConditionCheckItem``.
    Without it AWS refuses the WHOLE transaction, so no intent could ever be
    claimed and no signed authorization could ever be minted -- every GitHub
    grant would fail at the last gate.

    moto authorizes it regardless, which is why every Python test in
    ``tests/github_jit/`` passes today and why this assertion reads the IAM
    policy in this file instead.
    """
    granted = _actions_on(_authority_policy(), "github_authority")

    assert "dynamodb:ConditionCheckItem" in granted, sorted(granted)
    # The WRITE half of the same transaction, asserted beside it. An
    # assertion that nothing is missing proves nothing unless it also proves
    # the transaction can COMPLETE: UpdateItem is the component that claims
    # the intent, and it is the reason this half of the authority cannot live
    # on the trusted boundary (which holds Get+Put only).
    assert "dynamodb:UpdateItem" in granted, sorted(granted)


def test_the_authority_signs_and_cannot_verify_its_own_envelopes_away():
    """``kms:Sign`` on the authorization key, and the workers hold
    ``kms:Verify`` on the same key -- a split that is the whole point of a
    signed envelope. Asserted here so the function attachment cannot land
    without the grant its ``_signer()`` needs on the first authorization.
    """
    policy = _authority_policy()
    kms: set[str] = set()
    for chunk in policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if "aws_kms_key.github_authorization.arn" in statement:
            kms.update(re.findall(r'"(kms:\w+)"', statement))

    assert "kms:Sign" in kms, sorted(kms)
    assert "kms:Verify" not in kms, "the authority does not redeem envelopes; the workers do"


def test_the_authority_reads_the_policy_inputs_its_evaluation_needs():
    """The authority's read grants on the tables its evaluation reaches.

    STALE IN ONE DIRECTION AS OF BLOCKER 1, AND DELIBERATELY LEFT SO. The
    ruleset, the workflow rows, the ``auto_approve`` toggle and the AWS
    reference account now come from ``PolicyAuthorityStore``, so the grants
    this asserts on ``role_policies``/``workflows``/``config``/``accounts`` are
    DEAD for the GitHub path -- they are no longer "required", and this
    docstring's original claim that all five sources are needed is no longer
    true of the first four.

    They are not trimmed here because trimming them is a terraform change with
    its own review, and because a dead READ grant is not a security defect --
    it is an unearned capability to clean up. The scoped remainder in the
    blocker-1 report owns it, and this note exists so the next reader does not
    take the assertion below as evidence that those grants are load-bearing.

    What the test still genuinely pins is the READ-ONLY half, asserted as a
    separate conjunct: an authority that could WRITE any of these could rewrite
    the policy it is about to evaluate itself against. That remains true of
    ``scim_users``/``scim_groups``, which the decision DOES still read.

    READ-ONLY, and that half is asserted as a SEPARATE conjunct. A grant that
    is present but writable is a different defect from one that is missing,
    and an authority that could write the ruleset could rewrite the policy it
    is about to evaluate itself against.
    """
    policy = _authority_policy()

    for table in ("role_policies", "workflows", "accounts", "config", "scim_users", "scim_groups"):
        actions = _actions_on(policy, table)
        assert actions, f"the authority cannot read {table}"
        writes = {a for a in actions if a.split(":")[1].startswith(("Put", "Update", "Delete", "BatchWrite"))}
        assert not writes, f"the authority may WRITE {table}: {sorted(writes)}"


def test_the_authority_can_query_the_scim_email_index():
    """``get_scim_user_by_email`` is a Query on the ``email-index`` GSI, never
    a Scan. A GSI is a SEPARATE IAM resource from its base table, so a grant
    naming only the table ARN refuses the Query at runtime -- and moto, which
    ignores the distinction entirely, cannot show it. iam.tf's own SCIM grant
    carries the ``/index/*`` ARN for exactly this reason.
    """
    policy = _authority_policy()

    assert "aws_dynamodb_table.scim_users.arn}/index/" in policy, "the authority holds no grant on the email-index GSI"
    assert "dynamodb:Query" in _actions_on(policy, "scim_users")


# ---------------------------------------------------------------------------
# 2. DISABLING NEW WORK MUST NOT DISABLE CLEANUP
# ---------------------------------------------------------------------------


def _variable_block(name: str) -> str:
    text = _tf("variables.tf")
    marker = f'variable "{name}"'
    assert marker in text, f"{marker} not declared"
    return text.split(marker, maxsplit=1)[1].split("\nvariable ", maxsplit=1)[0]


def _count_expression(function: str) -> str:
    """The ``count = ...`` line of one function, comment-free.

    This is the ONLY thing that decides whether a function is created, so it
    is the only place the separation property can be observed in
    configuration.
    """
    block = _function_block(function)
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1, f"{function} has {len(lines)} count lines"
    return lines[0]


def test_the_two_intake_flags_are_declared_and_default_closed():
    """Both flags exist as their own variables, and both default to false.

    Default-closed is not a style choice here: these variables land in a
    configuration whose other GitHub inputs (organization id, App id, secret
    ARN) are also unset, so a default-open flag would mean the first apply
    after this commit creates an intake surface pointed at nothing.
    """
    for name in ("flag_github_jit_accept_requests", "flag_github_jit_grant_enabled"):
        block = _variable_block(name)
        assert "type        = bool" in block, name
        assert "default     = false" in block, name


def test_disabling_both_intake_flags_leaves_every_cleanup_function_standing():
    """**THE SAFETY PROPERTY OF THIS TASK.**

    A kill switch that also stopped revocation would strand live GitHub
    access permanently -- the precise failure the whole feature exists to
    prevent. So the revoke worker, the reconciliation sweep and the revoke
    broker must not mention either intake flag in their creation condition.

    Asserted comment-free and BOUNDED to each function's own count
    expression: the flags are necessarily named elsewhere in this file, so an
    unbounded search would pass on any occurrence anywhere.
    """
    for function in CLEANUP_FUNCTIONS:
        count = _count_expression(function)
        assert "flag_github_jit_accept_requests" not in count, (
            f"{function} would stop on an intake kill switch: {count}"
        )
        assert "flag_github_jit_grant_enabled" not in count, f"{function} would stop on a grant kill switch: {count}"
        # AND IT MUST STILL BE CREATED. An assertion that nothing went wrong
        # proves nothing unless it also proves the work happened: a function
        # deleted outright would satisfy the two checks above vacuously.
        assert "var.flag_github_jit_workers_enabled" in count, function


def test_the_grant_flag_alone_stops_granting():
    """``flag_github_jit_grant_enabled`` gates the GRANT lane, and it is varied
    ALONE -- a test that moved both flags together would pin neither, because
    either one could be doing all the work.

    So this asserts the grant functions name ``flag_github_jit_grant_enabled`` and
    do NOT name ``flag_github_jit_accept_requests``: the two flags must be
    independently effective, which is what lets a pilot accept requests for
    review while granting stays off (spec section 8: "The App may be
    installed across all repositories while grant enablement remains
    restricted for the pilot").
    """
    for function in GRANT_FUNCTIONS:
        count = _count_expression(function)
        assert "flag_github_jit_grant_enabled" in count, f"{function} is not gated by the grant flag: {count}"
        assert "flag_github_jit_accept_requests" not in count, f"{function} conflates the two flags: {count}"


def test_the_accept_flag_alone_stops_intake():
    """``flag_github_jit_accept_requests`` gates INTAKE, and nothing else.

    Intake is a decision the trusted boundary makes at request time, not a
    resource that exists or does not -- so the flag reaches the boundary as
    an environment variable rather than a ``count``. Asserted on the
    boundary's own bounded, comment-free environment block.

    THE AUTHORITY IS DELIBERATELY NOT GATED BY IT. The authority's execution
    half authorizes work that was ALREADY accepted and approved; stopping it
    with an intake switch would leave approved intents that can never
    execute and never expire, which is the stranding this task forbids.
    """
    boundary_env = _no_comments(
        _block(_tf("trusted_authority.tf"), "aws_lambda_function", "slack_boundary")
        .split("environment {", maxsplit=1)[1]
        .split("\n  }", maxsplit=1)[0]
    )
    # ``tostring()`` because a Lambda environment value must be a string: a
    # bool fails the apply with a type error. Matched as a regex over the
    # assignment so the wrapper is required to be there but its exact spelling
    # is not what this test is about.
    assert re.search(
        r"FLAG_GITHUB_JIT_ACCEPT_REQUESTS\s*=\s*tostring\(var\.flag_github_jit_accept_requests\)",
        boundary_env,
    ), boundary_env

    assert "flag_github_jit_accept_requests" not in _count_expression("github_authority")


def test_the_expiry_and_reconciliation_schedules_ignore_both_intake_flags():
    """Expiry is EventBridge schedules plus the five-minute reconciliation
    sweep -- never DynamoDB TTL, which deletes up to 48 hours late. Both must
    keep running with intake and granting off, or an operator pulling the
    kill switch during an incident silently ends cleanup for every grant
    already outstanding.
    """
    text = _github_jit_tf()
    for schedule in ("github_reconcile", "github_catalog_sync"):
        count = _no_comments(_block(text, "aws_scheduler_schedule", schedule))
        assert "flag_github_jit_accept_requests" not in count, schedule
        assert "flag_github_jit_grant_enabled" not in count, schedule

    for queue in ("github_revoke", "github_revoke_dlq"):
        block = _no_comments(_block(text, "aws_sqs_queue", queue))
        assert "flag_github_jit_accept_requests" not in block, queue
        assert "flag_github_jit_grant_enabled" not in block, queue

    for alarm in ("github_revoke_dlq_depth", "github_reconcile_sweep_alert"):
        block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", alarm))
        assert "flag_github_jit_accept_requests" not in block, alarm
        assert "flag_github_jit_grant_enabled" not in block, alarm


def test_the_two_flags_have_genuinely_different_effects():
    """A GUARD AGAINST THE THIRD VACUITY SHAPE this build has paid for three
    times: a test asserting a value that would be correct anyway.

    To prove the two flags are separate, the sets of resources each gates
    must DIFFER. If a refactor made them aliases -- both gating the same
    resources -- every test above would still pass while the safety property
    was gone, because "disabling new work does not disable cleanup" would be
    true only by coincidence.
    """
    accept = {name for name in GITHUB_FUNCTIONS if "flag_github_jit_accept_requests" in _count_expression(name)}
    grant = {name for name in GITHUB_FUNCTIONS if "flag_github_jit_grant_enabled" in _count_expression(name)}

    assert grant, "no function is gated by the grant flag -- the flag is decorative"
    assert grant != accept, f"the two flags gate the same resources: {sorted(grant)}"
    # And neither may be a synonym for the master switch.
    assert grant != set(GITHUB_FUNCTIONS), "the grant flag gates everything -- it is the workers flag again"
    # NOR MAY THE ACCEPT FLAG BE DECORATIVE. It gates no `count` at all by
    # design (intake is a per-request decision, not a resource), so its
    # consumer is the trusted boundary's environment -- checked here so a
    # variable declared and wired to nothing cannot pass as a rollout control.
    assert "var.flag_github_jit_accept_requests" in _no_comments(_tf("trusted_authority.tf")), (
        "the accept flag is declared but never consumed"
    )
    assert not accept, f"the accept flag gates a count, which would delete resources: {sorted(accept)}"


# ---------------------------------------------------------------------------
# 3. DIGEST-PINNED DEPLOYMENTS
# ---------------------------------------------------------------------------


def test_every_github_function_is_pinned_to_an_explicit_image_digest():
    """The brief: "Require explicit immutable image digests" -- not tags.

    A tag resolves to whatever manifest the registry last cached, and this
    repo has already been bitten by it: ``make deploy``'s own comment records
    that ``update-function-code`` can resolve ``:latest`` to a stale manifest
    and silently ship old code, which is why that target resolves the digest
    first. Declaring ``:latest`` in Terraform reintroduces exactly that at
    apply time.

    Asserted per function and comment-free, so a digest on one function
    cannot vouch for a tag on another.
    """
    # Plan 3 Task 1 collapsed github_jit_image_digest into var.image_digest
    # and deleted the shared `local.github_jit_image` indirection: each
    # function now references var.image_digest directly in its own
    # image_uri expression, so there is no shared local left to check
    # separately -- the per-function assertion below is the whole test.
    for function in GITHUB_FUNCTIONS:
        block = _function_block(function)
        image = next(line.strip() for line in block.splitlines() if line.strip().startswith("image_uri"))

        assert "@${var.image_digest}" in image, f"{function} is not digest-pinned: {image}"
        assert ":latest" not in image, f"{function} still deploys by tag: {image}"
        assert "local.github_jit_image" not in image, f"{function} still indirects through the deleted local: {image}"


def test_the_image_digest_variable_rejects_a_tag():
    """A validation on the variable, not just a naming convention.

    Without it ``image_digest = "latest"`` is accepted and every function
    above silently deploys by tag while the previous test's assertions still
    pass -- the variable name is in the expression, the literal ``:latest``
    is not, and the ``@`` comes from the interpolation. That is the "guard
    pointed at one door of two" shape, so the second door is closed here.

    Task 1 collapsed ``github_jit_image_digest`` into ``var.image_digest``
    (Plan 2 Task 12); the null default is deliberate (the PR workflow's
    ``-var image_digest=...`` requires the variable declared, and the guard
    tests in test_github_jit_config_guard.py plan the inert configuration
    with no digest at all), so this checks ``default = null``, not "".
    """
    block = _no_comments(_variable_block("image_digest"))

    assert "validation {" in block
    assert "sha256:" in block, "the validation does not require a sha256 digest"
    assert "default     = null" in block or "default = null" in block


def test_the_github_functions_ignore_image_changes_no_more():
    """``ignore_changes = [image_uri]`` and a digest pin are CONTRADICTORY.

    Every other Lambda in this configuration declares ``:latest`` and ignores
    the attribute because ``make deploy`` updates it out of band. A
    digest-pinned function is the opposite arrangement: Terraform owns the
    image, so ignoring the attribute would mean the declared digest was never
    applied -- and the pin would be decorative while reading as enforced.
    """
    for function in GITHUB_FUNCTIONS:
        block = _function_block(function)
        assert "ignore_changes = [image_uri]" not in block, function


def test_no_github_function_is_publicly_reachable():
    """Design section 8: prove "no public worker endpoint".

    Absence across the WHOLE file rather than per function, because the
    hazard is a resource-based policy or function URL declared anywhere --
    and comment-free, because this file explains in prose at three separate
    places why those resource types are absent. That explanation is exactly
    what an unbounded substring check would trip on.
    """
    text = _no_comments(_github_jit_tf())

    assert "aws_lambda_function_url" not in text
    assert "aws_lambda_permission" not in text
    assert "aws_apigatewayv2" not in text
    assert "aws_api_gateway" not in text


def test_no_app_private_key_value_can_reach_terraform():
    """The brief: "no App key values in Terraform" -- only a secret ARN.

    An inline secret value in HCL is a secret in state, in every plan output
    and in every operator's scrollback, so the resource TYPES that could hold
    one must be absent outright rather than merely unused. Comment-free: the
    variable's own documentation names both type names while explaining why
    neither is declared.
    """
    for name in sorted(p.name for p in TERRAFORM_DIR.glob("*.tf")):
        text = _no_comments(_tf(name))
        assert "aws_secretsmanager_secret_version" not in text, name
        assert "-----BEGIN" not in text, name

    # And the variable that names the secret carries an ARN, nothing else.
    assert "aws_secretsmanager_secret" not in _no_comments(_github_jit_tf())


# ---------------------------------------------------------------------------
# 4. INDEPENDENT DEPLOYMENT TARGETS
# ---------------------------------------------------------------------------


def test_public_checks_cannot_update_privileged_github_functions():
    workflow = (TERRAFORM_DIR.parents[1] / ".github/workflows/checks.yml").read_text()
    for operation in ("update-function-code", "update-alias", "terraform apply", "id-token: write"):
        assert operation not in workflow
    iam = _no_comments(_tf("ci_iam.tf"))
    assert "AdministratorAccess" not in iam
    assert "lambda:UpdateFunctionCode" not in iam
    assert "lambda:UpdateAlias" not in iam


def test_ordinary_release_omits_github_workers():
    from scripts import release

    assert all("-github-" not in function for function in release.ALL_FUNCTIONS)
    assert all("-github-" not in function for function in release.SLACK_PATH_ORDER)


def test_the_rollout_outputs_expose_the_names_an_operator_needs():
    """The queue URLs and function names an operator needs to check a stuck
    lane, as outputs rather than as strings to reconstruct by hand. The
    revoke queue URL in particular is CONSTRUCTED in three places in
    ``github_jit.tf``; an output derived from the resource is what makes a
    mismatch visible.
    """
    outputs = _no_comments(_tf("outputs.tf"))

    for name in (
        "github_jit_authority_function_name",
        "github_jit_grant_queue_url",
        "github_jit_revoke_queue_url",
        "github_jit_rollout_flags",
    ):
        assert f'output "{name}"' in outputs, name

    # No output may carry a secret. An output is printed on every apply and
    # stored in state in the clear.
    assert "github_app_private_key" not in outputs


# ---------------------------------------------------------------------------
# 5. TRANSACTION ACTIONS MUST MATCH TRANSACTION USAGE
# ---------------------------------------------------------------------------
#
# FIX ROUND 1. THE TENTH OCCURRENCE of the moto-authorizes-everything class in
# this feature, and the second in this task alone.
#
# DynamoDB authorizes a ``transact_write_items`` call PER COMPONENT ACTION. A
# ``ConditionCheck`` component is authorized by ``dynamodb:ConditionCheckItem``
# -- an action distinct from every write action, and one that no amount of
# Put/Update/Get grants imply. Without it AWS refuses the WHOLE transaction:
# not the one component, the entire call.
#
# THE FAILURE IS SILENT IN EVERY TEST WE HAVE. moto authorizes it regardless,
# so the Python suite is green while production refuses. Task 24 found this on
# the AUTHORITY table (``claim_intent_for_execution`` /
# ``issue_authorization_generation``) and fixed it; the coordinator then verified
# that ``entitlement_store.py`` carries TWO MORE on the ENTITLEMENTS table:
#
#   * ``reserve_expiry``  (:1623) -- reached from the GRANT worker via
#     ``scheduling.reserve_expiry_delivery`` <- ``grant.py``
#   * ``revoke_grant``    (:2167) -- reached from the REVOKE worker via
#     ``revoke._settle`` <- ``execute_revoke``, and from the RECONCILIATION
#     sweep via ``reconcile._apply_one_resolution`` <- ``reconcile_due_work``
#
# Every revocation transaction and every reconciliation settle would have been
# refused at runtime. For the revoke lane that means access outliving its
# expiry -- the exact failure this feature exists to prevent.
#
# WHY THIS PIN IS DERIVED AND NOT A LIST OF THREE ROLES. A list is satisfied by
# the configuration as it stands and stays green when a later task adds a
# ``ConditionCheck`` somewhere new -- which is precisely how the first two
# occurrences shipped. So the requirement is computed from the SOURCE: find
# every ``ConditionCheck`` component and the table it names, work out which
# handler entry points can reach the enclosing function, and require the
# corresponding role to hold the action on that table.

#: Terraform role name -> (handler module, entry-point function names).
#:
#: The broker has THREE entry points and no generic ``lambda_handler`` (its
#: module says so explicitly, and the absence is deliberate -- a fourth lane is
#: forbidden), so its lanes are listed by name.
HANDLER_ENTRY_POINTS = {
    "github_grant_worker_exec": ("app_github_grant.py", ("lambda_handler",)),
    "github_revoke_worker_exec": ("app_github_revoke.py", ("lambda_handler",)),
    "github_reconciliation_exec": ("app_github_reconcile.py", ("lambda_handler",)),
    "github_authority_exec": ("app_github_authority.py", ("lambda_handler",)),
    "github_sync_exec": ("app_github_sync.py", ("lambda_handler",)),
    "github_broker_grant_exec": ("app_github_broker.py", ("grant_lambda_handler",)),
    "github_broker_revoke_exec": ("app_github_broker.py", ("revoke_lambda_handler",)),
    "github_broker_sync_exec": ("app_github_broker.py", ("sync_lambda_handler",)),
}

#: The store method that carries a ``ConditionCheck`` -> the Terraform table
#: resource its ``TableName`` resolves to.
#:
#: DERIVED BY ``_condition_check_methods`` BELOW, not trusted from here: this
#: mapping only records which STORE class owns which table, which is a fact
#: about the constructor rather than about any transaction. The methods
#: themselves are discovered from the AST, so a third ConditionCheck added to
#: either store appears without editing this dict.
STORE_TABLES = {
    "github_jit/entitlement_store.py": "github_entitlements",
    "github_jit/authority_store.py": "github_authority",
}


def _condition_check_methods() -> dict[str, str]:
    """``{method_name: terraform_table_resource}`` for every store method whose
    body builds a ``ConditionCheck`` component on its own table.

    Found by AST rather than by grep so that the word appearing in a docstring
    or a comment -- and it appears in BOTH stores' prose, repeatedly, because
    they explain at length why the check is there -- cannot register as a real
    component. ``ast`` does not retain comments at all, and a docstring is an
    ``Expr`` whose value is a string constant, never a dict key.
    """
    found: dict[str, str] = {}
    for module, table in STORE_TABLES.items():
        tree = ast.parse((SRC_DIR / module).read_text(), filename=module)
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for inner in ast.walk(node):
                # A ConditionCheck COMPONENT is a dict key, i.e. a string
                # constant in a Dict's `keys`. Matching any Constant would also
                # match the docstrings.
                if isinstance(inner, ast.Dict) and any(
                    isinstance(key, ast.Constant) and key.value == "ConditionCheck" for key in inner.keys
                ):
                    found[node.name] = table
    return found


def _module_name_map(rel: str) -> dict[str, str]:
    """``{local name: module rel}`` for this module's first-party imports.

    Resolves both ``from src.pkg import mod`` (where the name IS a module) and
    ``from src.pkg.mod import fn`` (where it is a function inside one), by
    preferring a file that exists at the deeper path.
    """
    tree = ast.parse((SRC_DIR / rel).read_text(), filename=rel)
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            parts = node.module.split(".")[1:]
            for alias in node.names:
                deeper = "/".join([*parts, alias.name]) + ".py"
                mapping[alias.asname or alias.name] = (
                    deeper if (SRC_DIR / deeper).is_file() else "/".join(parts) + ".py"
                )
    return mapping


def _functions_in(rel: str) -> dict[str, tuple[set[str], set[str]]]:
    """``{funcname: (plain calls, attribute calls)}`` for one module."""
    tree = ast.parse((SRC_DIR / rel).read_text(), filename=rel)
    out: dict[str, tuple[set[str], set[str]]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        plain: set[str] = set()
        attrs: set[str] = set()
        for inner in ast.walk(node):
            if isinstance(inner, ast.Call):
                if isinstance(inner.func, ast.Name):
                    plain.add(inner.func.id)
                elif isinstance(inner.func, ast.Attribute):
                    attrs.add(inner.func.attr)
        out[node.name] = (plain, attrs)
    return out


def _methods_reachable_from(rel: str, entry: str) -> set[str]:
    """Every method name reachable from one entry point, walking FUNCTION by
    FUNCTION across modules.

    **FUNCTION-LEVEL, NOT MODULE-LEVEL, AND THAT IS THE WHOLE POINT.** A
    module-closure walk reports that the grant worker, both brokers and the
    trusted boundary all "reach" ``revoke_grant``, because they transitively
    IMPORT ``github_jit/revoke.py`` without ever invoking ``execute_revoke``.
    Deriving the grant set that way would hand ``ConditionCheckItem`` to four
    roles that never run the transaction -- over-granting on the strength of an
    import, in the one file whose entire purpose is least privilege.

    Walking call edges instead yields exactly the three roles whose code really
    executes a ConditionCheck, and excludes the other five.
    """
    seen: set[tuple[str, str]] = set()
    found: set[str] = set()

    def walk(module: str, func: str) -> None:
        if (module, func) in seen or not (SRC_DIR / module).is_file():
            return
        seen.add((module, func))
        functions = _functions_in(module)
        if func not in functions:
            return
        plain, attrs = functions[func]
        found.update(attrs)
        names = _module_name_map(module)
        for call in plain:
            if call in functions:
                walk(module, call)  # same-module helper
            elif call in names:
                walk(names[call], call)  # imported function

    walk(rel, entry)
    return found


def _roles_requiring_condition_check() -> dict[str, set[str]]:
    """``{terraform role name: {tables it must hold ConditionCheckItem on}}``,
    derived entirely from source."""
    methods = _condition_check_methods()
    required: dict[str, set[str]] = {}
    for role, (module, entries) in HANDLER_ENTRY_POINTS.items():
        tables: set[str] = set()
        for entry in entries:
            for method in _methods_reachable_from(module, entry) & methods.keys():
                tables.add(methods[method])
        if tables:
            required[role] = tables
    return required


def _policies_for_role(role: str) -> str:
    """Every IAM policy attached to one role, across EVERY .tf file, joined and
    comment-free.

    ACROSS EVERY FILE, because a role's grants are deliberately split: the sync
    role's catalog write and its authority-table read are separate resources,
    and Task 24 added the authority's policy-input reads as two more statements.
    A pin reading one policy block would be blind to a grant in the next one.
    """
    chunks = []
    for path in sorted(TERRAFORM_DIR.glob("*.tf")):
        text = _no_comments(path.read_text())
        for match in re.finditer(r'resource "aws_iam_role_policy" "(\w+)"', text):
            block = text.split(match.group(0), maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
            if re.search(rf"aws_iam_role\.{role}\.(id|name)\b", block):
                chunks.append(block)
    return "\n".join(chunks)


def _condition_check_tables_granted(role: str) -> set[str]:
    """Which tables this role actually holds ``dynamodb:ConditionCheckItem`` on.

    Statement-bounded: each statement is judged by its OWN Resource list, so the
    action granted on one table can never read as granted on another.
    """
    granted: set[str] = set()
    for chunk in _policies_for_role(role).split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if '"dynamodb:ConditionCheckItem"' not in statement:
            continue
        granted.update(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))
    return granted


def test_the_condition_check_derivation_finds_the_known_transactions():
    """A VACUITY GUARD, and it earns its place twice over.

    The derivation below is four AST walks deep. If a refactor broke any of
    them it would return an empty requirement set and every assertion in the
    next test would pass while checking nothing -- which is exactly the shape
    that let the first two occurrences of this defect ship.

    So the KNOWN facts are asserted first: the two store methods the
    coordinator verified by hand, the tables they act on, and the three roles
    that reach them. If the walk stops finding these, the pin is broken and
    says so rather than going quietly green.
    """
    methods = _condition_check_methods()

    # Verified by hand at entitlement_store.py:1623 and :2167.
    assert methods.get("reserve_expiry") == "github_entitlements", methods
    assert methods.get("revoke_grant") == "github_entitlements", methods
    # And the authority table's pair, which Task 24 already fixed.
    assert methods.get("claim_intent_for_execution") == "github_authority", methods
    assert methods.get("issue_authorization_generation") == "github_authority", methods

    required = _roles_requiring_condition_check()
    assert required.get("github_grant_worker_exec") == {"github_entitlements"}, required
    assert required.get("github_revoke_worker_exec") == {"github_entitlements"}, required
    assert required.get("github_reconciliation_exec") == {"github_entitlements"}, required
    assert required.get("github_authority_exec") == {"github_authority"}, required

    # AND THE NEGATIVE HALF, which is what keeps this least-privilege. These
    # five reach no ConditionCheck, and a module-level closure walk would have
    # wrongly said four of them did -- see _methods_reachable_from.
    for role in (
        "github_sync_exec",
        "github_broker_grant_exec",
        "github_broker_revoke_exec",
        "github_broker_sync_exec",
    ):
        assert role not in required, f"{role} should not need ConditionCheckItem: {required}"


def test_every_role_running_a_condition_check_holds_the_action_for_it():
    """**THE PIN THAT WOULD HAVE CAUGHT THIS.**

    For each role: if the code that role's handler can reach builds a
    ``ConditionCheck`` on a table, the role must hold
    ``dynamodb:ConditionCheckItem`` on that table. Derived from the AST, so a
    ConditionCheck added in a later task fails HERE instead of failing in
    production -- which is the only place it can fail, because moto authorizes
    the action whether or not IAM grants it.

    Comments stripped and every statement bounded to its own Resource list,
    per the standing rules at the top of this module.
    """
    for role, tables in sorted(_roles_requiring_condition_check().items()):
        granted = _condition_check_tables_granted(role)
        missing = tables - granted
        assert not missing, (
            f"{role} runs a transaction with a ConditionCheck on {sorted(missing)} "
            f"but holds dynamodb:ConditionCheckItem only on {sorted(granted)}. "
            "AWS refuses the ENTIRE transaction; moto authorizes it, so no "
            "Python test can see this."
        )


def test_the_action_is_not_granted_to_a_role_that_runs_no_condition_check():
    """LEAST PRIVILEGE, THE OTHER DIRECTION. The previous test is satisfied by
    granting the action everywhere, so this forbids that: a role holding
    ``ConditionCheckItem`` on a table it never ConditionChecks is an unused
    standing capability, and this file's whole design is that an unused grant
    is a defect rather than harmless slack.
    """
    required = _roles_requiring_condition_check()
    for role in sorted(HANDLER_ENTRY_POINTS):
        granted = _condition_check_tables_granted(role)
        surplus = granted - required.get(role, set())
        assert not surplus, f"{role} holds ConditionCheckItem on {sorted(surplus)} but never uses it"


# ---------------------------------------------------------------------------
# 6. QUEUE-AGE ALARMS ON THE MAIN QUEUES (fix round 1)
# ---------------------------------------------------------------------------
#
# Before this round the only alarms on this lane's queues were DLQ DEPTH,
# which fires when redrive has already given up. Nothing watched the MAIN
# queues, so a message never consumed AT ALL -- a deleted event source
# mapping, a throttled worker, a function stuck mid-update, an image whose
# handler cannot import -- paged nobody. For the revoke queue that is access
# outliving its expiry with no signal anywhere.

#: Queue resource -> its alarm resource. Both queues, deliberately: the revoke
#: one is the safety-critical half, and pinning only that one would leave the
#: grant lane's silent-stall unwatched.
QUEUE_AGE_ALARMS = {
    "github_revoke": "github_revoke_queue_age",
    "github_grant": "github_grant_queue_age",
}


def _alarm_block(name: str) -> str:
    return _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_metric_alarm", name))


def test_both_main_queues_have_an_age_alarm_pointed_at_the_right_queue():
    """An alarm on the wrong queue reads as coverage and is worse than none.

    So the dimension is checked against each queue's OWN resource reference,
    inside the alarm's own comment-free block -- not by finding the queue name
    somewhere in the file.
    """
    for queue, alarm in QUEUE_AGE_ALARMS.items():
        block = _alarm_block(alarm)

        assert 'metric_name         = "ApproximateAgeOfOldestMessage"' in block, alarm
        assert 'namespace           = "AWS/SQS"' in block, alarm
        assert f"QueueName = aws_sqs_queue.{queue}[0].name" in block, alarm
        # It must actually notify a human. ops_email is the human-facing topic;
        # the alerts topic has no human subscriber, and an unexpired GitHub
        # grant must reach one.
        assert "alarm_actions       = [aws_sns_topic.ops_email.arn]" in block, alarm
        # An empty queue emits NO datapoints, so the CloudWatch default
        # ("missing") would leave the alarm permanently in INSUFFICIENT_DATA --
        # which looks identical to healthy on a dashboard and never fires.
        assert 'treat_missing_data  = "notBreaching"' in block, alarm
        assert 'comparison_operator = "GreaterThanThreshold"' in block, alarm


def test_the_age_threshold_is_derived_from_the_queue_redrive_bounds():
    """THE THRESHOLD IS NOT A ROUND NUMBER, and this derives it rather than
    restating it.

    Each queue's visibility timeout is 240 and its maxReceiveCount is 5, so a
    message being actively RETRIED reaches the DLQ after at most 5 x 240 =
    1200 seconds. A message still on the MAIN queue older than that was
    therefore never being retried -- it was never received, which is the
    condition these alarms exist to catch.

    Deriving the product from the queue declarations means raising either the
    visibility timeout or the receive count without revisiting the alarm fails
    HERE. A hardcoded 1200 in the test would silently become wrong instead.
    """
    for queue, alarm in QUEUE_AGE_ALARMS.items():
        queue_block = _no_comments(_block(_github_jit_tf(), "aws_sqs_queue", queue))
        visibility = int(re.search(r"visibility_timeout_seconds\s*=\s*(\d+)", queue_block).group(1))
        receives = int(re.search(r"maxReceiveCount\s*=\s*(\d+)", queue_block).group(1))

        alarm_block = _alarm_block(alarm)
        threshold = int(re.search(r"threshold\s*=\s*(\d+)", alarm_block).group(1))
        assert threshold == visibility * receives, (
            f"{alarm} threshold {threshold} != {visibility} x {receives} "
            "-- the redrive bound moved and the alarm did not"
        )

        # TWO periods, not one. Age is a continuous gauge rather than a
        # discrete event (unlike a dead-lettered message, where ONE is an
        # incident), so a single elevated datapoint during a deploy that
        # re-creates a mapping must not page.
        assert "evaluation_periods  = 2" in alarm_block, alarm


def test_the_age_alarms_survive_both_intake_kill_switches():
    """The same separation property §2 defends, applied to the alarms.

    An operator pulling the intake or grant kill switch during an incident
    must not also blind themselves to a queue that has stopped draining. And
    the GRANT queue's alarm is gated only by the master switch DELIBERATELY,
    even though its consumer is grant-gated: with granting paused, a grant
    queue whose oldest message keeps aging is exactly the thing an operator
    needs to see.
    """
    for alarm in QUEUE_AGE_ALARMS.values():
        block = _alarm_block(alarm)
        assert "flag_github_jit_accept_requests" not in block, alarm
        assert "flag_github_jit_grant_enabled" not in block, alarm
        # And it must still be CREATED -- a deleted alarm satisfies the two
        # checks above vacuously.
        assert "count = var.flag_github_jit_workers_enabled ? 1 : 0" in block, alarm


def test_the_admin_gate_stays_a_leaf():
    """``src/security/admin_gate.py`` imports NOTHING first-party, and that is
    its entire reason for existing.

    THE DEFECT THIS PREVENTS RECURRING. The shared ``require_admin`` guard used
    to live in ``admin_authoring``. Importing it from
    ``github_jit.authority.resolve_entitlement_review`` dragged that module's
    closure -- ``core.audit``, and ``core.oauth_store`` via ``web_ingress`` --
    into the GitHub AUTHORITY Lambda, which does not set AUDIT_LOG_TABLE or the
    three OAUTH_* variables. ``get_table_name`` answers a missing variable with
    a DEFAULT table name rather than raising, so the runtime symptom is an
    authority that refuses every request while reporting that the intent does
    not exist.

    ``test_the_authority_environment_covers_every_variable_its_code_reads``
    already fails on that, but only AFTER the closure has regrown. This pin
    names the invariant directly, so the next person to add an import here is
    told what it costs rather than being sent to debug a table-name mismatch.

    A LAZY IMPORT WOULD NOT SATISFY THIS, deliberately: ``first_party_imports``
    walks the whole AST, because the handlers do nearly all of their importing
    inside functions. A function-local import is still an edge in the closure,
    so the assertion is on the whole tree too.
    """
    import ast

    tree = ast.parse((SRC_DIR / "security" / "admin_gate.py").read_text())
    imports = first_party_imports(tree)

    assert imports == set(), (
        "src/security/admin_gate.py must import nothing first-party -- it exists "
        "to give github_jit.authority the admin guard WITHOUT the store layer "
        f"that comes with admin_authoring. Found: {sorted(imports)}"
    )

    # The control: the scan is capable of finding an import, so the emptiness
    # above is a fact about this module rather than a broken walk.
    assert first_party_imports(ast.parse((SRC_DIR / "security" / "admin_authoring.py").read_text())), (
        "the import scan found nothing in admin_authoring either -- it has gone blind"
    )


def test_the_console_permissions_module_stays_a_leaf():
    """``src/security/console_permissions.py`` imports NOTHING first-party: the
    boundary Lambda and the api both read it, and neither may inherit the
    other's closure. The scan is over the whole AST, so a function-local import
    counts too."""
    import ast

    imports = first_party_imports(ast.parse((SRC_DIR / "security" / "console_permissions.py").read_text()))

    assert imports == set(), (
        f"src/security/console_permissions.py must import nothing first-party. Found: {sorted(imports)}"
    )

    # The control: the scan can find an import, so the emptiness above is real.
    assert first_party_imports(ast.parse("from src.core import flags\n")), "the import scan has gone blind"


def test_the_boundary_never_imports_the_followup_nudge_module():
    """TASK 19a CARRY (Task 19b). ``src/github_jit/followup_nudge.py``'s own
    docstring says the boundary must NEVER import it: the boundary's self-
    invoke (``_invoke_followup``, ``app_identity_boundary.py``) addresses
    itself via ``AWS_LAMBDA_FUNCTION_NAME``, and the boundary deliberately
    omits ``SLACK_GATEWAY_FUNCTION_NAME`` as a recursion tripwire (CLAUDE.md /
    global.md). Importing the nudge module into the boundary would either
    require adding that variable back (undoing the tripwire) or leave
    ``nudge`` unable to resolve its own function name.

    THE WHOLE CLOSURE, not just the boundary's own module-level imports:
    ``import_closure`` walks every first-party module transitively reachable
    from the handler, including function-local imports several modules deep
    (the same shape ``test_the_admin_gate_stays_a_leaf`` above pins for a
    different module) -- a later task threading the nudge in through, say, a
    dispatch helper the boundary also imports would be caught here just as
    surely as a direct ``from src.github_jit import followup_nudge`` in the
    handler itself.
    """
    closure, _ = import_closure("app_identity_boundary.py", ("github_jit/", "core/", "security/"))

    assert "github_jit/followup_nudge.py" not in closure, (
        "src/app_identity_boundary.py's import closure now reaches followup_nudge.py -- "
        "the boundary must self-invoke through AWS_LAMBDA_FUNCTION_NAME, never through this module"
    )

    # The control: the scan is capable of finding a github_jit module in the
    # boundary's closure at all, so the absence above is a fact about
    # followup_nudge specifically, not a walk that stops short of github_jit/.
    assert any(rel.startswith("github_jit/") for rel in closure), (
        "the closure scan found no github_jit/ module in the boundary's closure at all -- it has gone blind"
    )
