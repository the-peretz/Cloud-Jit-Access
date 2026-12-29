"""Terraform contract tests for the Phase 6 SCIM + policy stack.

Parse the .tf sources rather than running terraform, matching
tests/test_terraform_api.py. These catch exactly the failures that are painful
at apply time: a missing GSI that turns eligibility into a scan, an IAM gap that
makes the cross-function invoke fail only in production, a table name that
disagrees with src/config.py's default so the Lambda silently reads an empty
table.

THE THREE CRITICAL WIRINGS. ``src/services/scim_deprovision.py`` reads
``REVOKE_LAMBDA_NAME`` from the environment and raises ``RuntimeError`` when it
is unset. Every SCIM router wraps ``enqueue_scim_deprovision`` in a bare
``try/except`` **by design** -- the SCIM response must never depend on the
sweep -- so an unwired env var, a missing ``lambda:InvokeFunction`` grant, or a
revoke Lambda that cannot read the SCIM tables all produce the SAME observable
outcome: the IdP gets its 200/204, and offboarding silently never runs. No
Python test can see it and no error reaches the IdP. These three classes are
therefore pinned here, each by a test that fails if the wiring is removed:

  1. ``TestRevokeLambdaNameWiring`` -- the env var, on the API function, by name.
  2. ``TestApiCanInvokeTheRevokeFunction`` -- the cross-function grant, scoped to
     the api_policy block so ``lambda_exec``'s unrelated self-invoke grant
     cannot satisfy it.
  3. ``TestRevokeRoleCanReadTheScimAndPolicyTables`` -- the worker's table reads,
     scoped to the lambda_exec_policy block.
"""

import re
from pathlib import Path

TERRAFORM_DIR = Path(__file__).parents[1] / "infrastructure" / "terraform"

#: The four tables this phase introduces, in dynamodb.tf resource-name form.
NEW_TABLES = ("scim_tokens", "scim_users", "scim_groups", "role_policies")


def _read(name: str) -> str:
    return (TERRAFORM_DIR / name).read_text()


def _table_block(name: str) -> str:
    """One ``aws_dynamodb_table`` body, bounded by the next table resource.

    Bounded on purpose: an unbounded split would run to EOF and let a LATER
    table's GSI or attribute satisfy an assertion about this one.
    """
    dynamodb = _read("dynamodb.tf")
    after = dynamodb.split(f'resource "aws_dynamodb_table" "{name}"', maxsplit=1)[1]
    return after.split('resource "aws_dynamodb_table"', maxsplit=1)[0]


def _lambda_function_block(file_name: str, name: str) -> str:
    """One ``aws_lambda_function`` body, bounded by the next resource."""
    source = _read(file_name)
    after = source.split(f'resource "aws_lambda_function" "{name}"', maxsplit=1)[1]
    return after.split("\nresource ", maxsplit=1)[0]


def _iam_policy_block(name: str) -> str:
    """One ``aws_iam_role_policy`` body, bounded by the next resource of any kind."""
    iam = _read("iam.tf")
    after = iam.split(f'resource "aws_iam_role_policy" "{name}"', maxsplit=1)[1]
    return after.split("\nresource ", maxsplit=1)[0]


def _env_vars(block: str) -> dict[str, str]:
    """The environment variables ASSIGNED in a lambda block, comments excluded.

    A bare substring check would be satisfied by a comment merely *naming* the
    variable -- which is exactly how these blocks explain why a variable is
    deliberately absent, so the negative assertions need the assignment set.
    """
    variables = {}
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        name = name.strip()
        if re.fullmatch(r"[A-Z0-9_]+", name):
            variables[name] = value.strip()
    return variables


def _statements_granting(policy: str, action: str) -> list[str]:
    """Every statement in ``policy`` whose Action list contains ``action``.

    Same idiom as tests/test_terraform_security.py: split on the statement
    opener so a statement is judged by its OWN Resource list, never by the
    next statement's.
    """
    matches = []
    for chunk in policy.split("\n      {"):
        statement = chunk.split("\n      }", maxsplit=1)[0]
        if f'"{action}"' in statement:
            matches.append(statement)
    return matches


class TestScimUsersTable:
    def test_key_schema(self):
        block = _table_block("scim_users")
        assert 'name         = "CloudAccess-ScimUsers"' in block
        assert 'hash_key     = "scim_id"' in block
        assert 'billing_mode = "PAY_PER_REQUEST"' in block

    def test_email_index_gsi_exists_and_is_keyed_on_email(self):
        """Without this GSI, every eligibility check becomes a table scan --
        on the request hot path. src/services/dynamo.query_scim_user_item_by_email
        names ``email-index`` literally, so the name is part of the contract."""
        block = _table_block("scim_users")
        gsi = block.split('name            = "email-index"', maxsplit=1)[1]
        assert 'hash_key        = "email"' in gsi
        assert 'projection_type = "ALL"' in gsi

    def test_email_attribute_is_declared(self):
        """A GSI key must have a matching attribute block or apply fails."""
        block = _table_block("scim_users")
        assert 'name = "email"' in block
        assert 'type = "S"' in block

    def test_point_in_time_recovery_and_encryption(self):
        block = _table_block("scim_users")
        assert "point_in_time_recovery" in block
        assert "server_side_encryption" in block

    def test_name_matches_the_code_default(self):
        from src.config import TABLE_DEFAULTS

        assert f'name         = "{TABLE_DEFAULTS["scim_users"]}"' in _table_block("scim_users")


class TestScimGroupsTable:
    def test_key_schema_and_name_match_the_code_default(self):
        from src.config import TABLE_DEFAULTS

        block = _table_block("scim_groups")
        assert f'name         = "{TABLE_DEFAULTS["scim_groups"]}"' in block
        assert 'hash_key     = "scim_id"' in block

    def test_has_pitr(self):
        assert "point_in_time_recovery" in _table_block("scim_groups")

    def test_has_no_gsi(self):
        """core.policy_store.get_scim_group_ids reads this table by key (BatchGetItem).
        A GSI here would be dead config nothing queries."""
        assert "global_secondary_index" not in _table_block("scim_groups")


class TestRolePoliciesTable:
    def test_key_schema_is_the_composite_policy_id(self):
        """A deterministic PK is what makes the ruleset document a single
        GetItem and no GSI: it lives under the reserved key ``"ruleset"``,
        and ``dynamo.get_role_policy_item`` reads ``Key={"policy_id": ...}``.
        """
        from src.config import TABLE_DEFAULTS

        block = _table_block("role_policies")
        assert f'name         = "{TABLE_DEFAULTS["role_policies"]}"' in block
        assert 'hash_key     = "policy_id"' in block

    def test_has_no_gsi(self):
        """If a GSI appears here, the ruleset document stopped being a single
        point read by its reserved key."""
        assert "global_secondary_index" not in _table_block("role_policies")

    def test_has_pitr(self):
        """A policy row is the access-control decision itself; losing the table
        silently reopens every policied role (no policy == open)."""
        assert "point_in_time_recovery" in _table_block("role_policies")


class TestScimTokensTable:
    def test_key_schema_and_pitr(self):
        from src.config import TABLE_DEFAULTS

        block = _table_block("scim_tokens")
        assert f'name         = "{TABLE_DEFAULTS["scim_tokens"]}"' in block
        assert 'hash_key     = "token_id"' in block
        assert "server_side_encryption" in block
        assert "point_in_time_recovery" in block


class TestTablesMatchTheCodeDefaults:
    def test_every_new_table_resource_name_matches_config(self):
        """One assertion per table beats four scattered ones for the failure
        that actually happens: a rename in src/config.py that terraform never
        learns about, so the Lambda reads a different (empty) table."""
        from src.config import TABLE_DEFAULTS, TABLE_MAP

        for table in NEW_TABLES:
            assert f'name         = "{TABLE_DEFAULTS[table]}"' in _table_block(table), (
                f"dynamodb.tf's {table} name disagrees with TABLE_DEFAULTS"
            )
            assert table in TABLE_MAP


# --- The three critical wirings ------------------------------------------
#
# See the module docstring. Each of the three classes below fails if its
# wiring is deleted; without them, offboarding dies silently in production.


class TestRevokeLambdaNameWiring:
    """Critical wiring 1 of 3.

    ``REVOKE_LAMBDA_NAME`` has NO runtime default (unlike
    ``AWS_LAMBDA_FUNCTION_NAME``, which Lambda provides, and
    ``SELF_INVOKE_QUALIFIER``, which defaults to "live" in code). Unset, every
    ``enqueue_scim_deprovision`` raises RuntimeError, which the routers swallow.
    """

    def test_the_api_function_carries_revoke_lambda_name(self):
        block = _lambda_function_block("api_v1.tf", "api")
        assert "REVOKE_LAMBDA_NAME" in _env_vars(block), (
            "src/services/scim_deprovision.py reads REVOKE_LAMBDA_NAME on the "
            "API Lambda; without it every de-provision enqueue raises."
        )

    def test_it_points_at_the_revoke_function_by_NAME_not_arn(self):
        """``enqueue_scim_deprovision`` passes it as boto3's ``FunctionName``
        alongside a SEPARATE ``Qualifier=``. A qualified ARN plus a Qualifier
        is rejected by the Lambda API, so the ARN form is wrong here even
        though it looks interchangeable.

        Release-engineering Plan 3 Task 7: revoke now has a ``live`` alias,
        and this variable was repointed to the ALIAS's function_name (a
        resource reference, byte-identical string to the bare function's --
        an alias never renames its function). Still the NAME, not the ARN:
        the Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live") the
        caller already sends alongside it is what actually routes the
        invoke; this value only ever had to keep being the bare name.
        """
        block = _lambda_function_block("api_v1.tf", "api")
        value = _env_vars(block)["REVOKE_LAMBDA_NAME"]
        assert value == "aws_lambda_alias.revoke_live.function_name", value

    def test_the_qualifier_matches_a_qualifier_that_exists_on_the_targets(self):
        """``enqueue_scim_deprovision``, ``enqueue_grant_reconciliation``, and
        ``enqueue_submission_delivery`` all send
        ``Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live")``, and ONE
        env var governs all three.

        CORRECTED (Task 8 review, finding C2): ``api``'s ``live`` alias is
        NOT new here -- it has existed since 4eb16d1/d146181, live in
        production since 4f05f59 (MEMORY.md). The ``"$LATEST"`` pin existed
        because ONE of the three targets this qualifier reaches -- ``revoke``,
        the ``enqueue_scim_deprovision`` cross-invoke target -- had no alias
        of its own until Task 7. Task 7 gave ``revoke`` a ``live`` alias but
        deliberately deferred flipping this variable, since doing so also
        changes the qualifier on the other two (self-invoke) targets, an
        unverified runtime behavior change out of that task's scope (its
        review, §5/M2).

        Task 8 completes that deferred flip: with api's own Provisioned
        Concurrency now on the VERSION CodeDeploy shifts rather than the
        alias, leaving this at "$LATEST" would be a PERMANENT gap outside
        CodeDeploy's rollback (the same failure class Task 7's review (I0)
        identified for revoke's cross-invoke) -- not merely a canary-window
        question. See api_v1.tf's own comment on this variable.
        """
        variables = _env_vars(_lambda_function_block("api_v1.tf", "api"))
        assert "SELF_INVOKE_QUALIFIER" in variables
        assert variables["SELF_INVOKE_QUALIFIER"] == '"live"'

    def test_the_revoke_function_now_has_an_alias(self):
        """Release-engineering Plan 3 Task 7 gave revoke a `live` alias
        (aws_lambda_alias.revoke_live, lambda.tf), owned by CodeDeploy --
        formerly this test (as test_the_revoke_function_still_has_no_alias)
        asserted the opposite and was the pin the qualifier reasoning above
        depended on. Renamed and inverted rather than deleted: a reviewer
        landing a FUTURE change to revoke's alias should still find a test
        here confirming which functions are aliased, not silence.

        Widened for the api Lambda's own ``live`` alias (feat/api-lambda-pc):
        api has one (``aws_lambda_alias.api_live`` in api_v1.tf, mirroring
        ``aws_lambda_alias.main_live``), so the aliased set is checked across
        BOTH lambda.tf and api_v1.tf and the assertion is now
        {"main", "api", "revoke"}.
        """
        aliased = set()
        for source in ("lambda.tf", "api_v1.tf"):
            for chunk in _read(source).split('resource "aws_lambda_alias"')[1:]:
                body = chunk.split("\nresource ", maxsplit=1)[0]
                aliased.update(re.findall(r"aws_lambda_function\.(\w+)\.function_name", body))
        assert aliased == {"main", "api", "revoke"}, aliased

    def test_main_is_not_given_the_qualifier_override(self):
        """main DOES have a live alias and self-invokes through it, so the
        code default of "live" is correct there. Setting "$LATEST" on main
        would silently route its lazy self-invoke past provisioned concurrency."""
        block = _lambda_function_block("lambda.tf", "main")
        assert "SELF_INVOKE_QUALIFIER" not in _env_vars(block)


class TestApiCanInvokeTheRevokeFunction:
    """Critical wiring 2 of 3.

    A CROSS-function invoke, not a self-invoke: the API Lambda calls the revoke
    Lambda. Scoped to the api_policy block deliberately -- ``lambda_exec``
    already grants ``lambda:InvokeFunction`` for the bot's lazy self-invoke and
    ``scheduler_policy`` grants it too, so a whole-file substring check would
    pass with the API grant deleted.
    """

    def test_api_policy_grants_invoke_on_the_revoke_function(self):
        """UNBLOCKED in task 14b and now load-bearing.

        This was pinned as a strict xfail because granting the invoke flipped
        four shipped set-equality assertions in tests/test_terraform_security.py
        that task 14 was not permitted to edit. Those four were widened
        deliberately (never relaxed into denylists or substring checks), so the
        grant exists and this asserts it for real.
        """
        api_policy = _iam_policy_block("api_policy")
        statements = _statements_granting(api_policy, "lambda:InvokeFunction")
        assert statements, (
            "api_policy must grant lambda:InvokeFunction; without it "
            "enqueue_scim_deprovision gets AccessDenied and offboarding "
            "silently never runs."
        )
        targets = set()
        for statement in statements:
            targets.update(re.findall(r"aws_lambda_function\.(\w+)\.arn", statement))
        assert "revoke" in targets, targets

    def test_the_invoke_grant_covers_the_qualified_call(self):
        """The unqualified ARN alone would be an AccessDenied.

        enqueue_scim_deprovision always passes Qualifier=SELF_INVOKE_QUALIFIER
        ("$LATEST" for the API, since revoke has no alias). Lambda authorizes
        Invoke by matching the policy Resource against BOTH FunctionName and
        Qualifier, so a policy naming only the unqualified ARN DENIES a
        qualified call -- reproducing the exact silent failure this whole class
        exists to prevent, while every other test here still passed, because
        they only check WHICH function is named.
        """
        api_policy = _iam_policy_block("api_policy")
        statements = _statements_granting(api_policy, "lambda:InvokeFunction")
        assert any('"${aws_lambda_function.revoke.arn}:*"' in statement for statement in statements), (
            "the invoke grant must include the qualified "
            '"${aws_lambda_function.revoke.arn}:*" form, or the '
            "Qualifier-carrying invoke is denied"
        )

    def test_api_policy_grants_the_self_invoke_the_approve_path_needs(self):
        """TASK 15b -- a PRE-EXISTING PHASE 4 BUG, not new Phase 6 surface.

        ``services/grant_reconciliation.enqueue_grant_reconciliation`` invokes
        ``AWS_LAMBDA_FUNCTION_NAME`` -- i.e. the API function itself -- and
        ``core/approvals.py`` reaches it (~725, ~1053) from the API approve path
        via ``src/api/routers/admin_actions.py`` and ``src/api/mcp_tools.py``.
        api_policy granted invoke only on the revoke function, so that call has
        been AccessDenied in production since Phase 4.

        It is the same silent-failure shape as the SCIM case this class was
        built around, which is why it went unnoticed: the caller swallows the
        failure, the approve still answers 200, and the reconciliation simply
        never runs. ``test_the_invoke_grant_never_reaches_the_bot_function``
        below already reasoned this out -- it deliberately refused a
        ``{"revoke"}`` set-equality precisely so writing this grant would not
        deadlock against a shipped assertion.
        """
        api_policy = _iam_policy_block("api_policy")
        statements = _statements_granting(api_policy, "lambda:InvokeFunction")
        targets = set()
        for statement in statements:
            targets.update(re.findall(r"aws_lambda_function\.(\w+)\.arn", statement))
        assert "api" in targets, (
            "api_policy must grant lambda:InvokeFunction on the API's OWN "
            "function ARN; without it enqueue_grant_reconciliation is "
            f"AccessDenied on every API approve. Got: {sorted(targets)}"
        )

    def test_the_self_invoke_grant_covers_the_qualified_call(self):
        """The unqualified ARN alone would be an AccessDenied -- Task 14b's
        lesson, applied to the self-invoke.

        ``enqueue_grant_reconciliation`` passes
        ``Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live")``, and
        api_v1.tf sets that to ``"$LATEST"`` for this function (it has no
        alias). Lambda authorizes Invoke by matching the policy Resource
        against BOTH FunctionName and Qualifier, so a policy naming only the
        unqualified ARN DENIES the qualified call -- the grant would look
        present in review and in the sibling test above while still failing
        every time, which is exactly the trap Task 14b hit on the revoke ARN.
        """
        api_policy = _iam_policy_block("api_policy")
        statements = _statements_granting(api_policy, "lambda:InvokeFunction")
        assert any('"${aws_lambda_function.api.arn}:*"' in statement for statement in statements), (
            "the invoke grant must include the qualified "
            '"${aws_lambda_function.api.arn}:*" form, or the '
            "Qualifier-carrying self-invoke is denied"
        )

    def test_the_invoke_grant_never_reaches_the_bot_function(self):
        """Least privilege on a grant this task is blocked from writing.

        Deliberately NOT a set-equality allowlist. The API has TWO legitimate
        invoke targets, not one: the revoke function (the SCIM de-provision
        cross-invoke) and ITSELF -- ``core.approvals`` calls
        ``enqueue_grant_reconciliation``, which self-invokes
        ``AWS_LAMBDA_FUNCTION_NAME``, and the API approve path reaches it via
        ``src/api/routers/admin_actions.py`` and ``src/api/mcp_tools.py``. A
        ``{"revoke"}`` allowlist over a statement written by a later task would
        be a landmine, so this pins the property that actually matters: no
        wildcard, and never the Slack bot function -- an invoke grant on ``main``
        would let an API bug drive the Slack handler.

        Passes vacuously today because the statement does not exist yet (see the
        xfail above); it becomes load-bearing the moment it does.
        """
        api_policy = _iam_policy_block("api_policy")
        for statement in _statements_granting(api_policy, "lambda:InvokeFunction"):
            assert 'Resource = "*"' not in statement
            targets = set(re.findall(r"aws_lambda_function\.(\w+)\.arn", statement))
            assert "main" not in targets, targets


class TestRevokeRoleCanReadTheScimAndPolicyTables:
    """Critical wiring 3 of 3.

    The sweep runs on the revoke Lambda: ``process_scim_deprovision`` reads the
    SCIM user row (GetItem), ``core.policies`` resolves the policy (GetItem on
    role_policies) and intersects against live groups (Scan on scim_groups).
    Missing any of these is an AccessDenied inside the worker -- after the SCIM
    response already went out, so nothing surfaces it to the IdP.

    Scoped to ``lambda_exec_policy``: that role is shared by the main and revoke
    Lambdas (both set ``role = aws_iam_role.lambda_exec.arn`` in lambda.tf), so
    there is no separate revoke role to assert against. Granting the reads here
    also correctly covers main, which enforces eligibility at submit.
    """

    def test_lambda_exec_can_read_all_three_worker_tables(self):
        policy = _iam_policy_block("lambda_exec_policy")
        for table in ("scim_users", "scim_groups", "role_policies"):
            assert f"aws_dynamodb_table.{table}.arn" in policy, table

    def test_lambda_exec_can_query_the_email_index(self):
        """A GSI needs its own ARN in the resource list -- the table ARN alone
        does not grant Query on the index, and core.policies resolves the
        requester through email-index on every policied check."""
        policy = _iam_policy_block("lambda_exec_policy")
        assert "${aws_dynamodb_table.scim_users.arn}/index/*" in policy

    def test_the_worker_tables_are_granted_read_only(self):
        """The sweep only READS these three: it revokes grants (access_requests,
        already granted) and emits audit rows. No SCIM mutation happens on the
        revoke Lambda, so a write grant here would be unearned."""
        policy = _iam_policy_block("lambda_exec_policy")
        for action in (
            "dynamodb:PutItem",
            "dynamodb:UpdateItem",
            "dynamodb:DeleteItem",
            "dynamodb:BatchWriteItem",
        ):
            for statement in _statements_granting(policy, action):
                tables = set(re.findall(r"aws_dynamodb_table\.(\w+)\.arn", statement))
                overreach = tables & {"scim_users", "scim_groups", "role_policies"}
                assert not overreach, (
                    f"{action} must not be granted on {sorted(overreach)}: the "
                    "revoke Lambda only reads the SCIM and policy tables."
                )

    def test_the_worker_read_grant_does_not_include_scim_tokens(self):
        """Token verification happens on the API Lambda alone. The worker never
        authenticates anything, so it has no business reading token material."""
        policy = _iam_policy_block("lambda_exec_policy")
        assert "aws_dynamodb_table.scim_tokens.arn" not in policy


class TestLeastPrivilegeAcrossRoles:
    def test_no_role_gets_a_wildcard_on_dynamodb(self):
        """A ``Resource = "*"`` on a dynamodb statement would grant every table
        at once and make every allowlist test in this repo vacuous."""
        for name in ("lambda_exec_policy", "api_policy"):
            policy = _iam_policy_block(name)
            for action in ("dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"):
                for statement in _statements_granting(policy, action):
                    assert 'Resource = "*"' not in statement, name

    def test_the_new_tables_are_never_granted_by_bare_arn_wildcard(self):
        iam = _read("iam.tf")
        assert "CloudAccess-Scim*" not in iam
        assert "table/CloudAccess-*" not in iam


class TestLambdaEnvironmentWiring:
    def test_the_api_function_carries_every_new_table_name(self):
        """The API serves /scim/* (tokens, users, groups) and reads policies for
        eligibility and picker filtering, so it binds all four."""
        variables = _env_vars(_lambda_function_block("api_v1.tf", "api"))
        for var in (
            "SCIM_TOKENS_TABLE",
            "SCIM_USERS_TABLE",
            "SCIM_GROUPS_TABLE",
            "ROLE_POLICIES_TABLE",
        ):
            assert var in variables, var

    def test_the_api_table_vars_reference_the_terraform_resources(self):
        """Not string literals: src/config.py's TABLE_DEFAULTS would resolve the
        same names, so a literal happens to work -- and silently decouples the
        Lambda from the resource, surviving a rename as a Lambda pointed at a
        table that no longer exists."""
        variables = _env_vars(_lambda_function_block("api_v1.tf", "api"))
        for var, table in (
            ("SCIM_TOKENS_TABLE", "scim_tokens"),
            ("SCIM_USERS_TABLE", "scim_users"),
            ("SCIM_GROUPS_TABLE", "scim_groups"),
            ("ROLE_POLICIES_TABLE", "role_policies"),
        ):
            assert variables[var] == f"aws_dynamodb_table.{table}.name", var

    def test_the_revoke_function_has_the_worker_table_vars(self):
        """The worker runs THERE, so it needs the tables it reads. No
        SCIM_TOKENS_TABLE: it never authenticates a SCIM caller."""
        variables = _env_vars(_lambda_function_block("lambda.tf", "revoke"))
        for var in ("SCIM_USERS_TABLE", "SCIM_GROUPS_TABLE", "ROLE_POLICIES_TABLE"):
            assert var in variables, var
        assert "SCIM_TOKENS_TABLE" not in variables

    def test_the_revoke_function_has_the_reconciliation_scheduler_vars(self):
        """The scheduled-expiry path (app_revoke.py) re-queues grant
        reconciliation for requests that can be at reconciliation_generation
        >= 1, which enqueue_grant_reconciliation schedules via a delayed
        one-shot EventBridge Scheduler schedule targeting the main Lambda's
        :live alias. Without these two vars that path falls back to
        invoking THIS function with a "live" qualifier that does not exist
        on revoke, which lambda_exec's IAM would deny anyway -- a silent
        no-op exactly like the SCIM wiring gaps this test class exists to
        catch."""
        variables = _env_vars(_lambda_function_block("lambda.tf", "revoke"))
        assert variables["MAIN_LAMBDA_ALIAS_ARN"] == (
            '"arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:live"'
        )
        assert variables["SCHEDULER_ROLE_ARN"] == "aws_iam_role.scheduler_role.arn"

    def test_the_main_function_has_the_eligibility_table_vars(self):
        """The Slack Lambda enforces eligibility at submit
        (submission_delivery._resolve_submission_snapshot -> core.policies), so
        it reads the policy table and both SCIM tables. Omitting these does not
        fail loudly: get_table_name falls back to TABLE_DEFAULTS, the real table
        resolves, and AWS answers AccessDenied -- which core.policies catches and
        turns into a DENIAL. Every policied Slack request would be refused."""
        variables = _env_vars(_lambda_function_block("lambda.tf", "main"))
        for var in ("SCIM_USERS_TABLE", "SCIM_GROUPS_TABLE", "ROLE_POLICIES_TABLE"):
            assert var in variables, var
        assert "SCIM_TOKENS_TABLE" not in variables


class TestScimRouting:
    def test_the_scim_path_reaches_the_api_function(self):
        """JumpCloud posts to /scim/v2/*. If API Gateway does not route it to
        the API Lambda, the IdP gets a gateway 403 that looks exactly like a bad
        token -- the single most misleading failure in this phase.

        Asserts the MECHANISM, not the string "scim": the catch-all
        ``ANY /{proxy+}`` route already carries every path to the API
        integration, so a substring check for "scim" would only prove someone
        wrote a comment.
        """
        api_tf = _read("api_v1.tf")
        route = api_tf.split('resource "aws_apigatewayv2_route" "api_v1_proxy"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]
        assert 'route_key = "ANY /{proxy+}"' in route
        assert "integrations/${aws_apigatewayv2_integration.api_v1.id}" in route

        integration = api_tf.split('resource "aws_apigatewayv2_integration" "api_v1"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]
        assert "aws_lambda_alias.slack_boundary_live.arn" in integration

    def test_the_slack_rest_api_is_not_touched(self):
        """/scim/* belongs to the HTTP API. Nothing in this phase may reroute
        the REST API that serves POST /slack/events."""
        assert "aws_api_gateway_rest_api" not in _read("api_v1.tf")
