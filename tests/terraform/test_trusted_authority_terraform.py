"""Terraform invariants for the trusted Slack identity boundary (Task 6).

Text assertions over the HCL, following tests/test_terraform_security.py's
established pattern -- they run offline, with no AWS credentials, which is
the only way any of this is verifiable in the current environment.
"""

import re

from tests.terraform._hcl import TERRAFORM_DIR
from tests.terraform._hcl import block as _shared_block
from tests.terraform._hcl import no_comments as _no_comments
from tests.terraform._hcl import tf_text as _shared_tf
from tests.test_terraform_security import _statements_granting

SLACK_SIGNING_SECRET_PARAM = "/cloud-access-bot/slack-signing-secret"
SLACK_BOT_TOKEN_PARAM = "/cloud-access-bot/slack-bot-token"

_HEADER_RE = re.compile(r'resource\s+"([a-zA-Z0-9_]+)"\s+"([a-zA-Z0-9_]+)"')


def _tf(name: str) -> str:
    return _no_comments(_shared_tf(name))


def _block(text: str, header: str) -> str:
    """Every call site in this module passes a ``resource "type" "name"``
    header string; this shim parses it and delegates to the shared,
    quote-/heredoc-aware ``_hcl.block`` rather than keeping a fourth local
    copy of the bounding algorithm."""
    m = _HEADER_RE.fullmatch(header)
    assert m, f'expected a \'resource "type" "name"\' header, got {header!r}'
    return _shared_block(text, m.group(1), m.group(2))


# ---------------------------------------------------------------------------
# The replay table (Task 5 contract pt10 -- carried forward to this task)
# ---------------------------------------------------------------------------


def test_the_evidence_replay_table_has_the_key_schema_the_store_actually_uses():
    block = _block(_tf("trusted_authority.tf"), 'resource "aws_dynamodb_table" "evidence_replay"')

    assert 'hash_key     = "replay_key"' in block
    # No range key: EvidenceReplayStore addresses items by replay_key alone.
    assert "range_key" not in block
    assert 'name = "replay_key"' in block
    assert 'type = "S"' in block


def test_the_evidence_replay_table_ttl_names_the_attribute_the_store_writes():
    """A TTL block naming an attribute the code never writes expires nothing
    -- a decorative retention claim. github_jit.tf records exactly that bug
    being found and removed, so the attribute name is pinned here."""
    block = _block(_tf("trusted_authority.tf"), 'resource "aws_dynamodb_table" "evidence_replay"')

    ttl = block.split("ttl {", maxsplit=1)[1].split("}", maxsplit=1)[0]
    assert 'attribute_name = "retention_expires_at"' in ttl
    assert "enabled" in ttl and "true" in ttl


def test_the_evidence_replay_table_is_encrypted():
    block = _block(_tf("trusted_authority.tf"), 'resource "aws_dynamodb_table" "evidence_replay"')
    assert "server_side_encryption" in block


def test_no_other_terraform_file_mentions_the_replay_table():
    """The boundary is only visible if it lives in one place."""
    for path in sorted(TERRAFORM_DIR.glob("*.tf")):
        if path.name == "trusted_authority.tf":
            continue
        assert "evidence_replay" not in path.read_text(), f"{path.name} references the replay table"


# ---------------------------------------------------------------------------
# The boundary must never touch the PC-pinned main alias
# ---------------------------------------------------------------------------


def test_the_boundary_file_never_touches_the_main_pinned_alias():
    """The main function's `live` alias has Provisioned Concurrency pinned and
    an unplanned version publish or alias move breaks deploys (a documented
    incident in this repo's Troubleshooting.md). The boundary may declare its
    OWN alias/PC (2026-09-10 recovery, release-engineering Plan 1 Task 4) --
    it must simply never reference the main function's."""
    text = _tf("trusted_authority.tf")

    assert "aws_lambda_alias.main_live" not in text
    assert not re.search(r"aws_lambda_function\.main\b", text)


def test_the_boundary_has_no_public_endpoint():
    """Design section 8: prove there is no public worker endpoint. The
    boundary is reached through API Gateway, never a function URL."""
    text = _tf("trusted_authority.tf")

    assert 'resource "aws_lambda_function_url"' not in text


# ---------------------------------------------------------------------------
# The IAM boundary: general handlers lose BOTH Slack credentials and signing
# ---------------------------------------------------------------------------
#
# Design section 4 point 1: "Remove general-handler access to that secret;
# otherwise they can forge evidence." These are the negative tests design
# section 8 calls for -- they prove the removal in IAM, which is where it is
# actually enforced, rather than only in application code that could be
# changed back. (``_statements_granting`` imported at the top of this file.)


def _iam() -> str:
    return _tf("iam.tf")


def _lambda_exec_policy() -> str:
    """Everything lambda_exec (the general Slack bot role) is granted in
    iam.tf -- the span runs to api_policy, which is the next role's block."""
    return (
        _iam()
        .split('resource "aws_iam_role_policy" "lambda_exec_policy"', maxsplit=1)[1]
        .split('resource "aws_iam_role_policy" "api_policy"', maxsplit=1)[0]
    )


def _api_policy() -> str:
    """Reuses the established helper so this file and
    tests/test_terraform_security.py always read the same span."""
    from tests.test_terraform_security import _api_policy_block

    return _api_policy_block()


def _boundary_policy() -> str:
    text = _tf("trusted_authority.tf")
    return text.split('resource "aws_iam_role_policy" "slack_boundary_exec"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]


def test_the_general_bot_role_cannot_read_either_slack_credential():
    """The signing secret forges evidence; the bot token forges the displayed
    approval. Neither may be readable by the role that runs general handlers."""
    for statement in _statements_granting(_lambda_exec_policy(), "ssm:GetParameter"):
        assert "slack_ssm_parameter_arns" not in statement
        assert "slack-signing-secret" not in statement
        assert "slack-bot-token" not in statement


def test_the_api_role_cannot_read_either_slack_credential():
    """The API Lambda reaches Slack through the same gateway."""
    for statement in _statements_granting(_api_policy(), "ssm:GetParameter"):
        assert "slack_ssm_parameter_arns" not in statement
        assert "slack-signing-secret" not in statement
        assert "slack-bot-token" not in statement


def test_no_general_role_can_sign_an_assertion():
    """THE FORGERY THAT MATTERS. kms:Sign on the boundary key would let a
    compromised general handler mint an assertion for a request Slack never
    sent -- which is the whole reason the assertion is asymmetric rather than
    an HMAC."""
    for policy in (_lambda_exec_policy(), _api_policy()):
        assert _statements_granting(policy, "kms:Sign") == []
        assert _statements_granting(policy, "kms:*") == []


def test_the_general_roles_may_verify_an_assertion():
    """Verification must be possible, or the gate cannot run. Verify is
    separable from Sign, which is exactly why KMS is used rather than a
    locally held key."""
    for policy in (_lambda_exec_policy(), _api_policy()):
        statements = _statements_granting(policy, "kms:Verify")
        assert statements, "the general roles must be able to verify a boundary assertion"
        for statement in statements:
            assert "aws_kms_key.slack_assertion" in statement


def test_only_the_boundary_role_may_sign():
    statements = _statements_granting(_boundary_policy(), "kms:Sign")

    assert statements, "the boundary must be able to sign assertions"
    for statement in statements:
        assert "aws_kms_key.slack_assertion" in statement


def test_only_the_boundary_role_may_read_the_slack_credentials():
    statements = _statements_granting(_boundary_policy(), "ssm:GetParameter")

    assert statements, "the boundary must be able to read the Slack credentials"
    assert any("slack_ssm_parameter_arns" in statement for statement in statements)


def test_the_boundary_is_the_only_writer_of_the_protected_message_table():
    """Only gateway-created coordinates are protected. A second writer could
    mark an arbitrary message protected -- or unmark a real approval."""
    text = _tf("trusted_authority.tf")
    writers = set()
    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"):
        for statement in _statements_granting(text, action):
            if "protected_messages" in statement:
                writers.add("boundary" if "slack_boundary" in text.split(statement)[0][-4000:] else "other")
    assert writers <= {"boundary"}, f"unexpected writers of the protected-message table: {writers}"


def test_the_general_roles_cannot_write_the_protected_message_table():
    for policy in (_lambda_exec_policy(), _api_policy()):
        for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"):
            for statement in _statements_granting(policy, action):
                assert "protected_messages" not in statement


def test_the_general_roles_may_invoke_the_boundary_for_slack_calls():
    """The adapter's only route to Slack."""
    for policy in (_lambda_exec_policy(), _api_policy()):
        statements = _statements_granting(policy, "lambda:InvokeFunction")
        assert any("slack_boundary" in statement for statement in statements), (
            "general roles must be able to invoke the Slack boundary"
        )


# ---------------------------------------------------------------------------
# The boundary Lambda and its route
# ---------------------------------------------------------------------------


def test_the_boundary_function_runs_the_boundary_handler_under_its_own_role():
    block = _block(_tf("trusted_authority.tf"), 'resource "aws_lambda_function" "slack_boundary"')

    assert 'command = ["src.app_identity_boundary.lambda_handler"]' in block
    assert "aws_iam_role.slack_boundary_exec.arn" in block
    # The boundary holds the credentials; it must NOT be able to reach the
    # gateway env var, or get_slack_client() inside it would point at
    # itself. Asserted on the ASSIGNMENT rather than the bare name, because
    # the block's own comment explains the absence and would otherwise make
    # this assertion unsatisfiable.
    assert "SLACK_GATEWAY_FUNCTION_NAME =" not in block
    assert "SLACK_GATEWAY_FUNCTION_NAME  " not in block
    assert "SSM_SLACK_SIGNING_SECRET" in block
    assert "SSM_SLACK_BOT_TOKEN" in block


def test_the_api_gateway_slack_route_targets_the_boundary_not_the_main_alias():
    """Slack must reach the boundary FIRST. If the route still pointed at the
    main alias, the boundary would be a component nothing calls. Since the
    2026-09-10 recovery (release-engineering Plan 1 Task 4) it targets the
    boundary's OWN `live` alias, not the bare boundary function -- still the
    boundary, never main's."""
    integration = _block(_tf("api_gateway.tf"), 'resource "aws_api_gateway_integration" "lambda"')

    assert "aws_lambda_alias.slack_boundary_live.invoke_arn" in integration
    assert "aws_lambda_alias.main_live.invoke_arn" not in integration


def test_the_main_lambda_keeps_its_pinned_alias_and_provisioned_concurrency():
    """Pinned by Plan 1 Task 4 (the boundary-recovery task): the main
    function's `live` alias had Provisioned Concurrency pinned to it and an
    unplanned version publish or alias move broke deploys (a documented
    incident in this repo's Troubleshooting.md) -- that task's job was to
    move only the API Gateway integration in front of main, never main's own
    alias/PC resources.

    Plan 3 Task 10 is main's OWN cutover and legitimately changed its PC
    shape: the alias-qualified `aws_lambda_provisioned_concurrency_config.
    main` was deleted in Commit A and replaced with the version-qualified
    `main_version` in Commit B (this commit, mirroring api's Task 8 and
    slack_boundary's Task 9). Rewritten to reference `main_version`.
    """
    text = _tf("lambda.tf")

    assert 'resource "aws_lambda_alias" "main_live"' in text
    assert 'resource "aws_lambda_provisioned_concurrency_config" "main_version"' in text
    assert "provisioned_concurrent_executions = var.main_provisioned_concurrency" in text


def test_the_main_lambda_no_longer_receives_the_slack_credentials_in_its_environment():
    """Their MEANING INVERTS here: their presence was correct while main held
    the credentials, and is the defect now."""
    block = _block(_tf("lambda.tf"), 'resource "aws_lambda_function" "main"')

    assert "SSM_SLACK_SIGNING_SECRET =" not in block
    assert "SSM_SLACK_BOT_TOKEN " not in block
    assert "SSM_SLACK_BOT_TOKEN=" not in block
    # It reaches Slack through the boundary, and verifies assertions with the
    # public half of the boundary key.
    assert "SLACK_GATEWAY_FUNCTION_NAME" in block
    assert "SLACK_ASSERTION_KEY_ID" in block


# ---------------------------------------------------------------------------
# Every environment variable the boundary READS must actually be SET
# ---------------------------------------------------------------------------


def test_every_env_var_the_boundary_requires_is_set_in_its_lambda_environment():
    """A missing env var is a deploy-time outage, not a test-time one.

    THIS PIN WAS ONCE BLIND AND LET A REAL OUTAGE THROUGH. Its first version
    scanned only ``os.environ["X"]`` subscripts in the boundary's OWN modules.
    ``scim_deprovision.py`` uses ``os.environ.get`` and is not a boundary
    module -- yet it executes on the boundary, because the SCIM routers moved
    there -- so REVOKE_LAMBDA_NAME went unset, the enqueue raised, the routers
    swallowed it by design, and offboarding died silently while 13 tests
    stayed green.

    So the scan now follows what the boundary actually EXECUTES, not what
    lives next to it, and covers ``.get()`` as well as subscripts. A variable
    read with ``.get()`` and a real default is genuinely optional; one read
    with ``.get()`` and NO default raises or misbehaves exactly like a
    subscript, which is the case that bit us.
    """
    import ast
    import re

    source_root = TERRAFORM_DIR.parents[1] / "src"

    # Modules that RUN in the boundary process. The SCIM and OAuth apps mount
    # api routers, so their transitive service modules run here too.
    modules = [
        "app_identity_boundary.py",
        "security/web_ingress.py",
        "security/identity_console.py",
        "security/api_key_authority.py",
        "security/slack_ingress.py",
        "security/directory_ingress.py",
        "security/decision_dispatch.py",
        # TASK 18a. The SUBMIT-button click's own dispatcher, alongside
        # decision_dispatch.py's approve/deny -- same live-boundary-execution
        # shape, same request-policy re-check call.
        "security/submission_dispatch.py",
        # Executes on the boundary via the SCIM routers' seven enqueue calls.
        "services/scim_deprovision.py",
        # GITHUB JIT TASK 9. decision_dispatch now invokes the GitHub request
        # authority in-process, so these run on the boundary too -- along with
        # the readers they pull in for the ruleset, the workflow rows, the
        # accounts catalog and the auto_approve toggle. A table name read here
        # and absent from the environment block resolves to src/config.py's
        # DEFAULT name, which in a non-default deployment is a table that does
        # not exist -- surfacing as an empty ruleset rather than a KeyError.
        "github_jit/authority.py",
        "github_jit/policy.py",
        # Loads the ruleset, workflow rows, auto_approve toggle and AWS
        # reference account for the in-process request re-check.
        "github_jit/inputs.py",
        # Web/MCP GitHub requests (project 2): the organization config and the
        # "my requests" reader both execute on the boundary.
        "github_jit/org_config.py",
        "security/github_my_requests.py",
        # The boundary's GitHub-only MCP server and the tools/call interception. It reads
        # no environment itself (flags go through is_enabled, the agent list through the OAuth store).
        "security/github_mcp_app.py",
        # BLOCKER 1 (WRITE SIDE). Policy AUTHORING runs on the boundary now:
        # it writes the protected ruleset document and then the derived PUBLIC
        # projection the AWS/Tencent/Alicloud evaluators read. It is listed
        # here for the same reason inputs.py is, with one addition -- this
        # module WRITES ``role_policies``, so a default-resolved table name
        # here would not merely read empty, it would write the projection to a
        # table nobody reads and leave the providers permanently stale.
        "security/admin_authoring.py",
        # BLOCKER 1 (WRITE SIDE), SECOND SLICE. The WORKFLOW and auto_approve
        # authoring paths run on the boundary for the same reason the
        # ruleset's does, and carry the same hazard in a sharper form: this
        # module WRITES both the public workflows table and the public config
        # row. A default-resolved table name here would not merely read empty
        # -- it would project to a table nobody reads, leaving the
        # AWS/Tencent/Alicloud evaluators permanently stale while the
        # protected document moved.
        "security/admin_workflows.py",
        # Team requests: the approval-time re-check and the team name for a
        # follow-up, over the published list. Their table names come from the
        # caller; listed so that a future read of their own is seen here.
        "github_jit/catalog.py",
        "github_jit/target_kinds.py",
        "github_jit/team_authority.py",
        "github_jit/team_catalog.py",
        "github_jit/team_models.py",
        "github_jit/team_policy.py",
    ]

    # ONE HOP into services/dynamo.py, and ONLY the functions the modules
    # above actually call.
    #
    # A whole-module scan of dynamo.py over-approximates badly: that module
    # serves the request tables, api keys and slack users too, none of which
    # the boundary reads or is granted. Pinning their names here would tell a
    # reviewer the boundary touches access requests, which is false, and would
    # add env vars for tables it has no IAM on. So the call set is DERIVED
    # from the listed modules' source rather than hand-listed.
    # The hop is BREADTH-FIRST over the intermediate readers, because the
    # ruleset is two hops away, not one: inputs.py calls
    # core.policies.get_ruleset, which calls core.policy_store.get_ruleset,
    # which calls dynamo.get_role_policy_item. A one-hop scan silently missed
    # ROLE_POLICIES_TABLE -- verified by mutation, which is how the gap was
    # found rather than reasoned about.
    reader_modules = {
        "src.services.dynamo": "services/dynamo.py",
        "src.core.policy_store": "core/policy_store.py",
        "src.core.workflow_store": "core/workflow_store.py",
        "src.core.policies": "core/policies.py",
        "src.core.workflows": "core/workflows.py",
        "src.core.config": "core/config.py",
    }
    short_names = {module.rsplit(".", 1)[-1]: module for module in reader_modules}

    def _calls_into_readers(tree) -> set[tuple[str, str]]:
        """(module, function) pairs this tree calls in any reader module."""
        found: set[tuple[str, str]] = set()
        imported: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in reader_modules:
                for alias in node.names:
                    imported[alias.asname or alias.name] = node.module
            elif isinstance(node, ast.ImportFrom) and node.module in ("src.core", "src.services"):
                for alias in node.names:
                    full = f"{node.module}.{alias.name}"
                    if full in reader_modules:
                        imported[alias.asname or alias.name] = full
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                owner = imported.get(func.value.id) or short_names.get(func.value.id)
                if owner:
                    found.add((owner, func.attr))
            elif isinstance(func, ast.Name) and func.id in imported:
                found.add((imported[func.id], func.id))
        return found

    frontier = set()
    for module in modules:
        frontier |= _calls_into_readers(ast.parse((source_root / module).read_text()))

    seen: set[tuple[str, str]] = set()
    table_env: set[str] = set()
    from src.config import TABLE_MAP

    while frontier:
        owner, function_name = frontier.pop()
        if (owner, function_name) in seen:
            continue
        seen.add((owner, function_name))
        tree = ast.parse((source_root / reader_modules[owner]).read_text())

        # RE-EXPORTS. core/policies.py does `from src.core.policy_store import
        # get_ruleset`, so a caller importing get_ruleset from core.policies
        # reaches a function DEFINED in policy_store. Without following that,
        # the ruleset -> role_policies table edge is invisible and
        # ROLE_POLICIES_TABLE goes unpinned -- which is exactly what the
        # mutation showed before this branch existed.
        reexported = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or node.module not in reader_modules:
                continue
            for alias in node.names:
                if (alias.asname or alias.name) == function_name:
                    frontier.add((node.module, alias.name))
                    reexported = True
        if reexported:
            continue

        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef) or function.name != function_name:
                continue
            frontier |= _calls_into_readers(function)
            for call in ast.walk(function):
                if not isinstance(call, ast.Call) or len(call.args) != 1:
                    continue
                name = call.func
                name = name.attr if isinstance(name, ast.Attribute) else getattr(name, "id", None)
                if name != "get_table_name":
                    continue
                arg = call.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    assert arg.value in TABLE_MAP, f"unknown logical table {arg.value!r}"
                    table_env.add(TABLE_MAP[arg.value])

    required: set[str] = set()
    for module in modules:
        text = (source_root / module).read_text()
        # os.environ["X"] -- always required.
        required.update(re.findall(r'os\.environ\[\s*"([A-Z0-9_]+)"\s*\]', text))
        # os.environ.get("X") with NO default -- required in practice.
        for call in ast.walk(ast.parse(text)):
            if not isinstance(call, ast.Call) or len(call.args) != 1:
                continue
            func = call.func
            if not isinstance(func, ast.Attribute) or func.attr != "get":
                continue
            value = func.value
            if not (isinstance(value, ast.Attribute) and value.attr == "environ"):
                continue
            arg = call.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                required.add(arg.value)

        # get_table_name("logical") -- the INDIRECT read. src/config.py maps a
        # logical table name to its env var and falls back to a DEFAULT table
        # name when unset, so a missing variable here does NOT raise: it
        # silently addresses a table that, in any non-default deployment, does
        # not exist. That surfaces as an empty ruleset or a missing account
        # rather than a KeyError, which is strictly worse than the crash the
        # subscript scan above was written to catch. Resolved through the real
        # TABLE_MAP so the two cannot drift.
        from src.config import TABLE_MAP

        for call in ast.walk(ast.parse(text)):
            if not isinstance(call, ast.Call) or len(call.args) != 1:
                continue
            name = call.func
            if isinstance(name, ast.Attribute):
                name = name.attr
            elif isinstance(name, ast.Name):
                name = name.id
            else:
                continue
            if name != "get_table_name":
                continue
            arg = call.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                assert arg.value in TABLE_MAP, f"unknown logical table {arg.value!r}"
                required.add(TABLE_MAP[arg.value])

    # BLOCKER 1 INVERTED THIS ASSERTION, AND THE INVERSION IS THE POINT.
    #
    # It used to read ``assert table_env`` -- "the reader hop found no table
    # env vars, it has gone stale" -- because ``inputs.py`` reached the PUBLIC
    # role_policies / workflows / config / accounts tables through the core
    # readers, so an empty set could only mean the AST walk had broken.
    #
    # It no longer can mean that. ``load_policy_inputs`` now reads every
    # authorization input from ``PolicyAuthorityStore``, so an EMPTY set is the
    # correct and required state: the GitHub decision path reaches no
    # public-writable table at all. Asserting emptiness rather than deleting
    # the walk keeps the staleness guard AND turns it into the blocker's pin --
    # a future edit that re-introduces a public read (the fallback this fix
    # exists to forbid) puts a table name back in this set and fails here.
    #
    # The walk's own liveness is still guarded, by the two assertions below on
    # ``required``: they are non-vacuous only if the AST scan runs.
    assert table_env == set(), (
        "the GitHub decision path on the boundary reaches a PUBLIC table again: "
        f"{sorted(table_env)}. load_policy_inputs must read every authorization "
        "input from PolicyAuthorityStore -- a public read here is the fallback "
        "blocker 1 forbids."
    )
    assert "POLICY_AUTHORITY_TABLE" in required, (
        "the boundary no longer requires the PROTECTED table -- the inputs have "
        "moved back out of protected storage, or the env scan has gone blind"
    )

    assert "REVOKE_LAMBDA_NAME" in required, (
        "the scan no longer sees the variable whose absence killed the credential sweep -- it has gone blind again"
    )
    assert len(required) > 5, f"only found {sorted(required)} -- the scan has gone stale"

    boundary = _block(_tf("trusted_authority.tf"), 'resource "aws_lambda_function" "slack_boundary"')
    environment = boundary.split("environment {", maxsplit=1)[1]

    # Provided by the Lambda runtime or defaulted in code, so terraform need
    # not set them. Listed explicitly rather than filtered by a pattern, so
    # adding one is a deliberate act a reviewer can see.
    runtime_provided = {"AWS_REGION", "AWS_LAMBDA_FUNCTION_NAME", "SELF_INVOKE_QUALIFIER", "GIT_SHA"}

    missing = sorted(name for name in required - runtime_provided if name not in environment)
    assert not missing, f"the boundary reads these env vars but terraform never sets them: {missing}"


def test_the_protected_policy_table_is_durable_and_referenced_by_the_boundary():
    """The authorization inputs must survive an accident.

    No TTL, deliberately: every row here is an authorization input with no
    expiry, and one that silently vanished would fail the boundary closed and
    lock every administrator out.
    """
    block = _block(_tf("trusted_authority.tf"), 'resource "aws_dynamodb_table" "policy_authority"')

    assert "point_in_time_recovery" in block
    assert "deletion_protection_enabled = true" in block
    assert "server_side_encryption" in block
    assert "ttl {" not in block, "an authorization input must never expire on its own"


def test_the_general_api_role_is_granted_nothing_on_the_protected_policy_table():
    """The whole point of the move: the compromised-API adversary cannot write
    the inputs that decide what any session may do."""
    for path in sorted(TERRAFORM_DIR.glob("*.tf")):
        text = path.read_text()
        if "policy_authority" not in text:
            continue
        for role in ("api_policy", "lambda_policy", "api_worker_invoke"):
            marker = f'resource "aws_iam_role_policy" "{role}"'
            if marker not in text:
                continue
            policy = _block(text, marker)
            assert "policy_authority" not in policy, (path.name, role)


def test_the_boundary_can_actually_reach_the_scim_tables_it_now_serves():
    """Task 8 moved the SCIM routers here; the IAM has to move with them.

    THIS PINS A PRODUCTION OUTAGE, not a policy nicety. The routers were
    mounted on the boundary in one commit while the grants stayed on the
    general API: tests pass (moto authorizes everything) and the deploy fails
    completely -- the general API has the IAM but no routes (404), the
    boundary has the routes but no IAM (AccessDenied -> 500). Every JumpCloud
    call breaks, including ``PATCH active=false``, which is the deprovision
    path.

    ``scim_tokens`` is GetItem plus a ``last_used``-only UpdateItem on purpose:
    the boundary authenticates tokens and records their last use, it never
    mints or revokes them. That is scim_admin.router, still on the general API.
    """
    policy = _block(_tf("trusted_authority.tf"), 'resource "aws_iam_role_policy" "slack_boundary_exec"')

    for table in ("scim_users", "scim_groups", "scim_tokens"):
        assert f"aws_dynamodb_table.{table}.arn" in policy, f"the boundary serves SCIM but cannot reach {table}"

    # The email-index GSI must be named explicitly: DynamoDB will not authorize
    # a Query against a base-table ARN alone, and core.policies is fail-closed,
    # so the symptom would be "every policied request is refused" rather than
    # an error anyone can act on.
    assert "${aws_dynamodb_table.scim_users.arn}/index/*" in policy, (
        "Query on email-index needs the index ARN, or get_user_by_email is AccessDenied"
    )

    # SCIM DELETE is a real row deletion, not an UpdateItem REMOVE.
    assert "dynamodb:DeleteItem" in policy


def test_the_boundary_can_enqueue_the_scim_credential_sweep():
    """Eligibility flipping is only half of deprovisioning.

    The SCIM routers moved to the boundary carry seven enqueue_scim_deprovision
    call sites. That function needs REVOKE_LAMBDA_NAME and lambda:InvokeFunction
    on the revoke alias; without either it raises, the routers swallow it BY
    DESIGN so the IdP still gets its 200, and the sweep that tears down
    already-issued cloud grants, OAuth tokens and agent sessions never runs.

    api_v1.tf calls this "the single most failure-prone variable in this phase,
    because nothing anywhere reports it missing". Moving SCIM without it proved
    that exactly, so it is pinned here rather than trusted.
    """
    authority = _tf("trusted_authority.tf")
    boundary = _block(authority, 'resource "aws_lambda_function" "slack_boundary"')
    environment = boundary.split("environment {", maxsplit=1)[1]

    assert "REVOKE_LAMBDA_NAME" in environment, (
        "the boundary runs the SCIM routers but cannot name the revoke Lambda; offboarding would fail silently"
    )

    policy = _block(authority, 'resource "aws_iam_role_policy" "slack_boundary_exec"')
    assert "-revoke:live" in policy, (
        "the boundary may not invoke the revoke alias; the sweep is AccessDenied and the failure is swallowed"
    )


def test_the_constructed_revoke_function_name_matches_the_real_resource():
    """REVOKE_LAMBDA_NAME is built from variables, not referenced.

    It has to be: the revoke function and the boundary share one image, so a
    resource reference closes a dependency cycle terraform rejects. The cost of
    constructing it is that a rename of the real resource would not propagate,
    and the symptom would be a silently dead sweep again -- so the two spellings
    are compared here.
    """
    authority = _tf("trusted_authority.tf")
    lambda_tf = _tf("lambda.tf")

    revoke = _block(lambda_tf, 'resource "aws_lambda_function" "revoke"')
    assert 'function_name = "${var.project_name}-revoke"' in revoke, (
        "the revoke function's name changed; the boundary's constructed copy is now wrong"
    )
    assert 'REVOKE_LAMBDA_NAME = "${var.project_name}-revoke"' in authority


def test_the_boundary_can_write_the_provisioning_audit_trail():
    """core.audit.emit NEVER RAISES, so a missing grant is not an outage --
    it is the audit trail silently stopping, at exactly the moment the
    directory became an authorization input worth auditing.

    PutItem only: audit rows are append-only and nothing here rewrites one.
    """
    authority = _tf("trusted_authority.tf")
    policy = _block(authority, 'resource "aws_iam_role_policy" "slack_boundary_exec"')

    assert "aws_dynamodb_table.audit_log.arn" in policy, (
        "the SCIM routers audit every provisioning mutation but the boundary "
        "cannot write the audit table; emit swallows the failure"
    )
    assert "dynamodb:DeleteItem" not in policy.split("audit_log")[0].rsplit("{", 1)[-1]


def test_the_boundary_is_granted_every_policy_table_its_evaluation_reads():
    """The IAM sibling of the env-var pin, and the half moto cannot see.

    Setting ``ROLE_POLICIES_TABLE`` tells the boundary WHICH table to read;
    it does not permit the read. Moto authorizes everything, so a missing
    grant is invisible to every functional test in this repository and
    surfaces only as an AccessDenied in production -- the failure mode this
    feature has now produced four times.

    Derived from the same source walk as the env-var pin, so the two cannot
    disagree: whatever tables the boundary's modules resolve through
    ``get_table_name`` must appear in a READ statement on its role.
    """
    import ast
    import re

    from src.config import TABLE_MAP

    source_root = TERRAFORM_DIR.parents[1] / "src"
    # The same modules the env-var pin scans. Kept as one short list rather
    # than imported from that test so a reader sees what is covered here.
    modules = ["github_jit/inputs.py"]
    reader_modules = {
        "src.services.dynamo": "services/dynamo.py",
        "src.core.policy_store": "core/policy_store.py",
        "src.core.workflow_store": "core/workflow_store.py",
        "src.core.policies": "core/policies.py",
        "src.core.workflows": "core/workflows.py",
    }

    logical_tables: set[str] = set()
    for path in list(modules) + list(reader_modules.values()):
        tree = ast.parse((source_root / path).read_text())
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or len(call.args) != 1:
                continue
            name = call.func
            name = name.attr if isinstance(name, ast.Attribute) else getattr(name, "id", None)
            if name != "get_table_name":
                continue
            arg = call.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                logical_tables.add(arg.value)

    # Only the ones the boundary is actually configured for -- its environment
    # block is the statement of which tables it addresses at all.
    boundary = _block(_tf("trusted_authority.tf"), 'resource "aws_lambda_function" "slack_boundary"')
    environment = boundary.split("environment {", maxsplit=1)[1]
    configured = {logical for logical in logical_tables if TABLE_MAP.get(logical, "\0") in environment}
    assert {"role_policies", "workflows", "accounts"} <= configured, (
        f"the GitHub evaluation's tables are not configured on the boundary: {sorted(configured)}"
    )

    policies = _tf("trusted_authority.tf")
    for logical in sorted(configured):
        # The grant may name the table or one of its indexes; either proves a
        # read statement exists for it.
        assert re.search(rf"aws_dynamodb_table\.{logical}\.arn", policies), (
            f"the boundary reads {logical} but its role has no grant naming that table"
        )


# ---------------------------------------------------------------------------
# BLOCKER 1 (WRITE SIDE): the boundary may write the public projection.
# ---------------------------------------------------------------------------


def _statements_without_comments(policy_text: str) -> list[str]:
    """The policy's statement blocks with every ``#`` comment line REMOVED.

    STRIPPING IS NOT OPTIONAL HERE, and this is the specific trap: the
    role_policies statements in both this file and iam.tf discuss "PutItem",
    "DeleteItem" and "read-only" at length in their comments. A naive
    ``"dynamodb:PutItem" in text`` matches that PROSE and passes whether or not
    the action is granted -- a pin that is green for the wrong reason, which is
    the failure mode this branch has hit repeatedly.
    """
    lines = [line for line in policy_text.splitlines() if not line.lstrip().startswith("#")]
    return "\n".join(lines).split("{")


def _boundary_statement_for(table: str) -> list[str]:
    """Every comment-stripped statement naming ``aws_dynamodb_table.<table>.arn``."""
    policy = _block(_tf("trusted_authority.tf"), 'resource "aws_iam_role_policy" "slack_boundary_exec"')
    return [
        statement
        for statement in _statements_without_comments(policy)
        if f"aws_dynamodb_table.{table}.arn" in statement
    ]


def test_the_boundary_may_write_the_public_ruleset_projection():
    """The boundary writes the DERIVED public row the AWS/Tencent/Alicloud
    evaluators read, so it must hold PutItem on role_policies.

    WITHOUT THIS GRANT the protected write commits and the projection gets
    AccessDenied: GitHub enforces the new policy while the other three
    providers are permanently stale, and the console's reload shows the old
    version so every retry conflicts. moto authorizes everything, so no
    functional test can see it -- only this .tf-derived assertion can.
    """
    statements = _boundary_statement_for("role_policies")
    assert statements, "the boundary has no statement naming role_policies at all"

    granted = {
        action
        for statement in statements
        for action in ("dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan")
        if f'"{action}"' in statement
    }
    assert "dynamodb:PutItem" in granted, (
        "the boundary cannot write the public ruleset projection: the protected "
        "document would commit and the AWS/Tencent/Alicloud copy would strand "
        "one version behind, with no functional test able to see it"
    )
    # The read half must survive too -- the evaluation still reads this table.
    assert "dynamodb:GetItem" in granted


def test_the_boundary_may_READ_the_api_key_table():
    """An admin API key authoring configuration is AUTHENTICATED on the
    boundary, so the boundary must be able to resolve the presented key.

    WITHOUT THIS GRANT every ``config:write`` key's authoring request is
    AccessDenied at the single GetItem in ``key_store.authenticate``, which
    ``authenticate_api_key`` folds into a fail-closed ``None`` -- so the
    operator sees a 401 on a perfectly valid credential and nothing in the log
    says "IAM". moto authorizes everything, so only a .tf-derived assertion can
    see this missing.
    """
    statements = _boundary_statement_for("api_keys")
    assert statements, "the boundary has no statement naming api_keys at all"
    assert any('"dynamodb:GetItem"' in statement for statement in statements), (
        "the boundary cannot resolve a presented API key, so admin API-key "
        "authoring fails 401 on every valid credential"
    )


def test_the_boundary_may_NOT_WRITE_the_api_key_table():
    """READ-ONLY, AND THE ASYMMETRY IS THE POINT.

    This process mints web assertions. A write grant on the credential store it
    authenticates against would let a boundary bug modify the very rows that
    decide who it believes -- including a key's ``scopes`` and its
    ``first_party`` flag, which are exactly what the authoring gate reads.

    ``touch_last_used`` is the concrete write this refuses. The general API
    still records it on every call it serves, which is every call except the
    five authoring routes. Asserted as an ABSENCE, comments stripped, because
    the prose around the grant says the word "UpdateItem".
    """
    for statement in _boundary_statement_for("api_keys"):
        for action in ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Scan"):
            assert f'"{action}"' not in statement, (
                f"the boundary was granted {action} on api_keys; it authenticates "
                "against that table and must not be able to rewrite it"
            )


def test_the_boundary_environment_sets_the_api_key_table_name():
    """A grant without the name is still an outage.

    ``get_table_name`` answers a missing variable with a DEFAULT name rather
    than raising, so an unset ``API_KEYS_TABLE`` in a non-default deployment
    resolves to a table that does not exist -- and ``authenticate_api_key``
    fails closed, refusing every admin key while the IAM policy looks correct.
    """
    block = _block(_tf("trusted_authority.tf"), 'resource "aws_lambda_function" "slack_boundary"')
    assert "API_KEYS_TABLE" in block, (
        "the boundary authenticates API keys but its environment does not name "
        "the table, so get_table_name resolves a default that may not exist"
    )


def test_the_boundary_may_NOT_delete_the_public_ruleset_document():
    """The projection only ever overwrites one fixed row.

    A delete grant would let a boundary bug remove the document the AWS path
    FAIL-CLOSES on -- turning a bad write into an outage across three
    providers. Asserted as an absence, comments stripped, because the
    surrounding prose says the word "DeleteItem".
    """
    for statement in _boundary_statement_for("role_policies"):
        assert '"dynamodb:DeleteItem"' not in statement, (
            "the boundary was granted DeleteItem on role_policies; the projection overwrites one row and never deletes"
        )


def test_the_UNSTAGED_boundary_policy_carries_no_migrating_table_write():
    """The workflow/config projection grants live ONLY in the staged resource.

    REWRITTEN, because the assertion it replaces became FALSE while still
    passing. It said "only the RULESET's authoring moved" and checked that the
    boundary held no PutItem on ``workflows`` -- but workflows IS migrated now
    (src/security/admin_workflows.py), and the grant simply lives in
    ``aws_iam_role_policy.boundary_admin_projection``
    (admin_write_cutover.tf), a file this parser never opens. A pin that is
    green because it is looking in the wrong place is worse than no pin.

    WHAT IT ASSERTS NOW, and why it is still worth having: the SHIPPED,
    UNGATED ``slack_boundary_exec`` policy must not carry those writes. If it
    did, the boundary would hold them at STAGE 0 -- before the operator has
    applied anything -- and the staged cutover's whole premise (that stage 1
    is the step which grants the boundary) would be false while
    ``test_the_boundary_projection_grants_are_stage_gated`` went on passing.

    ``accounts`` keeps its original meaning: no authoring for it has moved,
    and a write grant would be a capability nobody is accounting for.
    """
    for table in ("workflows", "config", "accounts"):
        for statement in _boundary_statement_for(table):
            assert '"dynamodb:PutItem"' not in statement, (
                f"the UNGATED boundary policy grants PutItem on {table}; that grant "
                "belongs in boundary_admin_projection (stage >= 1), or the boundary "
                "holds it at stage 0 and the cutover's staging is a fiction"
            )


def test_the_boundary_may_write_only_last_used_on_scim_tokens():
    policy = _block(_tf("trusted_authority.tf"), 'resource "aws_iam_role_policy" "slack_boundary_exec"')
    named = [
        chunk.split("\n      }", maxsplit=1)[0]
        for chunk in policy.split("\n      {")
        if "aws_dynamodb_table.scim_tokens.arn" in chunk.split("\n      }", maxsplit=1)[0]
    ]
    for forbidden in ("dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Scan", "dynamodb:Query", "dynamodb:*"):
        assert not [s for s in named if f'"{forbidden}"' in s], forbidden
    updates = [s for s in named if '"dynamodb:UpdateItem"' in s]
    assert len(updates) == 1
    statement = updates[0]
    assert re.search(
        r'"ForAllValues:StringEquals"\s*=\s*\{\s*"dynamodb:Attributes"\s*=\s*\["token_id",\s*"last_used"\]\s*\}',
        statement,
    )
    assert re.search(r'StringEquals\s*=\s*\{\s*"dynamodb:ReturnValues"\s*=\s*"NONE"\s*\}', statement)
