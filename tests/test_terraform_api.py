"""Terraform contract tests for the read-only v1 API stack (Task 12).

These parse the .tf sources rather than running terraform, so they run offline
and catch the mistakes that are expensive to catch at apply time (a GSI that
breaks the write path, an alarm that can never fire, a missing env var).
"""

import re
from pathlib import Path

TERRAFORM_DIR = Path(__file__).parents[1] / "infrastructure" / "terraform"


def _read(name: str) -> str:
    return (TERRAFORM_DIR / name).read_text()


class TestAuditTable:
    def test_audit_table_uses_the_spec_key_schema(self):
        dynamodb_tf = _read("dynamodb.tf")
        block = dynamodb_tf.split('resource "aws_dynamodb_table" "audit_log"', maxsplit=1)[1]

        assert 'name         = "CloudAccess-AuditLog"' in block
        assert 'hash_key     = "date"' in block
        assert 'range_key    = "timestamp"' in block
        assert 'billing_mode = "PAY_PER_REQUEST"' in block

    def test_audit_table_has_point_in_time_recovery(self):
        """Append-only compliance data: PITR is the cheap insurance."""
        dynamodb_tf = _read("dynamodb.tf")
        block = dynamodb_tf.split('resource "aws_dynamodb_table" "audit_log"', maxsplit=1)[1]

        assert "point_in_time_recovery" in block
        assert "enabled = true" in block

    def test_audit_table_name_matches_the_code_default(self):
        """src/config.py TABLE_DEFAULTS["audit_log"] is the fallback when the
        env var is missing; a mismatch means the Lambda silently reads a
        different (empty) table."""
        from src.config import TABLE_DEFAULTS

        dynamodb_tf = _read("dynamodb.tf")
        block = dynamodb_tf.split('resource "aws_dynamodb_table" "audit_log"', maxsplit=1)[1]

        assert f'name         = "{TABLE_DEFAULTS["audit_log"]}"' in block


class TestRequestGsis:
    def _access_requests_block(self) -> str:
        dynamodb_tf = _read("dynamodb.tf")
        return dynamodb_tf.split('resource "aws_dynamodb_table" "access_requests"', maxsplit=1)[1].split(
            'resource "aws_dynamodb_table" "config"', maxsplit=1
        )[0]

    def test_by_status_is_keyed_on_status_and_created_at(self):
        block = (
            self._access_requests_block()
            .split('name            = "by_status"', maxsplit=1)[1]
            .split("}", maxsplit=1)[0]
        )

        assert 'hash_key        = "status"' in block
        assert 'range_key       = "created_at"' in block

    def test_there_is_no_requester_keyed_gsi(self):
        """A GSI keyed on the requester would break EVERY submission.

        src/core/requests.py:120 writes ``user_email=""`` for provisional rows
        and src/models/request.py ``to_item()`` filters only ``None``, so the
        empty string is persisted. DynamoDB skips indexing an ABSENT attribute
        but REJECTS a PutItem that sets a GSI key attribute to "". Requester
        scoping is therefore a post-filter over ``by_status``. Making the index
        viable needs a write-path change plus a backfill -- out of scope.
        """
        block = self._access_requests_block()
        index_names = [
            line.split("=", maxsplit=1)[1].strip().strip('"')
            for line in block.splitlines()
            if line.strip().startswith("name") and "=" in line
        ]

        assert "by_requester" not in index_names
        assert "user_email" not in index_names
        assert "requester_email" not in index_names

    def test_legacy_status_index_is_preserved(self):
        """grant_reconciliation (via ``dynamo.list_requests_by_status``) still
        queries it. ``core.grants.list_active_grants`` was switched to the
        ``by_status`` GSI instead (``dynamo.list_requests_by_status_newest_first``,
        the Explorer newest-first ordering fix) -- ``list_requests_by_status``
        itself was deliberately left untouched because reconciliation shares it
        and has no ordering requirement.

        Dropping a GSI is destructive; by_status coexists with it deliberately.
        """
        dynamodb_tf = _read("dynamodb.tf")

        assert 'name            = "status-index"' in dynamodb_tf
        assert 'name            = "submission-delivery-status-index"' in dynamodb_tf

    def test_only_one_new_gsi_lands_per_table_per_apply(self):
        """DynamoDB creates at most ONE GSI per UpdateTable. status-index and
        submission-delivery-status-index are already live, so exactly one new
        index (by_status) may be present or the apply fails at apply time."""
        block = self._access_requests_block()
        already_live = {"status-index", "submission-delivery-status-index"}
        index_names = {
            line.split("=", maxsplit=1)[1].strip().strip('"')
            for line in block.splitlines()
            if line.strip().startswith("name            =")
        }

        assert len(index_names - already_live) <= 1


class TestHttpApi:
    def test_new_http_api_is_separate_from_the_rest_api(self):
        api_tf = _read("api_v1.tf")

        assert 'resource "aws_apigatewayv2_api" "api_v1"' in api_tf
        assert 'protocol_type = "HTTP"' in api_tf
        # The Slack REST API must not be touched.
        assert "aws_api_gateway_rest_api" not in api_tf

    def test_default_stage_with_auto_deploy(self):
        """$default avoids a stage path prefix, so Mangum needs no base-path config."""
        api_tf = _read("api_v1.tf")

        assert 'name        = "$default"' in api_tf
        assert "auto_deploy = true" in api_tf

    def test_default_throttling_is_configured(self):
        api_tf = _read("api_v1.tf")

        assert "default_route_settings" in api_tf
        assert "throttling_burst_limit" in api_tf
        assert "throttling_rate_limit" in api_tf

    def test_throttling_burst_is_not_below_the_steady_rate(self):
        """Token-bucket params: burst is CAPACITY, rate is refill-per-second.

        A capacity below the per-second refill can never hold one second's
        worth of tokens, so the burst value silently becomes the real ceiling
        and the rate value is dead config.
        """
        block = _read("api_v1.tf").split("default_route_settings", maxsplit=1)[1].split("}", maxsplit=1)[0]
        values = {
            line.split("=", maxsplit=1)[0].strip(): int(line.split("=", maxsplit=1)[1].strip())
            for line in block.splitlines()
            if "throttling_" in line and "=" in line
        }

        assert values["throttling_burst_limit"] >= values["throttling_rate_limit"]

    def test_proxy_route_and_payload_format_two(self):
        """Field alignment shifted (feat/api-lambda-pc) once a comment split
        integration_type from the rest of the block's `terraform fmt`
        alignment group, so this checks values rather than a fixed column."""
        api_tf = _read("api_v1.tf")

        assert 'route_key = "ANY /{proxy+}"' in api_tf
        assert 'payload_format_version = "2.0"' in api_tf
        assert re.search(r'integration_type\s*=\s*"AWS_PROXY"', api_tf)

    def test_lambda_permission_is_scoped_to_the_new_api(self):
        """Field alignment shifted (feat/api-lambda-pc) once the `qualifier`
        field joined this block, so this checks values rather than a fixed
        column."""
        api_tf = _read("api_v1.tf")

        assert "aws_apigatewayv2_api.api_v1.execution_arn" in api_tf
        assert re.search(r'principal\s*=\s*"apigateway\.amazonaws\.com"', api_tf)

    def _cors_block(self) -> str:
        """Return the cors_configuration block body, comments stripped.

        The naive "split on the next '}'" approach breaks as soon as the
        surrounding prose contains a literal brace -- which it now does: the
        2026-08-12 comment above allow_methods quotes the catch-all route as
        `` `/{proxy+}` ``, and that `}` used to end the slice before
        allow_methods/allow_headers were even reached (IndexError on the
        follow-up `.split("allow_methods")[1]`). Stripping comment lines
        first makes the block immune to any brace mentioned in prose.

        2026-08-14: the SPA OAuth migration's dual-origin CORS added
        `allow_origins = ["https://${var.site_domain}"]` -- an HCL string
        interpolation whose own `}` closes the split just as early as the
        comment brace did, from CODE this time rather than prose. Regex out
        every `${...}` span before the `}` split so no brace inside an
        interpolation (comment or code) can end the block early.
        """
        api_tf = _read("api_v1.tf")
        raw = api_tf.split("cors_configuration {", maxsplit=1)[1]
        code_only = "\n".join(line for line in raw.splitlines() if not line.strip().startswith("#"))
        no_interpolations = re.sub(r"\$\{[^}]*\}", "", code_only)
        return no_interpolations.split("}", maxsplit=1)[0]

    def test_cors_allows_post_for_spa_mutations(self):
        """allow_methods must be EXACTLY this set, no more and no less.

        2026-08-13: bumped from a containment check ("POST" in ...) to exact
        set-equality per this repo's tripwire convention -- a tripwire that
        only checks for one method's presence never actually tracks the
        gateway's real allow list. Widened by 1d18a50 to
        GET/POST/PUT/DELETE/PATCH/OPTIONS: PUT+DELETE back the Settings
        policy editor's /v1/policies edit/delete, PATCH rides along for
        parity with the other partial-update-shaped verbs. This is already
        live on the gateway. OPTIONS is listed for completeness even though
        the catch-all `ANY /{proxy+}` route means API Gateway v2 does NOT
        synthesize its own preflight response here -- preflights are
        proxied straight to the Lambda and answered by the app's own
        Starlette CORSMiddleware (src/api/app.py); this allow_methods list
        is the separate header-appending layer API Gateway puts on top of
        that response, and the browser's CORS decision depends on both
        layers agreeing.
        """
        block = self._cors_block()
        methods = {
            m.strip().strip('"')
            for m in block.split("allow_methods")[1].split("[", maxsplit=1)[1].split("]", maxsplit=1)[0].split(",")
        }

        assert methods == {"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}

    def test_cors_allows_the_idempotency_key_header(self):
        """allow_headers must be EXACTLY this set (case folded), no more, no less.

        2026-08-13: bumped from containment ("idempotency-key" in ...) to
        exact set-equality, same rationale as test_cors_allows_post_for_spa_mutations
        above. web/src/api/client.ts sends Idempotency-Key on POST
        /v1/requests (required by the server -- missing is 400); CORS header
        matching is case-insensitive, but the header must be present in
        allow_headers at all or the preflight rejects it before the request
        is sent.
        """
        block = self._cors_block()
        headers = {
            h.strip().strip('"').lower()
            for h in block.split("allow_headers")[1].split("[", maxsplit=1)[1].split("]", maxsplit=1)[0].split(",")
        }

        assert headers == {"authorization", "content-type", "x-request-id", "idempotency-key"}


class TestApiLambda:
    def test_reuses_the_shared_ecr_image_with_the_api_entrypoint(self):
        api_tf = _read("api_v1.tf")

        assert 'package_type  = "Image"' in api_tf
        assert "aws_ecr_repository.app.repository_url" in api_tf
        assert 'command = ["src.api.handler.lambda_handler"]' in api_tf

    def test_entrypoint_matches_the_real_handler_module(self):
        """image_config.command must name an importable module attribute."""
        import src.api.handler as handler_module

        assert hasattr(handler_module, "lambda_handler")
        assert 'command = ["src.api.handler.lambda_handler"]' in _read("api_v1.tf")

    def test_receives_every_table_it_reads(self):
        api_tf = _read("api_v1.tf")

        for env_var in ("ACCESS_REQUESTS_TABLE", "ACCOUNTS_TABLE", "CONFIG_TABLE", "AUDIT_LOG_TABLE"):
            assert env_var in api_tf

    def test_does_not_advertise_tables_the_role_cannot_read(self):
        """An env var the IAM policy does not back is a latent 500.

        The rule is unchanged; the set it applies to shrank in phase 4.
        AWS_USERS_TABLE moved off this list because the API now genuinely
        reaches it -- approve calls the AWS provider, which resolves the
        requester through get_user_id(get_table_name("aws_users"), ...)
        (src/services/providers/aws.py:116) -- and api_policy grants GetItem
        on that table to back it. The Tencent and Alicloud user tables stay
        forbidden: no API code path reads either, so advertising them would
        be exactly the unbacked env var this test exists to catch.
        """
        api_tf = _read("api_v1.tf")

        for env_var in ("TENCENT_USERS_TABLE", "ALICLOUD_USERS_TABLE"):
            assert env_var not in api_tf

        # AWS_USERS_TABLE is permitted only while the policy actually backs it.
        if "AWS_USERS_TABLE" in api_tf:
            iam_tf = _read("iam.tf")
            api_policy = iam_tf.split('resource "aws_iam_role_policy" "api_policy"', maxsplit=1)[1].split(
                'resource "aws_iam_role" ', maxsplit=1
            )[0]
            assert "aws_dynamodb_table.aws_users.arn" in api_policy, (
                "api_v1.tf advertises AWS_USERS_TABLE but api_policy grants no "
                "read on it -- a latent 500 on the approve path"
            )

    def test_image_uri_changes_are_ignored_like_the_other_functions(self):
        """Release-engineering Plan 3 Task 8: terraform now OWNS api's
        image_uri (var.image_digest), so ignore_changes on it is gone --
        replaced by the same null-digest precondition agent_vend/grant_worker/
        revoke carry. See TestApiLiveAliasAndProvisionedConcurrency below for
        the rest of the cutover's shape."""
        api_tf = _read("api_v1.tf")

        assert "ignore_changes = [image_uri]" not in api_tf
        function_block = api_tf.split('resource "aws_lambda_function" "api"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]
        assert "var.image_digest" in function_block
        assert "precondition" in function_block


class TestApiLiveAliasAndProvisionedConcurrency:
    """feat/api-lambda-pc: the api Lambda gains a `live` alias + Provisioned
    Concurrency, mirroring aws_lambda_function.main / aws_lambda_alias.main_live
    / aws_lambda_provisioned_concurrency_config.main in lambda.tf (see
    TestMainLiveAliasLifecycle below and TestMainLambda in this file for the
    pattern being mirrored). These pin the NEW resources; main's own resources
    must stay completely untouched by this change (see
    TestMainLambdaIsUntouchedByApiPc at the bottom of this class group).
    """

    def _function_block(self) -> str:
        api_tf = _read("api_v1.tf")
        return api_tf.split('resource "aws_lambda_function" "api"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]

    def _alias_block(self) -> str:
        api_tf = _read("api_v1.tf")
        return api_tf.split('resource "aws_lambda_alias" "api_live"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]

    def _pc_block(self) -> str:
        """Release-engineering Plan 3 Task 8: PC moved from the alias
        (`aws_lambda_provisioned_concurrency_config.api`, now deleted) onto the VERSION
        (`..._config.api_version`)."""
        api_tf = _read("api_v1.tf")
        return api_tf.split('resource "aws_lambda_provisioned_concurrency_config" "api_version"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]

    def test_api_function_publishes_versions(self):
        assert "publish = true" in self._function_block()

    def test_api_live_alias_exists_and_points_at_the_published_version(self):
        api_tf = _read("api_v1.tf")

        assert 'resource "aws_lambda_alias" "api_live"' in api_tf
        alias_block = self._alias_block()
        assert 'name             = "live"' in alias_block
        assert "aws_lambda_function.api.function_name" in alias_block
        assert "aws_lambda_function.api.version" in alias_block

    def test_api_live_alias_ignores_function_version_changes(self):
        """Mirrors TestMainLiveAliasLifecycle.test_main_live_alias_ignores_function_version_changes
        below: make deploy (scripts/deploy_repoint_alias.py) publishes versions
        and repoints this alias out-of-band on every deploy, so terraform must
        not fight it back to a stale version on the next apply -- the same
        InvalidParameterValueException hazard MEMORY.md documents for main.
        """
        block = self._alias_block()

        assert "lifecycle" in block
        lifecycle_block = block.split("lifecycle", maxsplit=1)[1].split("}", maxsplit=1)[0]
        assert "ignore_changes" in lifecycle_block
        assert "function_version" in lifecycle_block

    def test_provisioned_concurrency_is_configured_on_the_version_not_the_alias(self):
        """Release-engineering Plan 3 Task 8: AWS rejects weighted routing on
        a PC-carrying alias, and CodeDeploy's canary uses weighted routing --
        so PC had to move off api_live onto the version CodeDeploy shifts.
        skip_destroy=true so terraform never takes warm capacity from a
        version still serving traffic mid-deployment (see
        tests/terraform/test_api_release.py for the full cutover contract)."""
        api_tf = _read("api_v1.tf")

        assert 'resource "aws_lambda_provisioned_concurrency_config" "api"' not in api_tf
        assert 'resource "aws_lambda_provisioned_concurrency_config" "api_version"' in api_tf
        pc_block = self._pc_block()
        assert "aws_lambda_function.api.function_name" in pc_block
        assert "aws_lambda_function.api.version" in pc_block
        assert "aws_lambda_alias" not in pc_block
        assert "provisioned_concurrent_executions = var.api_provisioned_concurrency" in pc_block
        assert "skip_destroy" in pc_block
        assert "true" in pc_block.split("skip_destroy", maxsplit=1)[1].split("\n", maxsplit=1)[0]

    def test_whoever_invokes_the_api_targets_the_live_alias_not_the_bare_function(self):
        """Provisioned Concurrency on an alias nobody invokes is a no-op --
        the whole point of this feature is that the synchronous invoke path
        lands on warm PC containers instead of a $LATEST cold start.

        GITHUB JIT TASK 7 changed WHO invokes, not WHAT must be invoked. The
        gateway now integrates with the trusted boundary, which reads and
        strips the human credential and then invokes the API itself -- so the
        alias requirement moved to the boundary's own target, and the
        invariant is asserted THERE rather than being dropped. Dropping it
        would silently return every request to a $LATEST cold start.
        """
        api_tf = _read("api_v1.tf")
        integration_block = api_tf.split('resource "aws_apigatewayv2_integration" "api_v1"', maxsplit=1)[1].split(
            "\nresource ", maxsplit=1
        )[0]

        assert "aws_lambda_alias.slack_boundary_live.arn" in integration_block
        assert "aws_lambda_function.api.invoke_arn" not in integration_block

        # The boundary's onward hop: the `live` alias, qualifier and all.
        authority_tf = _read("trusted_authority.tf")
        assert "function:${var.project_name}-api:live" in authority_tf, (
            "the boundary must invoke the live alias, or Provisioned Concurrency "
            "on it goes unused and every request cold-starts $LATEST"
        )

    def test_gateway_permission_is_scoped_to_the_live_alias_qualifier(self):
        """Lambda authorizes Invoke by matching the resource policy against
        BOTH FunctionName and Qualifier -- a permission naming only the
        unqualified function denies a call that carries a qualifier (the same
        rule pinned for the cross-invoke/self-invoke IAM grants in
        tests/test_terraform_scim.py). Since the integration above now invokes
        the alias, the gateway's own resource-based permission must name that
        same qualifier or every request is an AccessDeniedException."""
        api_tf = _read("api_v1.tf")
        permission_block = api_tf.split('resource "aws_lambda_permission" "api_v1_invoke"', maxsplit=1)[1]

        assert "aws_lambda_alias.api_live.name" in permission_block

    def test_no_stray_unqualified_gateway_permission_remains(self):
        """A leftover $LATEST-qualified aws_lambda_permission alongside the
        new alias-qualified one would be dead config at best and a second,
        broader invoke surface at worst."""
        api_tf = _read("api_v1.tf")
        permission_count = api_tf.count('resource "aws_lambda_permission" "api_v1_invoke"')

        assert permission_count == 1

    def test_reserved_concurrency_exceeds_provisioned_concurrency(self):
        """AWS allocates Provisioned Concurrency OUT OF a function's
        reserved_concurrent_executions ceiling, not in addition to it -- PC
        must be strictly less than the reservation or the apply fails.
        lambda.tf's main function spells out the identical invariant in a
        comment (`# >= the alias's provisioned concurrency (2)`) precisely
        because it is easy to change one number and forget the other; this
        pins the api function's equivalent relationship instead of leaving it
        as prose in a comment nothing checks.
        """
        function_block = self._function_block()
        reserved_match = re.search(r"reserved_concurrent_executions\s*=\s*(\d+)", function_block)
        assert reserved_match, "api function must set reserved_concurrent_executions"
        reserved = int(reserved_match.group(1))

        pc_match = re.search(r"provisioned_concurrent_executions\s*=\s*var\.(\w+)", self._pc_block())
        assert pc_match, "api function must have a provisioned concurrency config"
        default_match = re.search(
            rf'variable\s+"{pc_match.group(1)}"\s*\{{.*?default\s*=\s*(\d+)',
            (Path(__file__).parents[1] / "infrastructure" / "terraform" / "variables.tf").read_text(),
            re.DOTALL,
        )
        assert default_match, f"{pc_match.group(1)} must declare a numeric default"
        provisioned = int(default_match.group(1))

        assert reserved > provisioned, (
            f"reserved_concurrent_executions ({reserved}) must exceed "
            f"provisioned_concurrent_executions ({provisioned}) -- PC is "
            "allocated out of the reservation, not in addition to it"
        )


class TestMainLambdaIsUntouchedByApiPc:
    """feat/api-lambda-pc (Plan 3 Task 8) had to leave main's alias/PC
    resources and main's own function block untouched -- CLAUDE.md's
    terraform rule is that an unplanned version publish/alias move on `main`
    is the one apply-time hazard that breaks deploys. This class pinned that
    invariant for every task BEFORE main's own cutover.

    Plan 3 Task 10 legitimately changes main's PC config -- it is main's own
    cutover, mirroring api's Task 8 and slack_boundary's Task 9 shape: the
    alias-qualified `aws_lambda_provisioned_concurrency_config.main` is
    deleted in Commit A and replaced by the version-qualified `main_version`
    in Commit B (this commit). So the invariant this class pinned ("main's
    PC config is named `main`, unconditionally") is now the wrong shape to
    assert -- rewritten below to reference `main_version` instead, with the
    xfail markers Commit A carried now removed (P3-R22 pattern).
    """

    def test_lambda_tf_still_has_exactly_one_main_alias_and_one_main_pc_config(self):
        lambda_tf = _read("lambda.tf")

        assert lambda_tf.count('resource "aws_lambda_alias" "main_live"') == 1
        assert lambda_tf.count('resource "aws_lambda_provisioned_concurrency_config" "main_version"') == 1

    def test_main_provisioned_concurrency_count_is_unchanged(self):
        lambda_tf = _read("lambda.tf")
        block = lambda_tf.split('resource "aws_lambda_provisioned_concurrency_config" "main_version"', maxsplit=1)[
            1
        ].split("\nresource ", maxsplit=1)[0]

        assert "provisioned_concurrent_executions = var.main_provisioned_concurrency" in block


class TestAuditTableWiringOnBotFunctions:
    def _main_block(self) -> str:
        return (
            _read("lambda.tf")
            .split('resource "aws_lambda_function" "main"', maxsplit=1)[1]
            .split('resource "aws_lambda_alias"', maxsplit=1)[0]
        )

    def _revoke_block(self) -> str:
        return (
            _read("lambda.tf")
            .split('resource "aws_lambda_function" "revoke"', maxsplit=1)[1]
            .split('resource "aws_lambda_permission"', maxsplit=1)[0]
        )

    def test_revoke_lambda_receives_the_audit_table(self):
        """core emits audit from the revoke lambda too (scheduled expiry).

        Safe to set here: revoke has no alias and no provisioned concurrency,
        so changing its config is an ordinary in-place update.
        """
        assert "AUDIT_LOG_TABLE" in self._revoke_block()

    def test_main_lambda_does_not_set_the_audit_table_env_var(self):
        """Deliberately absent, so Task 14's apply stays purely additive.

        Setting it on `main` would be a functional NO-OP -- src/config.py
        get_table_name() already falls back to TABLE_DEFAULTS["audit_log"] ==
        "CloudAccess-AuditLog", the exact name declared in dynamodb.tf. But
        `main` has publish = true with aws_lambda_alias.main_live pinned to
        aws_lambda_function.main.version, and that alias carries provisioned
        concurrency. Any config change therefore forces a version publish and
        an alias move on a PC-pinned alias -- the highest-risk, known-failing
        operation in this project's deploy history -- to buy exactly nothing.
        """
        assert "AUDIT_LOG_TABLE" not in self._main_block()

    def test_audit_table_name_default_makes_the_main_env_var_unnecessary(self):
        """The no-op claim above is only safe while these two agree."""
        from src.config import TABLE_DEFAULTS

        dynamodb_tf = _read("dynamodb.tf")
        block = dynamodb_tf.split('resource "aws_dynamodb_table" "audit_log"', maxsplit=1)[1]

        assert f'name         = "{TABLE_DEFAULTS["audit_log"]}"' in block

    def test_bot_execution_role_can_write_the_audit_table(self):
        iam_tf = _read("iam.tf")
        exec_policy = iam_tf.split('resource "aws_iam_role_policy" "lambda_exec_policy"', maxsplit=1)[1].split(
            'resource "aws_iam_role" "scheduler_role"', maxsplit=1
        )[0]

        assert "aws_dynamodb_table.audit_log.arn" in exec_policy


class TestMainLiveAliasLifecycle:
    def _alias_block(self) -> str:
        return (
            _read("lambda.tf")
            .split('resource "aws_lambda_alias" "main_live"', maxsplit=1)[1]
            .split("resource ", maxsplit=1)[0]
        )

    def test_main_live_alias_ignores_function_version_changes(self):
        """make deploy (scripts/deploy_repoint_alias.py) publishes versions and
        repoints this alias out-of-band on every code deploy; terraform owns
        the alias's existence, the deploy pipeline owns which version it
        points at. Without this lifecycle block, any terraform apply run
        after a deploy would try to move `live` back to the stale version
        terraform still has recorded -- and since main_live carries
        Provisioned Concurrency, that move hits the known
        InvalidParameterValueException from MEMORY.md's deploy runbook.
        Removing this block silently reintroduces that failure mode, so this
        test exists to catch the removal.
        """
        block = self._alias_block()

        assert "lifecycle" in block
        lifecycle_block = block.split("lifecycle", maxsplit=1)[1].split("}", maxsplit=1)[0]
        assert "ignore_changes" in lifecycle_block
        assert "function_version" in lifecycle_block


class TestObservability:
    def test_api_lambda_log_group_pins_retention(self):
        logs_tf = _read("logs.tf")

        assert 'resource "aws_cloudwatch_log_group" "api"' in logs_tf
        assert "retention_in_days = 30" in logs_tf

    def test_http_api_access_log_group_exists(self):
        logs_tf = _read("logs.tf")
        api_tf = _read("api_v1.tf")

        assert 'resource "aws_cloudwatch_log_group" "api_access"' in logs_tf
        assert "aws_cloudwatch_log_group.api_access.arn" in api_tf

    def test_http_api_alarm_uses_apiid_and_lowercase_5xx(self):
        """HTTP APIs emit 5xx with dimension ApiId; ApiName/5XXError never fires."""
        alarms_tf = _read("alarms.tf")
        block = alarms_tf.split('resource "aws_cloudwatch_metric_alarm" "api_v1_5xx"', maxsplit=1)[1].split(
            "resource ", maxsplit=1
        )[0]

        assert 'metric_name         = "5xx"' in block
        assert "ApiId" in block
        assert "ApiName" not in block

    def test_api_lambda_error_alarm_publishes_to_the_existing_topic(self):
        alarms_tf = _read("alarms.tf")
        block = alarms_tf.split('resource "aws_cloudwatch_metric_alarm" "api_lambda_errors"', maxsplit=1)[1].split(
            "resource ", maxsplit=1
        )[0]

        assert 'metric_name         = "Errors"' in block
        assert "alarm_actions       = local.ops_alarm_actions" in block  # alerts + ops_email

    def test_existing_rest_api_alarm_is_untouched(self):
        """The Slack REST API's alarm keeps its REST-only metric shape."""
        alarms_tf = _read("alarms.tf")
        block = alarms_tf.split('resource "aws_cloudwatch_metric_alarm" "apigw_5xx"', maxsplit=1)[1].split(
            "resource ", maxsplit=1
        )[0]

        assert 'metric_name         = "5XXError"' in block
        assert "ApiName" in block


class TestOutputs:
    def test_api_endpoint_is_exported(self):
        outputs_tf = _read("outputs.tf")

        assert "api_v1_endpoint" in outputs_tf
        assert "aws_apigatewayv2_api.api_v1.api_endpoint" in outputs_tf


# Task 17 deleted class TestMakefile: its one test read the `update-lambdas`
# target to prove the api Lambda ships the shared image. Terraform now declares
# that image from var.image_digest -- see tests/terraform/test_api_release.py
# and test_image_digest_variable.py.
