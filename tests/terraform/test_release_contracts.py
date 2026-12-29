"""Spec 4.5's terraform contract bullets.

SEVERAL OF THESE ARE FALSE TODAY, ON PURPOSE. Plan 3 moves image ownership
to terraform one function at a time and gives the boundary/agent-vend/
grant-worker functions aliases; until then every shared-image Lambda pins
``:latest`` with ``ignore_changes = [image_uri]``, and PC configs are still
alias-qualified (AWS forbids weighted routing on a PC-carrying alias, so PC
has to leave the alias before CodeDeploy canaries are possible). The REST
deployment's ``triggers`` hash and ``deploy_hook.tf`` (Plan 2 Task 14) are no
longer in that list -- both exist now; see
test_the_rest_deployment_trigger_hash_references_every_integration_and_method
and test_the_deployment_hook_lambda_is_not_in_the_application_image below,
neither xfailed. The four flag contracts below are no longer xfailed either:
Plan 4 Task 10 renamed the rollout variables to ``flag_<name>`` and wired the
``FLAG_*`` projection, so they assert for real. Every one of the STILL-false
contracts carries ``xfail(strict=True)`` rather than being deleted or
skipped, and the choice matters:

  * a skipped test is a test nobody runs, and a marker deselected in
    conftest is a test nobody REMEMBERS to re-enable;
  * xfail(strict=True) runs on every suite, and the moment the HCL changes
    to make the contract true, the test XPASSes -- which strict mode turns
    into a FAILURE. Whoever lands that HCL change is forced to delete the
    marker in the same PR, rather than leaving a stale exemption behind.

Text-scan, not hcl2: see tests/terraform/_hcl.py's docstring. Every
per-resource bound below goes through ``_hcl.block()`` (or the thin
``variable_block()`` sibling added alongside this module) rather than a
hand-rolled brace counter, per that module's own "bound every search to the
resource" rule -- a second brace counter here would silently diverge from
it the first time a heredoc or a stray brace-in-a-string appeared in a new
resource.
"""

from __future__ import annotations

import json
import re
from pathlib import Path


import scripts.release as release
from scripts.plan_policy import IMAGE_URI_EXEMPT_FUNCTIONS
from src.core.flags import FLAGS, env_var_name
from src.core.manifest import ENTRYPOINT_MODULES, all_manifests
from tests.terraform._hcl import (
    LANE_GROUPS,
    all_tf_text,
    block,
    env_names,
    function_block,
    no_comments,
    tf_text,
    variable_block,
)
from tests.terraform.test_entrypoint_manifests import TERRAFORM_FUNCTIONS

#: Every shared-image Lambda terraform declares, as (file, resource).
#: The GitHub JIT functions are excluded: they are count-gated, do not
#: exist, and already follow the digest pattern this plan is generalising.
SHARED_IMAGE_FUNCTIONS = {
    "main": "lambda.tf",
    "revoke": "lambda.tf",
    "api": "api_v1.tf",
    "agent_vend": "agent_vending.tf",
    "grant_worker": "grant_worker.tf",
    "slack_boundary": "trusted_authority.tf",
    "oci_lane": "oci_lane.tf",
    "gcp_lane": "gcp_lane.tf",
    "azure_lane": "azure_lane.tf",
}

#: The terraform variable name each flag drives, landed in Plan 4 Task 10
#: (src/core/flags.py's env_var_name / rollout_value docstrings). HAND
#: WRITTEN, not derived by calling env_var_name()/a comprehension over
#: FLAGS: a derived map makes the `assert set(FUTURE_FLAG_VARIABLES) ==
#: <rollout flags>` check below tautological (it could never fail, since the left side
#: is built FROM the right side) and would silently launder a typo in the
#: shared naming convention itself into this test agreeing with it. Two of
#: these are count gates whose Plan-4 variable name is not yet decided by
#: any other source of truth -- this dict is what pins the naming the
#: moment Plan 4 lands it.
FUTURE_FLAG_VARIABLES = {
    "provider.azure_primary": "flag_provider_azure_primary",
    "provider.azure_dev": "flag_provider_azure_dev",
    "provider.azure_research": "flag_provider_azure_research",
    "lanes.gcp_prune_expired_bindings": "flag_lanes_gcp_prune_expired_bindings",
    "revoke.aws_confirm_deletion": "flag_revoke_aws_confirm_deletion",
    "revoke.expiry_sweep": "flag_revoke_expiry_sweep",
    "revoke.expiry_sweep_auto_revoke": "flag_revoke_expiry_sweep_auto_revoke",
    "revoke.coverage_truncation_holds": "flag_revoke_coverage_truncation_holds",
    "agent_sessions.close_expired": "flag_agent_sessions_close_expired",
    "api_keys.revoke_on_offboarding": "flag_api_keys_revoke_on_offboarding",
    "github_jit.multi_org_picker": "flag_github_jit_multi_org_picker",
    "github_jit.web_requests": "flag_github_jit_web_requests",
    "github_jit.mcp_requests": "flag_github_jit_mcp_requests",
    "github_jit.team_requests": "flag_github_jit_team_requests",
    "provider.revoke_via_worker": "flag_provider_revoke_via_worker",
    "provider.grant_via_worker": "flag_provider_grant_via_worker",
    "provider.aws_gov": "flag_provider_aws_gov",
    "provider.oci": "flag_provider_oci",
    "provider.gcp": "flag_provider_gcp",
    "slack.account_scoped_permission_picker": "flag_slack_account_scoped_permission_picker",
    "requests.replace_automated_pending": "flag_requests_replace_automated_pending",
    "requests.refuse_recent_identical_grant": "flag_requests_refuse_recent_identical_grant",
    "github_jit.accept_requests": "flag_github_jit_accept_requests",
    "github_jit.workers_enabled": "flag_github_jit_workers_enabled",
    "github_jit.grant_enabled": "flag_github_jit_grant_enabled",
    "revoke.expiry_verify_close": "flag_revoke_expiry_verify_close",
    "revoke.expiry_retry": "flag_revoke_expiry_retry",
    "revoke.tencent_absent_codes": "flag_revoke_tencent_absent_codes",
    "revoke.alicloud_exact_absent_codes": "flag_revoke_alicloud_exact_absent_codes",
    "grants.keep_schedule_on_decline": "flag_grants_keep_schedule_on_decline",
    "console.roles": "flag_console_roles",
    "grants.create_conflict_retry": "flag_grants_create_conflict_retry",
    "grants.refuse_permanent_roles": "flag_grants_refuse_permanent_roles",
    "slack.account_search_projection": "flag_slack_account_search_projection",
    "sync.provider_role_catalogs": "flag_sync_provider_role_catalogs",
    "sandbox.leases": "flag_sandbox_leases",
}


def test_shared_image_functions_agrees_with_the_manifest_terraform_map():
    """Two hand-written maps of the same six functions exist in this
    package (this module's SHARED_IMAGE_FUNCTIONS and
    test_entrypoint_manifests.TERRAFORM_FUNCTIONS); a rename applied to only
    one would make every assertion below silently check the wrong resource."""
    from_manifests = {resource: filename for _, (filename, resource) in TERRAFORM_FUNCTIONS.items()}

    assert from_manifests == SHARED_IMAGE_FUNCTIONS


def test_every_entrypoint_module_is_a_terraform_function():
    """A new entrypoint added to ENTRYPOINT_MODULES with no HCL, or a new
    shared-image function with no manifest, both fail here."""
    assert len(ENTRYPOINT_MODULES) == len(SHARED_IMAGE_FUNCTIONS)
    assert set(all_manifests()) == set(ENTRYPOINT_MODULES)


def test_no_function_declares_a_flag_env_var_its_manifest_does_not_read():
    """The reverse of the FLAG_* env contract. A FLAG_ variable set on a
    function that reads no such flag is dead configuration that a reviewer
    will mistake for a live control. No longer trivial since Plan 4 Task 10
    wired the projection: every FLAG_ variable now on a function has to be
    covered by that function's manifest."""
    for dotted, (filename, resource) in TERRAFORM_FUNCTIONS.items():
        declared_flag_vars = {name for name in env_names(tf_text(filename), resource) if name.startswith("FLAG_")}
        manifest = all_manifests()[dotted]
        allowed = {env_var_name(name) for name in manifest.flags_read}

        assert declared_flag_vars <= allowed, (
            f"{dotted} declares {declared_flag_vars - allowed}, which its MANIFEST's flags_read does not cover"
        )


def test_every_flag_read_by_a_manifest_is_projected_as_a_flag_env_var():
    """The forward half of the FLAG_* contract: a manifest that declares
    `flags_read` sees that flag arrive as `FLAG_<NAME>` in its function's
    environment. TRUE SINCE PLAN 4 TASK 10, which renamed the five rollout
    variables to ``flag_<name>`` and added the explicit per-function
    ``FLAG_X = tostring(var.flag_x)`` lines; src.app, src.api.handler and
    src.app_identity_boundary are the three manifests that exercise it.

    Guarded by an explicit "found any" assertion: without it, an emptied
    manifest registry (every `flags_read` reduced to `()`) would make the
    loop body never execute and this test pass for the wrong reason --
    "there was nothing to check" rather than "the projection exists".
    """
    checked_any = False
    for dotted, (filename, resource) in TERRAFORM_FUNCTIONS.items():
        manifest = all_manifests()[dotted]
        if not manifest.flags_read:
            continue
        checked_any = True
        configured = env_names(tf_text(filename), resource)
        expected = {env_var_name(name) for name in manifest.flags_read}

        assert expected <= configured, f"{dotted} reads {manifest.flags_read} but terraform projects none of {expected}"

    assert checked_any, "no manifest declares flags_read -- this contract is untested, not satisfied"


def test_every_rollout_flag_has_a_terraform_variable_defaulting_to_false():
    """Spec 4.5, second bullet. A flag with no variable cannot be flipped by
    a reviewed one-line PR, which is the entire point of the rollout tier.
    The flag_<name> naming landed in Plan 4 Task 10 (the legacy inputs were
    provider_revoke_via_worker, enable_grant_worker_seam, github_jit_*)."""
    variables = no_comments(tf_text("variables.tf"))

    # ROLLOUT TIER ONLY, per Plan 4 Decision 1: a kill-tier flag has NO
    # terraform variable by design (it is moved by `make kill` writing the
    # CloudAccess-KillSwitches table, and a variable would give it a second,
    # unreviewed way to change value). Comparing against all of FLAGS would
    # demand a variable for platform.kill_switch_selftest that must not exist.
    rollout_flags = {flag.name for flag in FLAGS.values() if flag.tier == "rollout"}

    assert rollout_flags, "no rollout-tier flags -- this mapping check would be vacuous"
    assert set(FUTURE_FLAG_VARIABLES) == rollout_flags, (
        "a rollout flag was added or removed without updating this mapping"
    )

    for flag_name, variable in FUTURE_FLAG_VARIABLES.items():
        assert re.search(rf'variable\s+"{variable}"\s*\{{', variables), (
            f"{flag_name} has no terraform variable {variable}"
        )


def test_every_rollout_variable_defaults_to_off():
    """Dark by default (spec 4.4): every flag_<name> variable defaults to
    `false` (Plan 4 Task 10 introduced them)."""
    variables = no_comments(tf_text("variables.tf"))
    for variable in FUTURE_FLAG_VARIABLES.values():
        body = variable_block(variables, variable)

        assert re.search(r"default\s*=\s*false", body), f"{variable} is not dark by default"


def test_every_rollout_flag_is_projected_onto_at_least_one_function():
    """A variable nobody projects is a variable that cannot change anything,
    and a reviewer flipping it would get a green apply and no effect."""
    everything = "\n".join(no_comments(text) for text in all_tf_text().values())

    for variable in FUTURE_FLAG_VARIABLES.values():
        assert f"var.{variable}" in everything, f"var.{variable} is projected nowhere"


def test_no_provisioned_concurrency_config_targets_an_alias():
    """Spec 4.5, sixth bullet, and verified fact 3: AWS rejects weighted
    routing on an alias that carries PC, so CodeDeploy canaries are
    impossible while any PC sits on an alias.

    False today: lambda.tf's `main`, api_v1.tf's `api`, and
    trusted_authority.tf's `slack_boundary_live` PC configs all use
    `qualifier = aws_lambda_alias.*_live.name`. Plan 3 moves them to
    `aws_lambda_function.*.version` per function.

    Bounded to `aws_lambda_provisioned_concurrency_config` blocks only, via
    `_hcl.block()`: other resources (permissions, the invoker) legitimately
    reference the alias forever, and scanning the whole file would make
    this assertion unable to ever pass.

    Guarded by an explicit "found any" assertion: without it, a
    configuration with zero PC blocks (a bug in the scan, or every PC
    resource renamed away from this resource type) would make the
    violations list vacuously empty and XPASS this contract for the wrong
    reason.
    """
    violations = []
    found_any = False

    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for match in re.finditer(r'resource\s+"aws_lambda_provisioned_concurrency_config"\s+"(\w+)"', stripped):
            name = match.group(1)
            found_any = True
            body = block(stripped, "aws_lambda_provisioned_concurrency_config", name)
            qualifier_match = re.search(r"qualifier\s*=\s*(\S+)", body)
            if qualifier_match and "aws_lambda_alias." in qualifier_match.group(1):
                violations.append(f"{filename}:{name}")

    assert found_any, "no aws_lambda_provisioned_concurrency_config resource found at all -- has the HCL moved?"
    assert not violations, f"these PC configs target an alias: {violations}"


def test_the_deployment_hook_lambda_is_not_in_the_application_image():
    """Spec 4.3: a hook inside the image that always reported Failed would
    roll back every later release, including the one fixing the hook.

    Made true by Plan 2 Task 14's deploy_hook.tf.

    Bounded to EACH `aws_lambda_function` resource in the file via
    `function_block()`, and matched with whitespace-tolerant regexes (per
    this package's R2 convention), rather than exact-string / whole-file
    checks: deploy_hook.tf declares one Lambda (the hook itself) today, but
    checking only the first one found (whichever that happens to be, by
    declaration order) would leave a future second function's violation
    invisible. Every function found must independently satisfy the three
    assertions, and at least one must be found at all.
    """
    hook_names = re.findall(r'resource\s+"aws_lambda_function"\s+"(\w+)"', no_comments(tf_text("deploy_hook.tf")))
    assert hook_names, "deploy_hook.tf declares no aws_lambda_function resource"

    for hook_name in hook_names:
        hook_block = function_block(tf_text("deploy_hook.tf"), hook_name)

        package_type_match = re.search(r'package_type\s*=\s*"(\w+)"', hook_block)
        assert package_type_match is None or package_type_match.group(1) == "Zip", (
            f"{hook_name} declares a non-Zip package_type"
        )
        assert not re.search(r"\bimage_uri\s*=", hook_block), f"{hook_name} is built from an image, not a zip"
        assert re.search(r"\bfilename\s*=", hook_block), f"{hook_name} must be a zip built by archive_file"


def test_the_codedeploy_application_exists_with_no_live_deployment_groups():
    """Phase 2 ships the application and the hook DARK; Plan 3 Task 4 adds
    the deployment-group SHAPE (one `for_each` resource block driven by
    `local.release_functions`) but keeps it a no-op by starting that map
    empty -- a deployment group would make CodeDeploy the traffic owner for
    a function whose alias `make deploy` still moves out of band, and that
    stays true until a cutover task (5-10) adds the function's entry.

    UPDATED FROM "no aws_codedeploy_deployment_group resource at all"
    (Plan 2's fact) TO "exactly one such resource, for_each-ed over a map
    that is currently empty" (Plan 3 Task 4's fact) -- Task 4 legitimately
    supersedes the older, stricter claim rather than breaking it by
    accident. Assert on the SHAPE (one resource, for_each over the local,
    that local literally `{}`) rather than "the string does not appear
    anywhere", which is no longer true once codedeploy_groups.tf exists.

    Whitespace-tolerant per R2: an exact `'compute_platform = "Lambda"'`
    string breaks the moment the HCL is `terraform fmt`'d to a different
    column alignment, which is otherwise a no-op change."""
    text = no_comments(tf_text("deploy_hook.tf"))

    app_match = re.search(r'resource\s+"aws_codedeploy_app"\s+"(\w+)"', text)
    assert app_match, 'no resource "aws_codedeploy_app" found'
    app_body = block(text, "aws_codedeploy_app", app_match.group(1))
    assert re.search(r'compute_platform\s*=\s*"Lambda"', app_body)

    groups_text = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")
    group_names = set(re.findall(r'resource\s+"aws_codedeploy_deployment_group"\s+"(\w+)"', groups_text))
    assert group_names == {"this"} | LANE_GROUPS, (
        f"expected exactly 'this' plus the lane groups {sorted(LANE_GROUPS)} as aws_codedeploy_deployment_group "
        f"resources in codedeploy_groups.tf, got {group_names or 'none'}"
    )
    group_body = block(groups_text, "aws_codedeploy_deployment_group", "this")
    assert re.search(r"for_each\s*=\s*local\.release_functions", group_body), (
        "aws_codedeploy_deployment_group.this must be for_each-ed over local.release_functions"
    )

    everything = "\n".join(no_comments(body) for body in all_tf_text().values())
    all_group_names = set(re.findall(r'resource\s+"aws_codedeploy_deployment_group"\s+"(\w+)"', everything))
    assert all_group_names == {"this"} | LANE_GROUPS, (
        f"expected the only aws_codedeploy_deployment_group resources anywhere in the tree to be "
        f"'this' plus the lane groups {sorted(LANE_GROUPS)} (in codedeploy_groups.tf), got {all_group_names}"
    )
    for lane_group in LANE_GROUPS:
        lane_body = block(groups_text, "aws_codedeploy_deployment_group", lane_group)
        assert not re.search(r"for_each", lane_body), f"{lane_group} is its own resource, not a for_each"
        assert re.search(r'deployment_config_name\s*=\s*"CodeDeployDefault\.LambdaAllAtOnce"', lane_body)
        assert sorted(re.findall(r"aws_cloudwatch_metric_alarm\.(\w+)\[0\]\.alarm_name", lane_body)) == sorted(
            [f"{lane_group}_errors", f"{lane_group}_throttles"]
        ), f"{lane_group} names only its own Errors and Throttles alarms"


def test_the_pc_reconciler_runs_daily_and_only_alarms():
    """Spec 4.6: it reports, it never deletes. Deletion stays a reviewed
    workflow step."""
    text = no_comments(tf_text("deploy_hook.tf"))

    assert "pc_reconcile" in text
    assert "rate(1 day)" in text or "cron(" in text
    assert "aws_cloudwatch_metric_alarm" in text


def test_no_lambda_ignores_changes_to_its_image_uri():
    """Spec 4.5, third bullet, first half. `ignore_changes = [image_uri]` is
    what let make deploy and terraform own the same Lambda: an apply could
    put version N+1's configuration on version N's image. That is the root
    cause the whole design removes.

    Checked as TEXT, not against plan JSON: `terraform show -json` emits
    `configuration.root_module.resources[].expressions` but carries no
    lifecycle meta-arguments at all, so a plan-policy rule cannot see this.
    """
    for resource, filename in SHARED_IMAGE_FUNCTIONS.items():
        body = function_block(tf_text(filename), resource)

        # `ignore_changes = all` (no brackets, no per-attribute list) is a
        # DIFFERENT valid HCL form that ignores every attribute including
        # image_uri; a bracket-only regex would miss it and this contract
        # would silently pass on a still-worse configuration.
        assert not re.search(r"ignore_changes\s*=\s*all\b", body), f"{resource} ignores changes to ALL attributes"

        ignore_match = re.search(r"ignore_changes\s*=\s*\[([^\]]*)\]", body)
        if ignore_match:
            tokens = {token.strip() for token in ignore_match.group(1).split(",")}
            assert "image_uri" not in tokens, f"{resource} still ignores changes to image_uri"


def test_every_shared_image_lambda_references_the_digest_variable():
    """Spec 4.5, third bullet, second half. One digest variable means a
    digest change publishes a new version of every function in ONE apply,
    so image, environment and image configuration cannot diverge."""
    for resource, filename in SHARED_IMAGE_FUNCTIONS.items():
        body = function_block(tf_text(filename), resource)

        assert "var.image_digest" in body, f"{resource} does not pin var.image_digest"
        assert ":latest" not in body, f"{resource} still deploys a mutable tag"


def test_every_image_packaged_lambda_outside_github_jit_is_classified():
    """The tripwire P3-R27 asks for: a NEW Image-packaged Lambda outside the
    GitHub JIT lane must be either one of the six shared-image functions or
    an explicit, reasoned entry in scripts/plan_policy.py's
    IMAGE_URI_EXEMPT_FUNCTIONS -- never silently neither. Both
    `_rule_image_uri_unpinned` (which scans every aws_lambda_function
    unconditionally) and the HCL contract above (scoped to
    SHARED_IMAGE_FUNCTIONS) would otherwise let a genuinely-unmigrated
    function pass unnoticed: the plan-policy rule would warn-or-fail on it
    correctly, but nothing would force a human to have DECIDED which side of
    the line it belongs on.

    github_jit.tf's 12 functions are excluded with the same rationale
    SHARED_IMAGE_FUNCTIONS' own comment and test_every_lambda_invoker_names_
    an_alias's docstring already use: that lane is explicitly out of this
    plan's scope and disabled by default (github_jit_*_enabled = false in
    terraform.tfvars), tracked and re-evaluated separately.

    deploy_hook is a zip-packaged function (package_type Zip, no image_uri
    attribute at all) and is correctly absent from BOTH sets -- it is
    neither shared-image nor exempt, it simply has nothing to classify.
    """
    all_text = all_tf_text()
    image_packaged: set[str] = set()
    for filename, text in all_text.items():
        if filename == "github_jit.tf":
            continue
        stripped = no_comments(text)
        for match in re.finditer(r'resource\s+"aws_lambda_function"\s+"(\w+)"', stripped):
            name = match.group(1)
            body = function_block(text, name)
            if re.search(r'package_type\s*=\s*"Image"', body):
                image_packaged.add(f"aws_lambda_function.{name}")

    classified = {f"aws_lambda_function.{resource}" for resource in SHARED_IMAGE_FUNCTIONS} | set(
        IMAGE_URI_EXEMPT_FUNCTIONS
    )

    unclassified = image_packaged - classified
    assert not unclassified, (
        f"these Image-packaged Lambdas (outside github_jit.tf) are neither in "
        f"SHARED_IMAGE_FUNCTIONS nor scripts/plan_policy.py's "
        f"IMAGE_URI_EXEMPT_FUNCTIONS: {unclassified} -- classify which side "
        "of the shared-image digest contract each one is on"
    )
    # And the reverse: nothing classified as exempt or shared-image should be
    # a phantom entry naming a function that no longer exists.
    phantom = classified - image_packaged
    assert not phantom, f"classified but not found as an Image-packaged aws_lambda_function: {phantom}"


#: An invoker line: an env var ASSIGNMENT whose NAME says it names a
#: function/lambda (`*_FUNCTION_NAME`/`*_LAMBDA_NAME`/`*_ARN`/`*_LAMBDA_ARN`),
#: or a target/URI attribute (`arn`, `uri`, `integration_uri`) inside a
#: scheduler target or gateway integration -- bounded to these because a
#: bare `aws_lambda_function.X.arn`/`.function_name` reference is legitimate
#: and permanent everywhere else this configuration uses it: IAM policy
#: statements/ARN globs, CloudWatch log group names, alarm dimensions,
#: outputs, and the alias/permission/PC resources that define the alias in
#: the first place. Scanning those too would make this contract unable to
#: ever XPASS once Plan 3 lands, which is exactly the trap strict xfail
#: exists to catch.
#:
#: `_ARN`/`_LAMBDA_ARN` was added after fix round 1: `REVOKE_LAMBDA_ARN`
#: (lambda.tf, api_v1.tf) is an env var ASSIGNMENT read by
#: src/services/revocation.py and src/core/agent_grants.py as an EventBridge
#: Scheduler `target_arn` -- a live invoker exactly like the
#: `*_FUNCTION_NAME` vars, just named with an `_ARN` suffix instead. The
#: original `_FUNCTION_NAME|_LAMBDA_NAME`-only allowlist let it through
#: invisibly, which would have let Plan 3 alias every OTHER invoker and
#: still XPASS this test with REVOKE_LAMBDA_ARN still bare.
#:
#: `invoke_arn` was added to the RHS alternation after fix round 2, so a
#: future bare REST-style `uri = aws_lambda_function.X.invoke_arn` (today
#: only `aws_lambda_alias.*.invoke_arn` appears, in api_gateway.tf) is
#: caught the same way `.arn`/`.function_name` already are; it does not
#: change today's failure list, since no such reference exists yet.
#:
#: Indexed, count-gated references (`aws_lambda_function.github_sync[0]`,
#: `github_reconcile[0]`, in github_jit.tf) are DELIBERATELY excluded: `\w+`
#: does not match past the `[`, so those never match this pattern at all.
#: The GitHub JIT lane is out of scope for this plan (SHARED_IMAGE_FUNCTIONS'
#: own comment) and disabled by default, so widening the pattern to
#: `\w+(?:\[\d+\])?` to reach them is left as a conscious future decision,
#: not something this contract accidentally does or doesn't do today.
_INVOKER_REFERENCE = re.compile(
    r"^\s*(?:[A-Z][A-Z0-9_]*(?:_FUNCTION_NAME|_LAMBDA_NAME|_LAMBDA_ARN|_ARN)|arn|uri|integration_uri)\s*=.*?"
    r"aws_lambda_function\.(\w+)\.(function_name|arn|invoke_arn)",
    re.MULTILINE,
)


def test_every_lambda_invoker_names_an_alias():
    """Spec 4.5, last bullet, and lesson 3. An invoker that names an
    unqualified function invokes $LATEST, which after any apply is the
    newest version -- never canaried, never rolled back with the alias.

    False today: api_v1.tf/lambda.tf's `REVOKE_LAMBDA_NAME`,
    `REVOKE_LAMBDA_ARN`, `SLACK_GATEWAY_FUNCTION_NAME`,
    `AGENT_VEND_FUNCTION_NAME`, and `GRANT_WORKER_FUNCTION_NAME` all assign a
    bare `aws_lambda_function.<name>.(function_name|arn)`, and scheduler.tf's
    `account_sync` schedule targets `aws_lambda_function.revoke.arn`
    directly -- `revoke`, `slack_boundary`, `agent_vend` and `grant_worker`
    have no alias yet (`main` and `api` already do and are excluded from
    this failure list; see keep_warm_main/redrive_* in scheduler.tf, which
    already target `aws_lambda_alias.main_live`).

    TRUE SINCE PLAN 3 TASK 12 (un-xfailed there), with two qualifications an
    HCL-only scan cannot express on its own:

      * SLACK_GATEWAY_FUNCTION_NAME keeps the BARE function name in HCL on
        purpose, and is qualified IN CODE -- src/services/slack_client.py
        passes `Qualifier=SLACK_GATEWAY_INVOKE_QUALIFIER` ("live"), the same
        shape ruling P3-R20 used for the revoke worker. The env var is also
        the boundary's identity to its callers, so a value carrying a
        qualifier would have to be un-suffixed by anything wanting the name
        alone. The code-level qualification is therefore ASSERTED here, in
        the .py, rather than assumed: both the constant and its use on the
        invoke must be present, so deleting either fails this contract.
      * the deploy hook has NO ALIAS BY DESIGN (design 4.3,
        deploy/hook/handler.py's docstring): it is a zip with no alias and no
        deployment group, replaced in place by a revert PR's apply, so
        $LATEST *is* its deployed code and canary/rollback do not apply to
        it. The exemption is self-policing -- it asserts no alias references
        the hook, so it dies the moment someone gives it one.

    KNOWN BLIND SPOT: lambda.tf:44 sets SLACK_GATEWAY_FUNCTION_NAME on main
    to an interpolated literal ("${var.project_name}-slack-boundary"), which
    `_INVOKER_REFERENCE` never matches at all -- this scan has never seen it,
    before or after this change. It is covered by the code-level assertion
    below, which applies to every caller of the one gateway function.
    """
    unqualified = []

    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for match in _INVOKER_REFERENCE.finditer(stripped):
            reference = f"aws_lambda_function.{match.group(1)}.{match.group(2)}"
            if match.group(1) == "slack_boundary" and match.group(2) == "function_name":
                continue  # qualified in code; asserted below
            if match.group(1) == "deploy_hook":
                continue  # no alias by design; asserted below
            unqualified.append(f"{filename}:{reference}")

    assert not unqualified, f"these invoker references name an unqualified function rather than an alias: {unqualified}"

    # The Slack gateway's code-level qualification, which the HCL scan above
    # deliberately defers to. Both halves, so neither can be dropped alone.
    gateway_source = (Path(__file__).parents[2] / "src" / "services" / "slack_client.py").read_text()
    assert 'SLACK_GATEWAY_INVOKE_QUALIFIER = "live"' in gateway_source, (
        "SLACK_GATEWAY_FUNCTION_NAME is a bare function name in HCL, and the constant that "
        "qualifies it in code is gone -- every Slack call would reach $LATEST"
    )
    assert "Qualifier=SLACK_GATEWAY_INVOKE_QUALIFIER" in gateway_source, (
        "the Slack gateway constant exists but no invoke passes it as a Qualifier"
    )

    # The hook exemption, self-policing: it is valid only while the hook
    # genuinely has no alias.
    everything = "\n".join(no_comments(text) for text in all_tf_text().values())
    for alias_name in re.findall(r'resource\s+"aws_lambda_alias"\s+"(\w+)"', everything):
        alias_body = block(everything, "aws_lambda_alias", alias_name)
        assert "aws_lambda_function.deploy_hook" not in alias_body, (
            f"aws_lambda_alias.{alias_name} gives the deploy hook an alias -- the exemption above "
            "is no longer justified and the hook must be qualified like every other invoker"
        )


def test_every_alias_behind_a_gateway_has_a_deployment_group_and_a_hook():
    """Spec 4.5, fifth bullet, and lesson 3: the boundary served /oauth/*
    with master's image because a route reached a function whose image had
    never contained the handler.

    Derives the alias set from INSIDE `aws_api_gateway_integration`/
    `aws_apigatewayv2_integration` resource blocks specifically (via
    `_hcl.block()`), not from any `aws_lambda_alias.*` reference anywhere in
    the tree: fix round 1 found the naive whole-file sweep also picking up
    `main_live` from scheduler.tf's keep_warm/redrive targets and iam.tf's
    policy ARNs, neither of which sits behind an API Gateway route. Both
    api_gateway.tf's REST integration (`.invoke_arn`) and api_v1.tf's HTTP
    API integration (`.arn` -- HTTP API integrations accept the plain alias
    ARN, per that file's own comment) point at `slack_boundary_live` today,
    so the bounded set must be exactly `{"slack_boundary_live"}`.

    TRUE SINCE PLAN 3 TASK 12 (un-xfailed there). The detector had to be
    pointed at the places the two halves actually landed -- it was written
    against a shape that never shipped, and as written it could not pass:

      * the deployment groups are ONE `for_each` resource in
        codedeploy_groups.tf (not deploy_hook.tf), keyed by the literal AWS
        FUNCTION NAME (ruling P3-R14) rather than by the terraform alias
        address, so `aws_lambda_alias.slack_boundary_live.name` appears in no
        group body at all. The alias is resolved to its function name and
        that name is looked up in `local.release_functions`.
      * `BeforeAllowTraffic` is not in the HCL: the AppSpec is built at
        deploy time by scripts/release.py (the brief's design -- CodeDeploy
        for Lambda takes the AppSpec inline in create_deployment, so there is
        no file for terraform to declare). It is asserted against
        `release.build_appspec`'s actual output.

    Both halves are checked at the same strength as before -- a missing group
    or a missing hook still fails -- just in the locations the implementation
    uses.
    """
    aliased = set()
    for text in all_tf_text().values():
        stripped = no_comments(text)
        for resource_type in ("aws_api_gateway_integration", "aws_apigatewayv2_integration"):
            for match in re.finditer(rf'resource\s+"{resource_type}"\s+"(\w+)"', stripped):
                body = block(stripped, resource_type, match.group(1))
                aliased.update(re.findall(r"aws_lambda_alias\.(\w+)\.(?:invoke_arn|arn)\b", body))

    assert aliased == {"slack_boundary_live"}, (
        f"expected exactly {{'slack_boundary_live'}} behind a gateway integration, got {aliased} -- has the HCL moved?"
    )

    # The group half. Resolve each gatewayed alias to the FUNCTION it fronts
    # (aws_lambda_alias.<x> { function_name = aws_lambda_function.<f>... }),
    # then require that function's AWS name to be a key of
    # local.release_functions -- which is what aws_codedeploy_deployment_group
    # for_eaches over.
    groups = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")
    assert re.search(
        r'resource\s+"aws_codedeploy_deployment_group"\s+"this"[\s\S]*?for_each\s*=\s*local\.release_functions',
        groups,
    ), "aws_codedeploy_deployment_group.this no longer for_eaches over local.release_functions"
    assert re.search(r"deployment_group_name\s*=\s*each\.key", groups), (
        "the deployment group is no longer named for its key (the function name) -- P3-R14"
    )
    release_function_keys = set(re.findall(r'^\s*"(cloud-access-bot[\w-]*)"\s*=\s*\{', groups, re.MULTILINE))
    assert release_function_keys, "local.release_functions has no literal function-name keys"

    everything = "\n".join(no_comments(text) for text in all_tf_text().values())
    for alias in aliased:
        alias_body = block(everything, "aws_lambda_alias", alias)
        fronted = re.search(r"function_name\s*=\s*aws_lambda_function\.(\w+)\.", alias_body)
        assert fronted, f"cannot resolve which function alias {alias} fronts"
        function_resource = fronted.group(1)

        function_body = function_block(everything, function_resource)
        named = re.search(r'function_name\s*=\s*"([^"]*)"', function_body)
        assert named, f"aws_lambda_function.{function_resource} has no literal function_name"
        aws_name = named.group(1).replace("${var.project_name}", "cloud-access-bot")

        assert aws_name in release_function_keys, (
            f"alias {alias} fronts {aws_name}, which is not a key of local.release_functions -- "
            "it sits behind an API Gateway route with no CodeDeploy deployment group"
        )

    # The hook half. The AppSpec is built at deploy time, not declared in HCL,
    # so it is asserted against the builder the deploy actually calls.
    appspec = json.loads(
        release.build_appspec(
            function="cloud-access-bot-slack-boundary",
            alias="live",
            current_version="1",
            target_version="2",
            hook_function=release.HOOK_FUNCTION,
        )
    )
    lifecycle_events = {name for entry in appspec.get("Hooks", []) for name in entry}
    assert "BeforeAllowTraffic" in lifecycle_events, (
        "the AppSpec scripts/release.py builds carries no BeforeAllowTraffic hook -- "
        "traffic would shift with no readiness gate"
    )


def test_the_rest_deployment_trigger_hash_references_every_integration_and_method():
    """Spec 4.5, fourth bullet. Without a triggers hash keyed to the
    integrations/methods, the deployment is frozen by
    `ignore_changes = [deployment_id]` and a route change never republishes
    -- exactly the shape of the /oauth/* incident (lesson 3).

    True since Plan 3 Task 3 (6b003ff): `aws_api_gateway_deployment.main` now
    carries a `triggers` block with a `sha1(jsonencode(...))` hash, and
    `aws_api_gateway_stage.prod` no longer ignores `deployment_id`. Un-xfailed
    there. Scoped to api_gateway.tf: it is the only file with REST (v1)
    resources -- api_v1.tf
    is HTTP API (v2), a different resource family with no deployment/stage
    triggers concept.
    """
    text = no_comments(tf_text("api_gateway.tf"))

    integrations = set(re.findall(r'resource\s+"aws_api_gateway_integration"\s+"(\w+)"', text))
    methods = set(re.findall(r'resource\s+"aws_api_gateway_method"\s+"(\w+)"', text))
    assert integrations and methods, "no REST integrations/methods found -- has the HCL moved?"

    deployment_body = block(text, "aws_api_gateway_deployment", "main")
    triggers_match = re.search(r"triggers\s*=\s*\{(.*?)\n\s*\}", deployment_body, re.DOTALL)
    assert triggers_match, "aws_api_gateway_deployment.main has no triggers block"
    triggers_body = triggers_match.group(1)

    for name in integrations:
        assert f"aws_api_gateway_integration.{name}" in triggers_body, (
            f"triggers hash does not reference integration {name}"
        )
    for name in methods:
        assert f"aws_api_gateway_method.{name}" in triggers_body, f"triggers hash does not reference method {name}"

    stage_body = block(text, "aws_api_gateway_stage", "prod")
    ignore_match = re.search(r"ignore_changes\s*=\s*\[([^\]]*)\]", stage_body)
    if ignore_match:
        tokens = {token.strip() for token in ignore_match.group(1).split(",")}
        assert "deployment_id" not in tokens, "stage still unconditionally ignores deployment_id changes"


def test_release_py_names_the_codedeploy_application_terraform_declares():
    """scripts/release.py hardcodes the application and hook names -- it runs
    from a workflow with the terraform outputs, not the whole state, so it
    cannot look them up. That makes drift silent: a renamed application is an
    ApplicationDoesNotExistException at the first create_deployment of a
    release window, AFTER the apply, with the cold window already open. This
    is the tie back to the HCL that the constant itself cannot carry.
    """
    hook_text = no_comments(tf_text("deploy_hook.tf"))

    app = re.search(r'resource\s+"aws_codedeploy_app"\s+"releases"[\s\S]*?name\s*=\s*"([^"]*)"', hook_text)
    assert app, "aws_codedeploy_app.releases has no literal name"
    assert release.APPLICATION == app.group(1).replace("${var.project_name}", "cloud-access-bot")

    hook_fn = re.search(
        r'resource\s+"aws_lambda_function"\s+"deploy_hook"[\s\S]*?function_name\s*=\s*"([^"]*)"', hook_text
    )
    assert hook_fn, "aws_lambda_function.deploy_hook has no literal function_name"
    assert release.HOOK_FUNCTION == hook_fn.group(1).replace("${var.project_name}", "cloud-access-bot")


def test_every_release_function_the_script_knows_is_a_deployment_group_key():
    """release.ALL_FUNCTIONS drives `release.py status` and SLACK_PATH_ORDER
    drives the deploy ordering. A name in either that terraform does not
    declare a deployment group for is a deployment that fails with
    DeploymentGroupDoesNotExistException mid-release."""
    groups = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")
    keys = set(re.findall(r'^\s*"(cloud-access-bot[\w-]*)"\s*=\s*\{', groups, re.MULTILINE))
    # The lane's group is its own resource (deliberately not a release_functions entry, so the deploy hook can
    # never be granted the lane), so the map-key regex cannot see it. Its group name is the lane function's name
    # by reference, so resolve it through that function's literal function_name.
    for lane in ("oci", "gcp", "azure"):
        lane_group = re.search(
            rf'resource\s+"aws_codedeploy_deployment_group"\s+"{lane}_lane"[\s\S]*?deployment_group_name\s*=\s*([^\n]+)',
            groups,
        )
        assert lane_group, f"aws_codedeploy_deployment_group.{lane}_lane has no deployment_group_name"
        assert lane_group.group(1).strip() == f"aws_lambda_function.{lane}_lane[0].function_name"
        lane_fn = re.search(
            rf'resource\s+"aws_lambda_function"\s+"{lane}_lane"[\s\S]*?function_name\s*=\s*"([^"]*)"',
            no_comments(tf_text(f"{lane}_lane.tf")),
        )
        assert lane_fn, f"aws_lambda_function.{lane}_lane has no literal function_name"
        keys.add(lane_fn.group(1).replace("${var.project_name}", "cloud-access-bot"))

    assert "(var.main_lambda_function_name)" in groups
    default_main = re.search(r'variable\s+"main_lambda_function_name"\s*\{[^}]*default\s*=\s*"([^"]+)"', tf_text("variables.tf"))
    assert default_main
    keys.add(default_main.group(1))
    assert set(release.ALL_FUNCTIONS) == keys, (
        f"scripts/release.py knows {sorted(set(release.ALL_FUNCTIONS) - keys)} that terraform has no group for, "
        f"and terraform has groups for {sorted(keys - set(release.ALL_FUNCTIONS))} the script never touches"
    )
    assert set(release.SLACK_PATH_ORDER) <= keys


def test_every_role_invoking_the_slack_gateway_may_invoke_its_qualified_arn():
    """src/services/slack_client.py invokes the boundary with
    Qualifier="live". A qualified invoke against a grant listing only the BARE
    function ARN is AccessDenied -- and it fails at the first Slack call of
    every write path, not at deploy time, so nothing catches it before
    production.

    ALL THREE ROLES THAT REACH SLACK, each in its own file. get_slack_client()
    returns the gateway adapter UNCONDITIONALLY under the Lambda runtime (no
    token fallback, by design), so every function carrying
    SLACK_GATEWAY_FUNCTION_NAME invokes the boundary:

      * lambda_exec_policy (iam.tf)      -- main
      * api_policy         (iam.tf)      -- api
      * revoke_exec        (grant_worker.tf) -- revoke, which had NO boundary
        grant at all until Task 12 fix round 1; scanning iam.tf alone could
        not see this role, which is how the gap survived.

    Both ARNs are required of each: the bare one stays so an unqualified call
    in flight during an apply does not start failing (expand, never replace).

    Parses the matched statement's `Resource = [...]` list rather than
    splitting the policy on literal indentation -- a reformat or a nested
    block would silently change what an indentation-based split even means.
    """
    roles = [
        ("iam.tf", "lambda_exec_policy"),
        ("iam.tf", "api_policy"),
        ("grant_worker.tf", "revoke_exec"),
    ]

    for filename, policy in roles:
        body = block(no_comments(tf_text(filename)), "aws_iam_role_policy", policy)

        # Every `Resource = [ ... ]` list belonging to a statement that both
        # allows lambda:InvokeFunction and mentions the boundary.
        granted = []
        for match in re.finditer(r"Resource\s*=\s*\[([^\]]*)\]", body):
            statement_start = body.rfind("{", 0, match.start())
            statement = body[statement_start : match.end()]
            if "lambda:InvokeFunction" in statement and "slack_boundary" in match.group(1):
                granted.extend(entry.strip() for entry in match.group(1).split(",") if entry.strip())

        assert granted, (
            f"{filename}:{policy} has no lambda:InvokeFunction statement granting the slack boundary -- "
            "every Slack call from this role would be AccessDenied"
        )
        assert '"${aws_lambda_function.slack_boundary.arn}:*"' in granted, (
            f"{filename}:{policy} grants lambda:InvokeFunction on the bare boundary ARN only; the "
            "qualified invoke src/services/slack_client.py makes would be AccessDenied"
        )
        assert "aws_lambda_function.slack_boundary.arn" in granted, (
            f"{filename}:{policy} dropped the bare boundary ARN -- expand, do not replace"
        )
