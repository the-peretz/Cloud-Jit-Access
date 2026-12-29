"""scripts/plan_policy.py, rule by rule, against hand-written plan JSON.

THE FIXTURES ARE HAND-WRITTEN, DELIBERATELY. A recorded production plan
carries every Lambda's environment variable VALUES -- table names, ARNs,
key ids -- and committing one would put production configuration in git to
test a JSON schema. Each fixture holds the minimum the rule under test
reads and nothing else.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.plan_policy import IMAGE_URI_EXEMPT_FUNCTIONS, _is_unknown, _rule_image_uri_unpinned, evaluate, main

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parents[2]


def load(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text())


def rules(violations) -> set[str]:
    return {v.rule for v in violations}


def _run_cli(path: Path, *, legacy_image_uri: str, legacy_pc_on_alias: str = "fail") -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.plan_policy",
            "--plan-json",
            str(path),
            "--legacy-image-uri",
            legacy_image_uri,
            "--legacy-pc-on-alias",
            legacy_pc_on_alias,
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_clean_plan_has_no_violations():
    assert evaluate(load("clean")) == []


def test_replacing_a_stateful_resource_is_refused():
    """A DynamoDB table replace destroys every row. There is no plan in
    which that is the intent of a code release."""
    violations = evaluate(load("stateful_destroy"))

    assert "stateful_destroy" in rules(violations)
    assert violations[0].address == "aws_dynamodb_table.policy_authority"


@pytest.mark.parametrize(
    "resource_type",
    [
        "aws_dynamodb_table",
        "aws_ecr_repository",
        "aws_s3_bucket",
        "aws_ssm_parameter",
        "aws_lambda_alias",
        "aws_codedeploy_deployment_group",
    ],
)
def test_every_stateful_type_the_spec_names_is_covered(resource_type):
    """Spec 4.1 step 4, first bullet, enumerated. A type missing from the
    list is a type that can be destroyed by an approved PR."""
    plan = {
        "resource_changes": [
            {
                "address": f"{resource_type}.thing",
                "type": resource_type,
                "change": {"actions": ["delete"], "before": {}, "after": None},
            }
        ]
    }

    assert "stateful_destroy" in rules(evaluate(plan))


def test_creating_a_stateful_resource_is_fine():
    """Only destroy and replace are refused. This design ADDS a CodeDeploy
    deployment group per function in Plan 3."""
    plan = {
        "resource_changes": [
            {
                "address": "aws_lambda_alias.revoke_live",
                "type": "aws_lambda_alias",
                "change": {"actions": ["create"], "before": None, "after": {"name": "live"}},
            }
        ]
    }

    assert evaluate(plan) == []


def test_an_integration_change_without_a_stage_redeployment_is_refused():
    """Lesson 4. The 2026-09-10 apply changed a REST integration and did not
    redeploy the stage, so the change was in the configuration and not in
    the traffic path."""
    violations = evaluate(load("api_integration_without_redeploy"))

    assert "api_deployment_trigger" in rules(violations)


def test_an_integration_change_with_a_stage_redeployment_is_allowed():
    assert "api_deployment_trigger" not in rules(evaluate(load("api_integration_with_redeploy")))


def test_an_unresolved_map_is_not_a_deletion():
    'Test an unresolved map is not a deletion.'
    assert evaluate(load("unresolved_map")) == []


def test_the_unresolved_map_fixture_would_look_like_a_deletion_to_a_naive_reader():
    """Guards the fixture itself. If someone "fixes" it by adding the
    variables to `after`, the test above passes for the wrong reason and
    stops pinning anything."""
    change = load("unresolved_map")["resource_changes"][0]["change"]

    assert "environment" in change["before"]
    assert "environment" not in change["after"]
    assert change["after_unknown"]["environment"] == [{"variables": True}]


def test_main_exits_nonzero_on_a_violation(tmp_path, capsys):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(load("stateful_destroy")))

    exit_code = main(["--plan-json", str(path)])

    assert exit_code == 1
    assert "stateful_destroy" in capsys.readouterr().out


def test_main_exits_zero_on_a_clean_plan(tmp_path, capsys):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(load("clean")))

    assert main(["--plan-json", str(path)]) == 0


def test_a_replace_ordered_create_then_delete_is_still_refused():
    """Terraform emits either action order for create_before_destroy
    replacements; the ruling names both orderings explicitly."""
    plan = {
        "resource_changes": [
            {
                "address": "aws_s3_bucket.artifacts",
                "type": "aws_s3_bucket",
                "change": {"actions": ["create", "delete"], "before": {}, "after": {}},
            }
        ]
    }

    assert "stateful_destroy" in rules(evaluate(plan))


def test_main_exits_2_on_invalid_json(tmp_path, capsys):
    path = tmp_path / "plan.json"
    path.write_text("not json")

    exit_code = main(["--plan-json", str(path)])

    assert exit_code == 2
    assert "unusable input" in capsys.readouterr().err


def test_main_exits_2_on_missing_resource_changes(tmp_path, capsys):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps({"format_version": "1.2"}))

    exit_code = main(["--plan-json", str(path)])

    assert exit_code == 2
    assert "unusable input" in capsys.readouterr().err


def test_main_exits_2_on_missing_file(tmp_path, capsys):
    exit_code = main(["--plan-json", str(tmp_path / "does-not-exist.json")])

    assert exit_code == 2
    assert "unusable input" in capsys.readouterr().err


def test_deleting_a_data_source_is_not_a_stateful_destroy():
    """F1: `_rule_stateful_destroy` keys on `type` alone. A `mode: data`
    entry -- e.g. removing a `data "aws_ssm_parameter"` block from HCL --
    has the same stateful type but destroys nothing that terraform manages;
    only `mode: managed` entries are refused."""
    assert evaluate(load("stateful_data_source_delete")) == []


def test_a_lambda_deploying_a_tag_is_refused_in_fail_mode():
    """Spec 4.1 step 4, third bullet. Checked against
    configuration.expressions.image_uri.references, NOT against
    resource_changes: the plan's `after.image_uri` is a resolved string and
    cannot tell you whether the HCL pinned var.image_digest or hard-coded a
    digest that will go stale."""
    violations = evaluate(load("image_uri_tag"), legacy_image_uri="fail")

    assert "image_uri_unpinned" in rules(violations)


def test_the_same_plan_only_warns_while_plan_3_migrates():
    """Every function pins :latest today, so a hard failure would block
    every PR from the moment this script lands. Plan 2's workflow passes
    warn; Plan 3 removes the flag as it migrates the last function.

    warn mode still SURFACES the violation (prefixed WARN by main), it just
    must not affect the exit code -- so this asserts on blocking violations,
    not on an empty list."""
    violations = evaluate(load("image_uri_tag"), legacy_image_uri="warn")

    assert "image_uri_unpinned" in rules(violations)
    assert all(not v.blocking for v in violations if v.rule == "image_uri_unpinned")


def test_a_lambda_pinning_the_digest_variable_passes_in_both_modes():
    for mode in ("warn", "fail"):
        assert evaluate(load("image_uri_digest"), legacy_image_uri=mode) == []


def test_provisioned_concurrency_on_an_alias_is_refused():
    """Verified fact 3: AWS rejects weighted routing on an alias carrying
    PC, so a canary is impossible while this is true."""
    assert "pc_on_alias" in rules(evaluate(load("pc_on_alias")))


def test_pc_on_alias_only_warns_while_the_live_shape_still_uses_aliases():
    """Important-2 / R27: the three CURRENT live PC configs (main, api,
    slack-boundary) all carry PC on an alias -- that is the sanctioned
    phase-2 shape, not a mistake -- so fail mode would block every PR from
    the moment this rule lands. --legacy-pc-on-alias warn mirrors
    --legacy-image-uri exactly: the violation still surfaces (prefixed
    WARN by main) but does not fail the build. This waiver is removed in
    Plan 3 when PC moves onto versions."""
    violations = evaluate(load("pc_on_alias"), legacy_pc_on_alias="warn")

    assert "pc_on_alias" in rules(violations)
    assert all(not v.blocking for v in violations if v.rule == "pc_on_alias")


def test_pc_on_alias_literal_qualifier_also_only_warns():
    """Second detection vector (literal qualifier, not just a reference)
    must be covered by the same waiver -- the severity switch must not
    depend on which vector matched."""
    violations = evaluate(load("pc_on_alias_literal"), legacy_pc_on_alias="warn")

    assert "pc_on_alias" in rules(violations)
    assert all(not v.blocking for v in violations if v.rule == "pc_on_alias")


def test_pc_on_alias_still_fails_the_build_by_default():
    """Detection is unchanged: without the flag (or with it explicitly
    'fail'), a config carrying PC on an alias remains a blocking
    violation. Only the severity switch is new."""
    violations = evaluate(load("pc_on_alias"), legacy_pc_on_alias="fail")

    assert "pc_on_alias" in rules(violations)
    assert all(v.blocking for v in violations if v.rule == "pc_on_alias")


def test_pc_on_alias_cli_warn_mode_exits_zero_but_still_prints():
    """Same output shape and exit-code semantics as
    --legacy-image-uri warn: WARN-prefixed, non-blocking, exit 0."""
    result = _run_cli(FIXTURES / "pc_on_alias.json", legacy_image_uri="fail", legacy_pc_on_alias="warn")

    assert result.returncode == 0
    assert "WARN pc_on_alias:" in result.stdout


def test_pc_on_alias_cli_fail_mode_still_blocks():
    result = _run_cli(FIXTURES / "pc_on_alias.json", legacy_image_uri="fail", legacy_pc_on_alias="fail")

    assert result.returncode == 1
    assert "pc_on_alias:" in result.stdout
    assert "WARN pc_on_alias:" not in result.stdout


def test_a_digest_change_beside_an_iam_shrink_is_refused():
    """The expand/contract rule (4.2), and the v68 rollback failure exactly:
    the retained version still read the variable, the role no longer had the
    grant, so rolling back to it was impossible."""
    violations = evaluate(load("expand_contract"), legacy_image_uri="warn")

    assert "expand_contract" in rules(violations)
    expand_violations = [v for v in violations if v.rule == "expand_contract"]
    assert "ssm:GetParameter" in expand_violations[0].detail


def test_a_digest_change_beside_an_iam_expansion_is_allowed():
    """Additions may ride any release. Only REMOVALS need their own."""
    assert "expand_contract" not in rules(evaluate(load("expand_only"), legacy_image_uri="warn"))


def test_an_iam_shrink_alone_is_allowed():
    """The rule is about the COMBINATION. An infrastructure-only release
    that removes a grant is exactly what 4.2 asks for."""
    plan = json.loads((FIXTURES / "expand_contract.json").read_text())
    plan["resource_changes"] = [c for c in plan["resource_changes"] if c["type"] != "aws_lambda_function"]

    assert "expand_contract" not in rules(evaluate(plan, legacy_image_uri="warn"))


def test_deleting_a_lambda_permission_beside_a_digest_change_is_refused():
    """A resource policy is not part of a published version either."""
    plan = json.loads((FIXTURES / "expand_contract.json").read_text())
    plan["resource_changes"][1] = {
        "address": "aws_lambda_permission.apigw_oauth_invoke",
        "type": "aws_lambda_permission",
        "mode": "managed",
        "change": {"actions": ["delete"], "before": {"statement_id": "recovery-apigw-oauth-invoke"}, "after": None},
    }

    assert "expand_contract" in rules(evaluate(plan, legacy_image_uri="warn"))


def test_deleting_an_iam_role_policy_attachment_beside_a_digest_change_is_refused():
    """F: the fold-in ruling names `aws_iam_role_policy_attachment` as a
    shrink type, but it carries no `policy` document to diff -- only a
    delete/update action, since removing the attachment removes the whole
    managed-policy grant."""
    plan = json.loads((FIXTURES / "expand_contract.json").read_text())
    plan["resource_changes"][1] = {
        "address": "aws_iam_role_policy_attachment.main_exec_logs",
        "type": "aws_iam_role_policy_attachment",
        "mode": "managed",
        "change": {
            "actions": ["delete"],
            "before": {"policy_arn": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"},
            "after": None,
        },
    }

    assert "expand_contract" in rules(evaluate(plan, legacy_image_uri="warn"))


def test_an_unknown_policy_beside_a_digest_change_is_not_a_false_positive_shrink():
    """F2: `after.policy` is ABSENT (not empty) whenever the policy document
    interpolates the ARN of a resource the same plan creates -- terraform
    cannot resolve it yet. Reading a missing `after.policy` as `removed ==
    every before statement` would fire on exactly the plans this design
    wants to allow. `_is_unknown` (module docstring, unresolved_map.json)
    is how `_rule_expand_contract` tells the two apart for `policy`, the
    same way `_rule_stateful_destroy`'s neighbours use it for `environment`.
    """
    assert "expand_contract" not in rules(evaluate(load("expand_contract_unknown_policy"), legacy_image_uri="warn"))


def test_is_unknown_pins_the_unresolved_map_fixture():
    """Direct unit test for `_is_unknown`, referenced by the module
    docstring but never exercised directly until this task's rules called
    it. Keeps the docstring's claim literally true."""
    change = load("unresolved_map")["resource_changes"][0]

    assert _is_unknown(change, "environment") is True
    assert _is_unknown(change, "function_name") is False


def test_main_warn_mode_reports_a_warning_count_not_bare_clean():
    """MINOR fix: printing bare `plan policy: clean` right after a page of
    WARN lines reads as a contradiction. When warnings exist but nothing is
    blocking, the closing line must say so."""
    result = _run_cli(FIXTURES / "image_uri_tag.json", legacy_image_uri="warn")

    assert result.returncode == 0
    assert "plan policy: clean (1 warning)" in result.stdout
    assert result.stdout.strip().splitlines()[-1] == "plan policy: clean (1 warning)"


def test_main_warn_mode_does_not_fail_the_build_but_still_prints():
    """Extended exit-code table: --legacy-image-uri warn on a plan with only
    a legacy tag exits 0 (nothing BLOCKING), but the violation is still
    visible on stdout, prefixed WARN, so a human reviewing CI output sees
    the migration debt."""
    result = _run_cli(FIXTURES / "image_uri_tag.json", legacy_image_uri="warn")

    assert result.returncode == 0
    assert "WARN" in result.stdout
    assert "image_uri_unpinned" in result.stdout


def test_main_fail_mode_exits_nonzero_on_the_same_plan(tmp_path, capsys):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(load("image_uri_tag")))

    exit_code = main(["--plan-json", str(path), "--legacy-image-uri", "fail"])

    assert exit_code == 1
    assert "image_uri_unpinned" in capsys.readouterr().out


# --- Fix round 1: pc_on_alias literal-qualifier vectors -----------------


def test_pc_on_a_literal_alias_qualifier_is_refused():
    """CRITICAL fix: `qualifier = "live"` is a plain string constant, not a
    reference to `aws_lambda_alias.*` -- the original rule only inspected
    `references` and missed this entirely. `constant_value` "live" is not
    all-digits and not $LATEST, so it is an alias."""
    assert "pc_on_alias" in rules(evaluate(load("pc_on_alias_literal")))


def test_pc_on_a_literal_version_number_qualifier_is_allowed():
    """`constant_value` "73" is all-digits -- a published version number,
    not an alias. Weighted routing works fine against a version."""
    assert "pc_on_alias" not in rules(evaluate(load("pc_on_version_literal")))


def test_pc_on_a_version_attribute_reference_is_allowed():
    """Plan 3's `aws_lambda_function.x.version` reference: not an alias
    reference (doesn't start with aws_lambda_alias.), and no constant_value
    at all. Must not be misclassified as an alias for lack of a positive
    version signal."""
    assert "pc_on_alias" not in rules(evaluate(load("pc_on_version_reference")))


# --- Fix round 1: image_uri_unpinned JIT local + zip-packaged -----------


def test_image_uri_via_the_now_deleted_jit_digest_local_is_flagged():
    """Plan 3 Task 1 deleted `local.github_jit_image` (it collapsed
    `github_jit_image_digest` into `var.image_digest` and inlined the
    interpolation into each of the 8 GitHub JIT functions' own `image_uri`
    directly, since a shared `locals` block referencing a nullable variable
    is evaluated even when its consuming resources are `count`-gated to
    zero). `local.github_jit_image` was allow-listed in
    `PINNED_IMAGE_REFERENCES` only as a temporary bridge until this
    collapse; the drop must have teeth, so a plan whose configuration still
    shows a resource pinned through that now-dead local is correctly flagged
    as unpinned rather than silently accepted."""
    assert "image_uri_unpinned" in rules(evaluate(load("image_uri_jit_local"), legacy_image_uri="fail"))


def test_a_zip_packaged_lambda_with_no_image_uri_is_not_flagged():
    """IMPORTANT fix: a zip-packaged function (e.g. the Task 14 deploy hook)
    has no `image_uri` expression at all -- package_type Zip, not Image.
    The rule must skip it rather than flag a `None`/absent reference set as
    unpinned."""
    assert "image_uri_unpinned" not in rules(evaluate(load("image_uri_absent_zip"), legacy_image_uri="fail"))


# --- Task 10 fix round 1 (P3-R27): IMAGE_URI_EXEMPT_FUNCTIONS -----------


def test_the_image_uri_exemption_registry_is_empty_now_that_the_debug_agent_is_gone():
    """Tripwire: the only function that ever needed this exemption was
    removed. A new entry must be a reasoned, reviewed addition, not drift."""
    assert IMAGE_URI_EXEMPT_FUNCTIONS == {}


def test_a_plan_pinning_every_function_is_clean_with_no_exempt_notice():
    """No exemption fires or prints for a plan in which every function already
    pins var.image_digest."""
    violations, exempt = _rule_image_uri_unpinned(load("image_uri_digest"), "fail")

    assert violations == []
    assert exempt == []

    result = _run_cli(FIXTURES / "image_uri_digest.json", legacy_image_uri="fail")
    assert result.returncode == 0
    assert "exempt:" not in result.stdout


# --- Strictness after the debug-agent decommission -----------------------
#
# Each `before` below carries the REAL identity the one-time exemption used to
# bind to (name / function_name / arn / source_arn / force_delete), so these
# plans are exactly what the exemption once waved through. Every base plan has
# NO other source of the rule under test, so only the case itself can raise it.

DEBUG_AGENT_ARN = "arn:aws:lambda:us-east-1:900000001001:function:cloud-access-bot-debug-agent"
_MAIN_IMAGE = "900000001001.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot@sha256:"


def _violation_pairs(plan: dict) -> set[tuple[str, str]]:
    return {(v.rule, v.address) for v in evaluate(plan, legacy_image_uri="warn")}


def _resource(address: str, actions: list[str], before: dict | None, after: dict | None) -> dict:
    resource_type, name = address.split(".")
    return {
        "address": address,
        "type": resource_type,
        "name": name,
        "mode": "managed",
        "change": {"actions": actions, "before": before, "after": after},
    }


def _main_digest_move() -> dict:
    return _resource(
        "aws_lambda_function.main",
        ["update"],
        {"image_uri": _MAIN_IMAGE + "1" * 64},
        {"image_uri": _MAIN_IMAGE + "2" * 64},
    )


def _debug_agent_lambda_delete() -> dict:
    return _resource(
        "aws_lambda_function.debug_agent",
        ["delete"],
        {
            "arn": DEBUG_AGENT_ARN,
            "function_name": "cloud-access-bot-debug-agent",
            "image_uri": "900000001001.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot-debug-agent:latest",
        },
        None,
    )


def _policy_json(statements: list[dict]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


_SSM_READ = {"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": ["*"]}
_AGENT_INVOKE = {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": DEBUG_AGENT_ARN}


@pytest.mark.parametrize(
    ("address", "before", "rule"),
    [
        ("aws_dynamodb_table.agent_incidents", {"name": "CloudAccess-AgentIncidents"}, "stateful_destroy"),
        (
            "aws_ecr_repository.agent",
            {"name": "cloud-access-bot-debug-agent", "force_delete": True},
            "stateful_destroy",
        ),
        (
            "aws_iam_role_policy.debug_agent",
            {"name": "cloud-access-bot-debug-agent-policy", "policy": _policy_json([_SSM_READ])},
            "expand_contract",
        ),
        (
            "aws_lambda_permission.allow_sns",
            {
                "statement_id": "AllowSNSInvoke",
                "principal": "sns.amazonaws.com",
                "function_name": "cloud-access-bot-debug-agent",
                "source_arn": "arn:aws:sns:us-east-1:900000001001:cloud-access-bot-alerts",
            },
            "expand_contract",
        ),
    ],
)
def test_the_former_decommission_addresses_get_no_special_treatment(address, before, rule):
    """A plain delete of each formerly exempt resource, with its real identity,
    beside a digest move: it must be refused, naming that very address."""
    plan = {"resource_changes": [_main_digest_move(), _resource(address, ["delete"], before, None)]}

    assert (rule, address) in _violation_pairs(plan)


def test_deleting_the_debug_agent_lambda_beside_an_iam_shrink_is_refused():
    """The deleted function's image_uri going to null used to be read as 'not a
    digest move'. It is a digest move: a shrink in the same plan must fail."""
    shrink = _resource(
        "aws_iam_role_policy.api_policy",
        ["update"],
        {"policy": _policy_json([_SSM_READ, {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]}])},
        {"policy": _policy_json([_SSM_READ])},
    )
    plan = {"resource_changes": [_debug_agent_lambda_delete(), shrink]}

    assert ("expand_contract", "aws_iam_role_policy.api_policy") in _violation_pairs(plan)


def test_removing_the_debug_agent_invoke_statement_beside_a_digest_move_is_refused():
    """The shared exec policy's statement removal used to be exempt by content.
    With the agent Lambda deleted in the same plan (the ARN source the old
    exemption needed), it is an ordinary shrink and must fail."""
    exec_policy = _resource(
        "aws_iam_role_policy.lambda_exec_policy",
        ["update"],
        {"policy": _policy_json([_SSM_READ, _AGENT_INVOKE])},
        {"policy": _policy_json([_SSM_READ])},
    )
    plan = {"resource_changes": [_main_digest_move(), _debug_agent_lambda_delete(), exec_policy]}

    assert ("expand_contract", "aws_iam_role_policy.lambda_exec_policy") in _violation_pairs(plan)


_REQUESTS_ARN = "arn:aws:dynamodb:us-east-1:900000001001:table/CloudAccess-AccessRequests"
_TOMBSTONES_ARN = "arn:aws:dynamodb:us-east-1:900000001001:table/CloudAccess-GrantTombstones"
_ACCOUNTS_ARN = "arn:aws:dynamodb:us-east-1:900000001001:table/CloudAccess-Accounts"
_TOMBSTONE_READ = {"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": [_REQUESTS_ARN, _TOMBSTONES_ARN]}
_ACCOUNTS_READ = {"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": [_ACCOUNTS_ARN]}
_WIDENED_TOMBSTONE_READ = {**_TOMBSTONE_READ, "Resource": [_REQUESTS_ARN, _ACCOUNTS_ARN, _TOMBSTONES_ARN]}


def _sandbox_gate_plan(after_statements: list[dict]) -> dict:
    """A digest move beside the exact PR #93 policy edit on a worker role."""
    policy = _resource(
        "aws_iam_role_policy.agent_vend_exec",
        ["update"],
        {"policy": _policy_json([_SSM_READ, _TOMBSTONE_READ])},
        {"policy": _policy_json([_SSM_READ, *after_statements])},
    )
    return {"resource_changes": [_main_digest_move(), policy]}


def test_widening_a_statements_resource_list_beside_a_digest_move_is_allowed():
    """Every atom of the old statement survives in the widened one: nothing was
    removed. (Pre-fix this compared whole statements and refused; it blocked the
    Release B deploy, run 90000000009.)"""
    plan = _sandbox_gate_plan([_WIDENED_TOMBSTONE_READ])

    assert "expand_contract" not in {rule for rule, _address in _violation_pairs(plan)}


def test_adding_a_separate_statement_beside_a_digest_move_is_allowed():
    """The fix: keep the old statement untouched and add the new grant beside it."""
    plan = _sandbox_gate_plan([_TOMBSTONE_READ, _ACCOUNTS_READ])

    assert "expand_contract" not in {rule for rule, _address in _violation_pairs(plan)}


def test_cli_exit_codes_for_the_widened_narrowed_and_separate_statement_shapes(tmp_path):
    widened = tmp_path / "widened.json"
    separate = tmp_path / "separate.json"
    narrowed = tmp_path / "narrowed.json"
    widened.write_text(json.dumps(_sandbox_gate_plan([_WIDENED_TOMBSTONE_READ])))
    separate.write_text(json.dumps(_sandbox_gate_plan([_TOMBSTONE_READ, _ACCOUNTS_READ])))
    narrowed.write_text(json.dumps(_sandbox_gate_plan([{**_TOMBSTONE_READ, "Resource": [_REQUESTS_ARN]}])))

    assert _run_cli(widened, legacy_image_uri="warn").returncode == 0
    assert _run_cli(separate, legacy_image_uri="warn").returncode == 0
    assert _run_cli(narrowed, legacy_image_uri="warn").returncode == 1


_GH_KEY_ARN = "arn:aws:secretsmanager:us-east-1:900000000007:secret:cloud-access-bot/github-app-private-key-ABC123"
_GH_KEY2_ARN = "arn:aws:secretsmanager:us-east-1:900000000007:secret:cloud-access-bot/github-app-private-key-2-AbCdEf"
_GH_SECRET_READ = {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": [_GH_KEY_ARN]}


def _policy_change(before: list[dict], after: list[dict]) -> dict:
    policy = _resource(
        "aws_iam_role_policy.github_broker_grant_exec",
        ["update"],
        {"policy": _policy_json(before)},
        {"policy": _policy_json(after)},
    )
    return {"resource_changes": [_main_digest_move(), policy]}


def _expand_details(plan: dict) -> list[str]:
    return [v.detail for v in evaluate(plan, legacy_image_uri="warn") if v.rule == "expand_contract"]


def test_release_b_shape_adding_a_second_secret_arn_is_not_a_removal():
    plan = _policy_change(
        [_SSM_READ, _GH_SECRET_READ],
        [_SSM_READ, {**_GH_SECRET_READ, "Resource": [_GH_KEY_ARN, _GH_KEY2_ARN]}],
    )

    assert _expand_details(plan) == []


def test_adding_an_action_to_a_statement_is_not_a_removal():
    plan = _policy_change(
        [_GH_SECRET_READ],
        [{**_GH_SECRET_READ, "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]}],
    )

    assert _expand_details(plan) == []


def test_splitting_a_statement_into_two_equivalent_statements_is_not_a_removal():
    plan = _policy_change(
        [_TOMBSTONE_READ],
        [
            {**_TOMBSTONE_READ, "Resource": [_REQUESTS_ARN]},
            {**_TOMBSTONE_READ, "Resource": [_TOMBSTONES_ARN]},
        ],
    )

    assert _expand_details(plan) == []


def test_string_and_list_forms_of_action_and_resource_are_equivalent():
    plan = _policy_change(
        [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}],
        [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::b/*"]}],
    )

    assert _expand_details(plan) == []


def test_narrowing_a_resource_list_names_the_removed_arn():
    plan = _policy_change([_TOMBSTONE_READ], [{**_TOMBSTONE_READ, "Resource": [_REQUESTS_ARN]}])

    (detail,) = _expand_details(plan)
    assert _TOMBSTONES_ARN in detail and _REQUESTS_ARN not in detail
    assert detail.startswith("removes ")


def test_removing_an_action_from_a_statement_is_a_removal():
    plan = _policy_change(
        [{**_GH_SECRET_READ, "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]}],
        [_GH_SECRET_READ],
    )

    (detail,) = _expand_details(plan)
    assert "secretsmanager:DescribeSecret" in detail


@pytest.mark.parametrize(
    "changed",
    [
        {"Effect": "Deny"},
        {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}},
    ],
)
def test_changing_the_effect_or_condition_of_an_atom_is_a_removal(changed):
    plan = _policy_change([_GH_SECRET_READ], [{**_GH_SECRET_READ, **changed}])

    assert _expand_details(plan) != []


def test_a_wildcard_replaced_by_a_specific_arn_is_conservatively_a_removal():
    """No wildcard subsumption reasoning: '*' -> one ARN counts as removing '*'."""
    plan = _policy_change([_SSM_READ], [{**_SSM_READ, "Resource": [_GH_KEY_ARN]}])

    assert _expand_details(plan) != []


_DENY = {"Effect": "Deny", "Action": ["s3:PutObject"], "Resource": ["arn:aws:s3:::b/*"]}
_ALLOW_NOT_ACTION = {"Effect": "Allow", "NotAction": ["iam:*"], "Resource": ["*"]}
_ALLOW_NOT_RESOURCE = {"Effect": "Allow", "Action": ["s3:GetObject"], "NotResource": ["arn:aws:s3:::x/*"]}


@pytest.mark.parametrize(
    ("before", "after", "word"),
    [
        ([_GH_SECRET_READ, _DENY], [_GH_SECRET_READ, {**_DENY, "Action": ["s3:PutObject", "s3:GetObject"]}], "adds"),
        ([_GH_SECRET_READ, _DENY], [_GH_SECRET_READ, {**_DENY, "Resource": ["arn:aws:s3:::b/*", "arn:x"]}], "adds"),
        ([_GH_SECRET_READ], [_GH_SECRET_READ, _DENY], "adds"),
        (
            [_ALLOW_NOT_ACTION],
            [{**_ALLOW_NOT_ACTION, "NotAction": ["iam:*", "s3:*"]}],
            "adds",
        ),
        (
            [_ALLOW_NOT_RESOURCE],
            [{**_ALLOW_NOT_RESOURCE, "NotResource": ["arn:aws:s3:::x/*", "arn:aws:s3:::y/*"]}],
            "adds",
        ),
        ([_GH_SECRET_READ, _DENY], [_GH_SECRET_READ], "removes restrictive"),
    ],
    ids=["deny+action", "deny+resource", "new-deny", "notaction+entry", "notresource+entry", "deny-removed"],
)
def test_changing_a_restrictive_statement_is_refused_in_both_directions(before, after, word):
    details = _expand_details(_policy_change(before, after))

    # An in-place edit is both a removed and an added restrictive statement.
    assert any(d.startswith(word) for d in details)


def test_an_unchanged_restrictive_statement_and_a_sid_only_edit_are_clean():
    plan = _policy_change([_GH_SECRET_READ, _DENY], [_GH_SECRET_READ, {**_DENY, "Sid": "Renamed"}])

    assert _expand_details(plan) == []


def test_an_unparseable_before_policy_keeps_the_old_no_violation_behaviour():
    policy = _resource(
        "aws_iam_role_policy.github_broker_grant_exec",
        ["update"],
        {"policy": "not json"},
        {"policy": _policy_json([_SSM_READ])},
    )

    assert _expand_details({"resource_changes": [_main_digest_move(), policy]}) == []


def _import_change(address: str) -> dict:
    return {
        "address": address,
        "mode": "managed",
        "type": "aws_cloudwatch_log_group",
        "name": "github_sync",
        "change": {
            "actions": ["update"],
            "before": {"retention_in_days": 0},
            "after": {"retention_in_days": 30},
            "importing": {"id": "/aws/lambda/cloud-access-bot-github-sync"},
        },
    }


def test_a_resource_import_is_listed_and_never_fails_the_gate(tmp_path, capsys):
    plan = load("clean")
    plan["resource_changes"] = [*plan["resource_changes"], _import_change("aws_cloudwatch_log_group.github_sync[0]")]
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))

    assert evaluate(plan) == []
    assert main(["--plan-json", str(path)]) == 0
    out = capsys.readouterr().out
    assert "import: aws_cloudwatch_log_group.github_sync[0]" in out
    assert "plan policy: clean" in out


def test_a_plan_without_imports_lists_none(tmp_path, capsys):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(load("clean")))

    assert main(["--plan-json", str(path)]) == 0
    assert "import:" not in capsys.readouterr().out
