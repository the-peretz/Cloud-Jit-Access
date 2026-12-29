"""Terraform for the Oracle Cloud lane (Task 13): the lane Lambda, its bulkhead IAM, the users table, the flag-gated
drift schedule, and the entrypoint lists.

Per-lane things are keyed by the catalog's ``lane`` value (Alexm's lane-keying rule): the function / alias / group
resources are named ``<lane>_lane`` and the tests derive the lane set from the catalog instead of hard-coding it.

Regression pins (they pass before any implementation; they guard the decisions, not the new code):
``test_no_oci_ssm_parameter_resource``, ``test_hook_probe_table_excludes_lane``, ``test_no_oci_provider_block``.
"""

import re
from pathlib import Path

import pytest

from src.core.manifest import ENTRYPOINT_MODULES, all_manifests
from src.core.provider_catalog import all_providers
from tests.terraform._hcl import (
    TERRAFORM_DIR,
    all_tf_text,
    block,
    env_block,
    env_names,
    no_comments,
    policy_statements,
    tf_text,
)
from tests.terraform.test_oci_marker_terraform import _actions, _policies_attached_to, _statements_naming

LANES = sorted({entry.lane for entry in all_providers() if entry.lane})
LANE = "oci"
FN = f"{LANE}_lane"  # terraform resource name of the function
ALIAS = f"{LANE}_lane_live"
ROLE = f"{LANE}_lane_exec"
FILE = f"{LANE}_lane.tf"
SSM_NAMES = ("/cloud-access-bot/oci/tenancy/DEFAULT", "/cloud-access-bot/oci/tenancy/TEST")
# ci_iam.tf: the named invoke exception (cab-ci-deploy can invoke anything). cab_ci_plan is NOT exempt from the key scan:
# its ReadOnlyAccess includes ssm:Get*, so it must carry an explicit Deny on the OCI path (see below).
CI_ROLES = {"cab_ci_plan", "cab_ci_deploy"}
INVOKE_EXEMPT = {"cab_ci_deploy"}
INVOKERS = {"grant_worker_exec", "revoke_exec"}
LANE_REFS = (
    f"aws_lambda_function.{FN}",
    f"aws_lambda_alias.{ALIAS}",
)


def _clean() -> dict[str, str]:
    return {name: no_comments(text) for name, text in all_tf_text().items()}


def _fn_body() -> str:
    return block(_clean()[FILE], "aws_lambda_function", FN)


def _all_roles() -> list[str]:
    roles = []
    for text in _clean().values():
        roles += re.findall(r'resource\s+"aws_iam_role"\s+"([\w-]+)"', text)
    return roles


def _role_statements(role: str) -> list[str]:
    out = []
    for _name, body in _policies_attached_to(role):
        out += policy_statements(body)
    return out


def test_the_lane_set_is_oci_gcp_and_azure():
    assert LANES == ["azure", "gcp", LANE]


def test_lane_function_shape():
    body = _fn_body()
    assert re.search(rf'function_name\s*=\s*"\$\{{var\.project_name\}}-{LANE}-lane"', body)
    assert re.search(r"\btimeout\s*=\s*30\b", body)
    assert re.search(r"\breserved_concurrent_executions\s*=\s*3\b", body)
    assert re.search(r"\bpublish\s*=\s*true\b", body)
    assert re.search(rf'command\s*=\s*\["src\.app_lane_{LANE}\.lambda_handler"\]', body)
    assert re.search(r'image_uri\s*=\s*"\$\{aws_ecr_repository\.app\.repository_url\}@\$\{var\.image_digest\}"', body)
    assert re.search(r"var\.image_digest\s*!=\s*null", body)
    assert re.search(r"ignore_changes\s*=\s*\[\s*tags\s*,\s*tags_all\s*\]", body)
    assert re.search(rf"\brole\s*=\s*aws_iam_role\.{ROLE}\[0\]\.arn", body)


def test_lane_environment_is_exactly_the_manifest_env_plus_the_flag():
    names = env_names(tf_text(FILE), FN)
    assert names == {
        "SSM_OCI_TENANCY_DEFAULT",
        "SSM_OCI_TENANCY_TEST",
        "KILL_SWITCHES_TABLE",
        "FLAG_PROVIDER_OCI",
        "OCI_DEFAULT_LABEL",
        "OCI_TEST_LABEL",
    }
    env = env_block(tf_text(FILE), FN)
    assert 'SSM_OCI_TENANCY_DEFAULT = "/cloud-access-bot/oci/tenancy/DEFAULT"' in re.sub(r"\s+=\s+", " = ", env)
    assert 'SSM_OCI_TENANCY_TEST = "/cloud-access-bot/oci/tenancy/TEST"' in re.sub(r"\s+=\s+", " = ", env)
    assert re.search(r"FLAG_PROVIDER_OCI\s*=\s*tostring\(var\.flag_provider_oci\)", env)
    assert re.search(r"KILL_SWITCHES_TABLE\s*=\s*aws_dynamodb_table\.kill_switches\.name", env)
    # the lane's manifest asks for what terraform sets
    assert set(all_manifests()[f"src.app_lane_{LANE}"].required_env) <= names


def test_lane_alias_is_live_and_codedeploy_owned():
    body = block(_clean()[FILE], "aws_lambda_alias", ALIAS)
    assert re.search(r'name\s*=\s*"live"', body)
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.oci_lane\[0\]\.function_name", body)
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", body)


def test_no_provisioned_concurrency_on_the_lane_alias():
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_lambda_provisioned_concurrency_config"\s+"([\w-]+)"', text):
            assert LANE not in name, "the lane has no provisioned concurrency (bulkhead is reserved concurrency)"


def test_lane_event_invoke_config_retries_zero():
    body = block(_clean()[FILE], "aws_lambda_function_event_invoke_config", FN)
    assert re.search(r"maximum_retry_attempts\s*=\s*0\b", body)
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.oci_lane\[0\]\.function_name", body)
    # the invoke config is per qualifier: it must name the live alias, which is what callers invoke
    assert re.search(r"qualifier\s*=\s*aws_lambda_alias\.oci_lane_live\[0\]\.name", body)


def test_lane_log_group_is_kms_encrypted_and_named_after_the_function():
    body = block(_clean()["logs.tf"], "aws_cloudwatch_log_group", FN)
    assert re.search(rf'name\s*=\s*"/aws/lambda/\$\{{var\.project_name\}}-{LANE}-lane"', body)
    assert re.search(r"kms_key_id\s*=\s*aws_kms_key\.logs\.arn", body)
    assert re.search(r"retention_in_days\s*=\s*30", body)
    writer = block(_clean()["logs.tf"], "aws_kms_key", "logs")
    assert f"aws_iam_role.{ROLE}[*].arn" in writer


def test_lane_errors_and_throttles_alarms_go_to_the_ops_topic():
    clean = _clean()[FILE]
    for metric in ("Errors", "Throttles"):
        matches = [
            block(clean, "aws_cloudwatch_metric_alarm", n)
            for n in re.findall(r'resource\s+"aws_cloudwatch_metric_alarm"\s+"([\w-]+)"', clean)
        ]
        body = next(b for b in matches if re.search(rf'metric_name\s*=\s*"{metric}"', b))
        assert "local.ops_alarm_actions" in body
        assert re.search(r"Resource\s*=\s*\"\$\{aws_lambda_function\.oci_lane\[0\]\.function_name\}:live\"", body)
        assert re.search(r"FunctionName\s*=\s*aws_lambda_function\.oci_lane\[0\]\.function_name", body)


def test_lane_role_has_exactly_logs_ssm_and_the_kill_switch_read():
    statements = _role_statements(ROLE)
    assert len(statements) == 3, statements
    by_actions = {frozenset(_actions(s)): s for s in statements}
    assert set(by_actions) == {
        frozenset({"logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"}),
        frozenset({"ssm:GetParameter"}),
        frozenset({"dynamodb:Scan", "dynamodb:DescribeTable"}),
    }
    ssm = by_actions[frozenset({"ssm:GetParameter"})]
    for name in SSM_NAMES:
        assert f"parameter{name}" in ssm
    assert len(re.findall(r"arn:aws:ssm:", ssm)) == 2
    assert "*" not in re.sub(r'"\*"|\$\{[^}]*\}', "", ssm.split("Resource", 1)[1])


def test_lane_role_has_only_kill_switch_dynamodb_read():
    statements = _role_statements(ROLE)
    ddb = [s for s in statements if any(a.startswith("dynamodb:") for a in _actions(s))]
    assert len(ddb) == 1, "exactly one kill-switch statement (test_flag_contracts needs exactly one)"
    assert _actions(ddb[0]) == {"dynamodb:Scan", "dynamodb:DescribeTable"}
    assert "aws_dynamodb_table.kill_switches.arn" in ddb[0]
    assert not any("kms:" in s or "lambda:" in s or "sts:" in s for s in statements), "no KMS, no invoke, no assume"
    assert not any("ecr:" in s for s in statements)


def test_lane_role_is_assumed_by_lambda_only_and_has_no_attached_managed_policy():
    body = block(_clean()[FILE], "aws_iam_role", ROLE)
    assert re.search(r'\bService\s*=\s*"lambda\.amazonaws\.com"', body)
    for text in _clean().values():
        assert not re.search(rf"aws_iam_role_policy_attachment[^}}]*aws_iam_role\.{ROLE}\b", text)


def _grants_invoke(statement: str) -> bool:
    return any(a in ("lambda:*", "*") or a.startswith("lambda:Invoke") for a in _actions(statement))


def test_only_grant_worker_and_revoke_invoke_lane():
    """Scan every runtime role; positive and negative. cab-ci-deploy (ci_iam.tf, AllowEverythingElse) is the named
    exception: it can already invoke any function, which is how rollback.yml reads the lane's readiness."""
    roles = [r for r in _all_roles() if r not in CI_ROLES]
    assert INVOKERS <= set(roles)
    holders = set()
    for role in roles:
        for statement in _role_statements(role):
            if not _grants_invoke(statement):
                continue
            resource = statement.split("Resource", 1)[1]
            names_lane = f"aws_lambda_alias.{ALIAS}" in resource or f"aws_lambda_function.{FN}" in resource
            wildcard = bool(re.search(r'"\*"|function:\*|function:\$\{var\.project_name\}-\*', resource))
            if names_lane or wildcard:
                holders.add(role)
    assert holders == INVOKERS


def test_the_invoke_grant_names_only_the_live_alias_arn():
    for role in INVOKERS:
        grants = [s for s in _role_statements(role) if f"aws_lambda_alias.{ALIAS}" in s or f"lambda_function.{FN}" in s]
        assert len(grants) == 1, role
        assert _actions(grants[0]) == {"lambda:InvokeFunction"}
        resource = grants[0].split("Resource", 1)[1]
        assert re.sub(r"[\s=,]", "", resource) == f"aws_lambda_alias.{ALIAS}[0].arn"


def test_the_invoke_grants_are_new_statements_in_their_own_policy_resources():
    for role in INVOKERS:
        found = [
            (name, policy_statements(body))
            for name, body in _policies_attached_to(role)
            if f"aws_lambda_alias.{ALIAS}" in body
        ]
        assert len(found) == 1, role
        assert len(found[0][1]) == 1, "the grant is the only statement of its policy resource"


def test_no_lambda_permission_lets_a_service_or_account_invoke_the_lane():
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_lambda_permission"\s+"([\w-]+)"', text):
            assert FN not in block(text, "aws_lambda_permission", name), name


def test_the_lane_is_invoked_by_no_event_source_or_trigger():
    for text in _clean().values():
        for kind in ("aws_lambda_event_source_mapping", "aws_cloudwatch_event_target", "aws_scheduler_schedule"):
            for name in re.findall(rf'resource\s+"{kind}"\s+"([\w-]+)"', text):
                body = block(text, kind, name)
                assert f"aws_lambda_function.{FN}" not in body and f"aws_lambda_alias.{ALIAS}" not in body, name


def test_only_lane_role_reads_oci_params():
    holders = set()
    for role in _all_roles():
        if role in INVOKE_EXEMPT:
            continue
        for statement in _role_statements(role):
            if not re.search(r'Effect\s*=\s*"Allow"', statement):
                continue
            if "cloud-access-bot/oci" in statement:
                holders.add(role)
            # a wildcard parameter grant would reach the keys without naming them
            if "ssm:GetParameter" in statement and re.search(r"parameter/cloud-access-bot/\*|parameter/\*", statement):
                holders.add(role)
    assert holders == {ROLE}


def test_ci_plan_role_is_denied_the_oci_keys():
    """cab-ci-plan has AWS ReadOnlyAccess (ssm:Get*), and the default aws/ssm key needs no decrypt grant, so without
    explicit Denies a PR plan could read the private keys. Three routes are closed, in one new policy resource:
    the by-name reads on the OCI path, GetParametersByPath on * (it is authorized against the PATH, so a recursive
    call on / would bypass a path-scoped deny), and kms:Decrypt for any parameter ARN under the OCI path."""
    found = [(n, policy_statements(b)) for n, b in _policies_attached_to("cab_ci_plan") if "cloud-access-bot/oci" in b]
    assert len(found) == 1
    _name, statements = found[0]
    assert len(statements) == 3
    for statement in statements:
        assert re.search(r'Effect\s*=\s*"Deny"', statement)
    oci_path = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/oci/*"
    by_actions = {frozenset(_actions(s)): s for s in statements}
    assert set(by_actions) == {
        frozenset({"ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory"}),
        frozenset({"ssm:GetParametersByPath"}),
        frozenset({"kms:Decrypt"}),
    }
    by_name = by_actions[frozenset({"ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory"})]
    assert re.sub(r"[\s=\[\],]", "", by_name.split("Resource", 1)[1]) == f'"{oci_path}"'
    by_path = by_actions[frozenset({"ssm:GetParametersByPath"})]
    assert re.sub(r"[\s=\[\],]", "", by_path.split("Resource", 1)[1]) == '"*"'
    decrypt = by_actions[frozenset({"kms:Decrypt"})]
    assert re.sub(r"[\s=\[\],]", "", decrypt.split("Resource", 1)[1].split("Condition", 1)[0]) == '"*"'
    condition = re.sub(r"\s", "", decrypt.split("Condition", 1)[1])
    assert condition == f'={{StringLike={{"kms:EncryptionContext:PARAMETER_ARN"="{oci_path}"}}}}'
    # other providers' paths are NOT denied: their aws_ssm_parameter resources are refreshed during plan
    assert "cloud-access-bot/*" not in by_name.replace("cloud-access-bot/oci/*", "")


def test_lane_function_memory_is_256():
    assert re.search(r"\bmemory_size\s*=\s*256\b", _fn_body())


def test_only_the_lane_function_carries_the_ssm_oci_env():
    for filename, text in _clean().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', text):
            if function == FN:
                continue
            body = block(text, "aws_lambda_function", function)
            assert "SSM_OCI_" not in body and "cloud-access-bot/oci" not in body, f"{filename}:{function}"


def test_no_oci_ssm_parameter_resource():
    """Regression pin (decided 2026-11-19): the keys are created by the runbook, never by terraform state."""
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_ssm_parameter"\s+"([\w-]+)"', text):
            assert "/cloud-access-bot/oci/" not in block(text, "aws_ssm_parameter", name), name
    assert "/cloud-access-bot/oci/" not in "".join(re.findall(r"aws_ssm_parameter[^}]*", "\n".join(_clean().values())))


def test_no_oci_provider_block():
    """Regression pin (D-4): the lane signs requests itself; terraform has no Oracle provider."""
    for path in TERRAFORM_DIR.glob("*.tf"):
        text = no_comments(path.read_text())
        assert not re.search(r'provider\s+"oci"', text), path.name
        assert "oracle/oci" not in text, path.name


def test_lane_codedeploy_group_outside_release_functions():
    text = _clean()["codedeploy_groups.tf"]
    body = block(text, "aws_codedeploy_deployment_group", FN)
    assert not re.search(r"for_each", body)
    assert re.search(
        r'deployment_group_name\s*=\s*"cloud-access-bot-oci-lane"|deployment_group_name\s*=\s*aws_lambda_function\.oci_lane\[0\]\.function_name',
        body,
    )
    assert 'deployment_config_name = "CodeDeployDefault.LambdaAllAtOnce"' in re.sub(r"\s+=\s+", " = ", body)
    # alarms: the lane's Errors and Throttles, nothing else
    assert len(re.findall(r"aws_cloudwatch_metric_alarm\.\w+\[0\]\.alarm_name", body)) == 2
    assert "release_errors" not in body and "release_init_failure" not in body and "release_duration" not in body
    # and the lane is NOT in release_functions
    functions = re.search(r"release_functions\s*=\s*\{(.*?)\n  \}\n", text, re.S).group(1)
    assert FN not in functions and "oci-lane" not in functions
    assert re.search(r"auto_rollback_configuration\s*\{\s*enabled\s*=\s*true", body)


def test_lane_release_output_wiring():
    outputs = no_comments(tf_text("outputs.tf"))
    versions = block_output(outputs, "release_versions")
    aliases = block_output(outputs, "release_aliases")
    key = f"var.provision_{LANE}_lane ? {{ (aws_lambda_function.{FN}[0].function_name) = "
    assert key + f"aws_lambda_function.{FN}[0].version }} : {{}}" in versions
    assert key + f"aws_lambda_alias.{ALIAS}[0].name }} : {{}}" in aliases


def block_output(text: str, name: str) -> str:
    match = re.search(rf'output\s+"{name}"\s*\{{', text)
    assert match
    end = text.find("\n}", match.end())
    return text[match.end() : end if end != -1 else len(text)]


def test_hook_probe_table_excludes_lane():
    """Regression pin: the hook probes only functions in local.release_functions; the lane is read by CI."""
    source = (Path(TERRAFORM_DIR).parents[1] / "deploy" / "hook" / "handler.py").read_text()
    table = source.split("AFTER_TRAFFIC_PROBE: dict[str, str] = {", 1)[1].split("\n}\n", 1)[0]
    assert "oci" not in table and "lane" not in table


def test_the_hook_invoke_grants_do_not_cover_the_lane():
    for name, body in (
        ("deploy_hook_exec", "\n".join(_role_statements("deploy_hook_exec"))),
        (
            "deploy_hook_invoke_release_functions",
            block(_clean()["codedeploy_groups.tf"], "aws_iam_role_policy", "deploy_hook_invoke_release_functions"),
        ),
    ):
        assert "oci" not in body.lower(), name


def test_oci_users_table_matches_alicloud():
    clean = _clean()["dynamodb.tf"]
    oci = block(clean, "aws_dynamodb_table", "oci_users")
    alicloud = block(clean, "aws_dynamodb_table", "alicloud_users")
    assert oci == alicloud.replace("AlicloudUsers", "OciUsers")
    assert 'name         = "CloudAccess-OciUsers"' in oci


USERS_REF = "aws_dynamodb_table.oci_users.arn"
USERS_ROLES = {
    # role -> the actions that role's EXISTING alicloud_users statement carries
    "lambda_exec": {"dynamodb:GetItem"},  # main only resolves (oci_identity.get_user_id); revoke writes the cache
    "revoke_exec": {
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:BatchWriteItem",
    },
    "api_role": {"dynamodb:GetItem"},
}


@pytest.mark.parametrize("role", sorted(USERS_ROLES))
def test_users_table_grant_is_a_new_statement_with_the_alicloud_actions(role):
    found = _statements_naming(role, USERS_REF)
    assert len(found) == 1, role
    policy, statement, siblings = found[0]
    assert siblings == [statement], f"{policy} holds nothing but the users-table grant (never a widened statement)"
    assert _actions(statement) == USERS_ROLES[role]
    assert re.sub(r"[\s=\[\],]", "", statement.split("Resource", 1)[1]) == USERS_REF


def test_no_other_role_names_the_users_table_and_no_existing_statement_was_widened():
    for filename, text in _clean().items():
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', text):
            body = block(text, "aws_iam_role_policy", name)
            if USERS_REF not in body:
                continue
            role = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)\.", body, re.MULTILINE).group(1)
            assert role in USERS_ROLES, f"{filename}:{name} grants the users table to {role}"


@pytest.mark.parametrize(
    "function, filename",
    [("main", "lambda.tf"), ("revoke", "lambda.tf"), ("api", "api_v1.tf")],
)
def test_users_table_env_on_main_api_revoke(function, filename):
    env = env_block(tf_text(filename), function)
    assert re.search(r"^\s*OCI_USERS_TABLE\s*=\s*aws_dynamodb_table\.oci_users\.name\s*$", env, re.MULTILINE)


@pytest.mark.parametrize("dotted", ["src.app", "src.app_revoke", "src.api.handler"])
def test_manifest_requires_the_users_table_env(dotted):
    assert "OCI_USERS_TABLE" in all_manifests()[dotted].required_env


def test_users_table_env_is_on_no_other_function():
    for filename, text in _clean().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', text):
            if function in {"main", "revoke", "api"}:
                continue
            assert "OCI_USERS_TABLE" not in block(text, "aws_lambda_function", function), f"{filename}:{function}"


@pytest.mark.parametrize(
    "function, filename",
    [("grant_worker", "grant_worker.tf"), ("revoke", "lambda.tf")],
)
def test_invoker_env_names_the_live_alias(function, filename):
    env = env_block(tf_text(filename), function)
    assert (
        f'{LANE.upper()}_LANE_FUNCTION_NAME = var.provision_{LANE}_lane ? aws_lambda_alias.{ALIAS}[0].arn : ""'
        in re.sub(r"\s+=\s+", " = ", env)
    )


def test_lane_function_env_is_on_no_other_function():
    for filename, text in _clean().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', text):
            if function in {"grant_worker", "revoke"}:
                continue
            assert "OCI_LANE_FUNCTION_NAME" not in block(text, "aws_lambda_function", function), (
                f"{filename}:{function}"
            )


def test_drift_schedule_exists_only_with_flag():
    body = block(_clean()["scheduler.tf"], "aws_scheduler_schedule", "oci_drift_report")
    assert re.search(r"count\s*=\s*var\.flag_provider_oci\s*\?\s*1\s*:\s*0", body)
    assert re.search(r'schedule_expression\s*=\s*"rate\(10 minutes\)"', body)
    assert re.search(r"arn\s*=\s*aws_lambda_alias\.revoke_live\.arn", body)
    assert re.search(r"role_arn\s*=\s*aws_iam_role\.scheduler_role\.arn", body)
    assert re.search(
        r'input\s*=\s*jsonencode\(\{\s*action\s*=\s*"lane_drift_report"\s*,?\s*provider\s*=\s*"oci"\s*\}\)', body
    )
    assert "aws_scheduler_schedule_group.main.name" in body


def test_the_lane_is_a_manifest_entrypoint_with_its_flag():
    assert f"src.app_lane_{LANE}" in ENTRYPOINT_MODULES
    assert "provider.oci" in all_manifests()[f"src.app_lane_{LANE}"].flags_read
