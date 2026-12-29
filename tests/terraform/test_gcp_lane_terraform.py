"""Terraform for the Google Cloud lane skeleton: the lane Lambda, its bulkhead IAM, its release wiring and the
entrypoint lists. Copied from test_oci_lane_terraform.py with the Google differences: the role has two statements
and no ``ssm:`` action (the lane holds no Google key), and there is no users table, no SSM parameter, no
CI-plan deny policy and no Google provider block.
"""

import re

import pytest

from src.core.manifest import ENTRYPOINT_MODULES, all_manifests
from tests.terraform._hcl import (
    TERRAFORM_DIR,
    all_tf_text,
    block,
    env_block,
    env_names,
    no_comments,
    policy_statements,
    tf_text,
    variable_block,
)
from tests.terraform.test_oci_marker_terraform import _actions, _policies_attached_to

LANE = "gcp"
FN = f"{LANE}_lane"
ALIAS = f"{LANE}_lane_live"
ROLE = f"{LANE}_lane_exec"
FILE = f"{LANE}_lane.tf"
CI_ROLES = {"cab_ci_plan", "cab_ci_deploy"}
INVOKERS = {"grant_worker_exec", "revoke_exec"}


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


def test_lane_function_shape():
    body = _fn_body()
    assert re.search(rf'function_name\s*=\s*"\$\{{var\.project_name\}}-{LANE}-lane"', body)
    assert re.search(r"\btimeout\s*=\s*30\b", body)
    assert re.search(r"\bmemory_size\s*=\s*256\b", body)
    assert re.search(r"\breserved_concurrent_executions\s*=\s*10\b", body)
    assert re.search(r"\bpublish\s*=\s*true\b", body)
    assert re.search(rf'command\s*=\s*\["src\.app_lane_{LANE}\.lambda_handler"\]', body)
    assert re.search(r'image_uri\s*=\s*"\$\{aws_ecr_repository\.app\.repository_url\}@\$\{var\.image_digest\}"', body)
    assert re.search(r"var\.image_digest\s*!=\s*null", body)
    assert re.search(r"ignore_changes\s*=\s*\[\s*tags\s*,\s*tags_all\s*\]", body)
    assert re.search(rf"\brole\s*=\s*aws_iam_role\.{ROLE}\[0\]\.arn", body)


def test_lane_environment_is_exactly_the_manifest_env_plus_the_flag():
    names = env_names(tf_text(FILE), FN)
    assert names == {
        "KILL_SWITCHES_TABLE",
        "GCP_ORGANIZATION_ID",
        "GCP_WIF_AUDIENCE",
        "GCP_SERVICE_ACCOUNT_EMAIL",
        "GCP_ALLOWED_MEMBER_DOMAINS",
        "GCP_EXPIRY_CEILING_HOURS",
        "FLAG_PROVIDER_GCP",
        "FLAG_LANES_GCP_PRUNE_EXPIRED_BINDINGS",
    }
    env = env_block(tf_text(FILE), FN)
    assert re.search(r"FLAG_PROVIDER_GCP\s*=\s*tostring\(var\.flag_provider_gcp\)", env)
    assert re.search(r"KILL_SWITCHES_TABLE\s*=\s*aws_dynamodb_table\.kill_switches\.name", env)
    assert re.search(r"GCP_ORGANIZATION_ID\s*=\s*var\.gcp_organization_id", env)
    assert re.search(r"GCP_WIF_AUDIENCE\s*=\s*var\.gcp_wif_audience", env)
    assert re.search(r"GCP_SERVICE_ACCOUNT_EMAIL\s*=\s*var\.gcp_service_account_email", env)
    assert re.search(r'GCP_ALLOWED_MEMBER_DOMAINS\s*=\s*join\(",",\s*var\.gcp_allowed_member_domains\)', env)
    assert re.search(r"GCP_EXPIRY_CEILING_HOURS\s*=\s*tostring\(var\.gcp_expiry_ceiling_hours\)", env)
    assert set(all_manifests()[f"src.app_lane_{LANE}"].required_env) <= names


def test_lane_variable_defaults():
    variables = no_comments(tf_text("variables.tf"))
    assert re.search(r'default\s*=\s*""', variable_block(variables, "gcp_organization_id"))
    assert re.search(r'default\s*=\s*""', variable_block(variables, "gcp_wif_audience"))
    assert re.search(r'default\s*=\s*""', variable_block(variables, "gcp_service_account_email"))
    assert re.search(r"default\s*=\s*\[\]", variable_block(variables, "gcp_allowed_member_domains"))
    assert re.search(r"default\s*=\s*24\b", variable_block(variables, "gcp_expiry_ceiling_hours"))
    assert re.search(r"default\s*=\s*false\b", variable_block(variables, "flag_provider_gcp"))


def test_lane_alias_is_live_and_codedeploy_owned():
    body = block(_clean()[FILE], "aws_lambda_alias", ALIAS)
    assert re.search(r'name\s*=\s*"live"', body)
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.gcp_lane\[0\]\.function_name", body)
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", body)


def test_no_provisioned_concurrency_on_the_lane_alias():
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_lambda_provisioned_concurrency_config"\s+"([\w-]+)"', text):
            assert LANE not in name


def test_lane_event_invoke_config_retries_zero():
    body = block(_clean()[FILE], "aws_lambda_function_event_invoke_config", FN)
    assert re.search(r"maximum_retry_attempts\s*=\s*0\b", body)
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.gcp_lane\[0\]\.function_name", body)
    assert re.search(r"qualifier\s*=\s*aws_lambda_alias\.gcp_lane_live\[0\]\.name", body)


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
        assert re.search(r"Resource\s*=\s*\"\$\{aws_lambda_function\.gcp_lane\[0\]\.function_name\}:live\"", body)
        assert re.search(r"FunctionName\s*=\s*aws_lambda_function\.gcp_lane\[0\]\.function_name", body)


def test_lane_role_has_exactly_logs_and_the_kill_switch_read():
    statements = _role_statements(ROLE)
    assert len(statements) == 2, statements
    assert {frozenset(_actions(s)) for s in statements} == {
        frozenset({"logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"}),
        frozenset({"dynamodb:Scan", "dynamodb:DescribeTable"}),
    }
    ddb = next(s for s in statements if any(a.startswith("dynamodb:") for a in _actions(s)))
    assert "aws_dynamodb_table.kill_switches.arn" in ddb
    assert not any("ssm:" in a for s in statements for a in _actions(s)), "the lane holds no Google key in SSM"
    assert not any("kms:" in s or "lambda:" in s or "sts:" in s or "ecr:" in s for s in statements)


def test_lane_role_is_assumed_by_lambda_only_and_has_no_attached_managed_policy():
    body = block(_clean()[FILE], "aws_iam_role", ROLE)
    assert re.search(r'\bService\s*=\s*"lambda\.amazonaws\.com"', body)
    for text in _clean().values():
        assert not re.search(rf"aws_iam_role_policy_attachment[^}}]*aws_iam_role\.{ROLE}\b", text)


def _grants_invoke(statement: str) -> bool:
    return any(a in ("lambda:*", "*") or a.startswith("lambda:Invoke") for a in _actions(statement))


def test_only_grant_worker_and_revoke_invoke_lane():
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


def test_the_invoke_grant_names_only_the_live_alias_arn_in_its_own_policy():
    for role in INVOKERS:
        found = [
            (name, policy_statements(body))
            for name, body in _policies_attached_to(role)
            if f"aws_lambda_alias.{ALIAS}" in body
        ]
        assert len(found) == 1, role
        assert len(found[0][1]) == 1, "the grant is the only statement of its policy resource"
        statement = found[0][1][0]
        assert _actions(statement) == {"lambda:InvokeFunction"}
        resource = statement.split("Resource", 1)[1]
        assert re.sub(r"[\s=,]", "", resource) == f"aws_lambda_alias.{ALIAS}[0].arn"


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


def test_no_ssm_parameter_or_iam_names_a_google_path():
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_ssm_parameter"\s+"([\w-]+)"', text):
            assert "/cloud-access-bot/gcp" not in block(text, "aws_ssm_parameter", name), name
    for role in _all_roles():
        assert not any("cloud-access-bot/gcp" in s for s in _role_statements(role)), role
    assert "SSM_GCP_" not in "".join(_clean().values())


def test_no_ci_plan_deny_policy_exists_for_google():
    for _name, body in _policies_attached_to("cab_ci_plan"):
        assert "gcp" not in body.lower()


def test_no_google_provider_block():
    for path in TERRAFORM_DIR.glob("*.tf"):
        text = no_comments(path.read_text())
        assert not re.search(r'provider\s+"google[\w-]*"', text), path.name
        assert "hashicorp/google" not in text, path.name


def test_no_module_block_in_the_lane_file():
    assert not re.search(r'^\s*module\s+"', no_comments(tf_text(FILE)), re.MULTILINE)


def test_lane_codedeploy_group_outside_release_functions():
    text = _clean()["codedeploy_groups.tf"]
    body = block(text, "aws_codedeploy_deployment_group", FN)
    assert not re.search(r"for_each", body)
    assert re.search(r"deployment_group_name\s*=\s*aws_lambda_function\.gcp_lane\[0\]\.function_name", body)
    assert 'deployment_config_name = "CodeDeployDefault.LambdaAllAtOnce"' in re.sub(r"\s+=\s+", " = ", body)
    assert len(re.findall(r"aws_cloudwatch_metric_alarm\.\w+\[0\]\.alarm_name", body)) == 2
    assert (
        "aws_cloudwatch_metric_alarm.gcp_lane_errors" in body
        and "aws_cloudwatch_metric_alarm.gcp_lane_throttles" in body
    )
    functions = re.search(r"release_functions\s*=\s*\{(.*?)\n  \}\n", text, re.S).group(1)
    assert FN not in functions and "gcp-lane" not in functions
    assert re.search(r"auto_rollback_configuration\s*\{\s*enabled\s*=\s*true", body)


def _output(text: str, name: str) -> str:
    match = re.search(rf'output\s+"{name}"\s*\{{', text)
    assert match
    end = text.find("\n}", match.end())
    return text[match.end() : end if end != -1 else len(text)]


def test_lane_release_output_wiring():
    outputs = no_comments(tf_text("outputs.tf"))
    versions = _output(outputs, "release_versions")
    aliases = _output(outputs, "release_aliases")
    key = f"var.provision_{LANE}_lane ? {{ (aws_lambda_function.{FN}[0].function_name) = "
    assert key + f"aws_lambda_function.{FN}[0].version }} : {{}}" in versions
    assert key + f"aws_lambda_alias.{ALIAS}[0].name }} : {{}}" in aliases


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
            assert "GCP_LANE_FUNCTION_NAME" not in block(text, "aws_lambda_function", function), (
                f"{filename}:{function}"
            )


def test_the_lane_is_a_manifest_entrypoint_with_its_flag():
    assert f"src.app_lane_{LANE}" in ENTRYPOINT_MODULES
    assert "provider.gcp" in all_manifests()[f"src.app_lane_{LANE}"].flags_read


def test_hook_probe_table_excludes_lane():
    from pathlib import Path

    source = (Path(TERRAFORM_DIR).parents[1] / "deploy" / "hook" / "handler.py").read_text()
    table = source.split("AFTER_TRAFFIC_PROBE: dict[str, str] = {", 1)[1].split("\n}\n", 1)[0]
    assert "gcp" not in table


def test_drift_schedule_exists_only_with_flag():
    body = block(_clean()["scheduler.tf"], "aws_scheduler_schedule", "gcp_drift_report")
    assert re.search(r"count\s*=\s*var\.flag_provider_gcp\s*\?\s*1\s*:\s*0", body)
    assert re.search(r'schedule_expression\s*=\s*"rate\(10 minutes\)"', body)
    assert re.search(r"arn\s*=\s*aws_lambda_alias\.revoke_live\.arn", body)
    assert re.search(r"role_arn\s*=\s*aws_iam_role\.scheduler_role\.arn", body)
    assert re.search(
        r'input\s*=\s*jsonencode\(\{\s*action\s*=\s*"lane_drift_report"\s*,?\s*provider\s*=\s*"gcp"\s*\}\)', body
    )
    assert "aws_scheduler_schedule_group.main.name" in body


def test_the_role_unique_id_is_an_output_for_the_federation_pin():
    text = no_comments(tf_text("outputs.tf"))
    assert re.search(
        r'output\s+"gcp_lane_role_unique_id"\s*\{[^}]*value\s*=\s*one\(aws_iam_role\.gcp_lane_exec\[\*\]\.unique_id\)',
        text,
    )


def test_the_lane_role_cannot_be_replaced_without_removing_a_guard():
    """Google's federation condition pins this role's unique id (runbook step 4.3). A replace mints a new id and
    breaks Google sign-in with nothing in terraform to warn, so a plan that would destroy the role must fail."""
    body = block(_clean()[FILE], "aws_iam_role", ROLE)
    assert re.search(r"lifecycle\s*\{[^}]*prevent_destroy\s*=\s*true", body)
