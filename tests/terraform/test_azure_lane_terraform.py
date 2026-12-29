"""Azure lane infrastructure and isolation."""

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

LANE = "azure"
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
    assert re.search(r"\breserved_concurrent_executions\s*=\s*5\b", body)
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
        "AZURE_TENANTS",
        "AZURE_TENANT_IDS",
        "AZURE_SOURCE_DOMAINS",
        "POLICY_AUTHORITY_TABLE",
        "FLAG_PROVIDER_AZURE_PRIMARY",
        "FLAG_PROVIDER_AZURE_DEV",
        "FLAG_PROVIDER_AZURE_RESEARCH",
    }
    env = env_block(tf_text(FILE), FN)
    assert re.search(r"AZURE_TENANTS\s*=\s*jsonencode\(var\.azure_tenants\)", env)
    assert re.search(r"KILL_SWITCHES_TABLE\s*=\s*aws_dynamodb_table\.kill_switches\.name", env)
    assert set(all_manifests()[f"src.app_lane_{LANE}"].required_env) == {
        "KILL_SWITCHES_TABLE",
        "AZURE_TENANTS",
        "AZURE_TENANT_IDS",
        "AZURE_SOURCE_DOMAINS",
        "POLICY_AUTHORITY_TABLE",
    }


def test_lane_variable_defaults():
    variables = no_comments(tf_text("variables.tf"))
    assert re.search(r"default\s*=\s*\{\}", variable_block(variables, "azure_tenants"))
    for key in ("primary", "dev", "research"):
        assert re.search(r"default\s*=\s*false\b", variable_block(variables, "flag_provider_azure_" + key))


def test_lane_alias_is_live_and_codedeploy_owned():
    body = block(_clean()[FILE], "aws_lambda_alias", ALIAS)
    assert re.search(r'name\s*=\s*"live"', body)
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.azure_lane\[0\]\.function_name", body)
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", body)


def test_no_provisioned_concurrency_on_the_lane_alias():
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_lambda_provisioned_concurrency_config"\s+"([\w-]+)"', text):
            assert LANE not in name


def test_lane_event_invoke_config_retries_zero():
    body = block(_clean()[FILE], "aws_lambda_function_event_invoke_config", FN)
    assert re.search(r"maximum_retry_attempts\s*=\s*0\b", body)
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.azure_lane\[0\]\.function_name", body)
    assert re.search(r"qualifier\s*=\s*aws_lambda_alias\.azure_lane_live\[0\]\.name", body)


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
        assert re.search(r"Resource\s*=\s*\"\$\{aws_lambda_function\.azure_lane\[0\]\.function_name\}:live\"", body)
        assert re.search(r"FunctionName\s*=\s*aws_lambda_function\.azure_lane\[0\]\.function_name", body)


def test_lane_role_limits_policy_access_to_the_ruleset_version():
    policies = dict(_policies_attached_to(ROLE))
    assert set(policies) == {ROLE, "azure_lane_web_identity", "azure_lane_rule_version"}
    [version] = policy_statements(policies["azure_lane_rule_version"])
    assert set(_actions(version)) == {"dynamodb:GetItem"}
    assert "aws_dynamodb_table.policy_authority.arn" in version
    assert '"dynamodb:LeadingKeys" = ["ruleset"]' in version
    assert '"dynamodb:Attributes"  = ["authority_key", "version"]' in version
    statements = policy_statements(policies[ROLE])
    assert len(statements) == 2, statements
    assert {frozenset(_actions(s)) for s in statements} == {
        frozenset({"logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"}),
        frozenset({"dynamodb:Scan", "dynamodb:DescribeTable"}),
    }
    ddb = next(s for s in statements if any(a.startswith("dynamodb:") for a in _actions(s)))
    assert "aws_dynamodb_table.kill_switches.arn" in ddb
    assert not any("ssm:" in a for s in statements for a in _actions(s)), "the lane holds no Azure key in SSM"
    assert not any("kms:" in s or "lambda:" in s or "sts:" in s or "ecr:" in s for s in statements)


def test_lane_role_is_assumed_by_lambda_only_and_has_no_attached_managed_policy():
    body = block(_clean()[FILE], "aws_iam_role", ROLE)
    assert re.search(r'^\s*Principal\s*=\s*\{\s*Service\s*=\s*"lambda\.amazonaws\.com"\s*\}\s*$', body, re.MULTILINE)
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


def test_no_ssm_parameter_or_iam_names_an_azure_path():
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_ssm_parameter"\s+"([\w-]+)"', text):
            assert "/cloud-access-bot/azure" not in block(text, "aws_ssm_parameter", name), name
    for role in _all_roles():
        assert not any("cloud-access-bot/azure" in s for s in _role_statements(role)), role
    assert "SSM_AZURE_" not in "".join(_clean().values())


def test_no_ci_plan_deny_policy_exists_for_azure():
    for _name, body in _policies_attached_to("cab_ci_plan"):
        assert "azure" not in body.lower()


def test_no_azure_provider_block():
    for path in TERRAFORM_DIR.glob("*.tf"):
        text = no_comments(path.read_text())
        assert not re.search(r'provider\s+"azure[\w-]*"', text), path.name
        assert "hashicorp/azure" not in text, path.name


def test_no_module_block_in_the_lane_file():
    assert not re.search(r'^\s*module\s+"', no_comments(tf_text(FILE)), re.MULTILINE)


def test_lane_codedeploy_group_outside_release_functions():
    text = _clean()["codedeploy_groups.tf"]
    body = block(text, "aws_codedeploy_deployment_group", FN)
    assert not re.search(r"for_each", body)
    assert re.search(r"deployment_group_name\s*=\s*aws_lambda_function\.azure_lane\[0\]\.function_name", body)
    assert 'deployment_config_name = "CodeDeployDefault.LambdaAllAtOnce"' in re.sub(r"\s+=\s+", " = ", body)
    assert len(re.findall(r"aws_cloudwatch_metric_alarm\.\w+\[0\]\.alarm_name", body)) == 2
    assert (
        "aws_cloudwatch_metric_alarm.azure_lane_errors" in body
        and "aws_cloudwatch_metric_alarm.azure_lane_throttles" in body
    )
    functions = re.search(r"release_functions\s*=\s*\{(.*?)\n  \}\n", text, re.S).group(1)
    assert FN not in functions and "azure-lane" not in functions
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
    assert (
        f"aws_lambda_function.{FN}[0].function_name" in versions and f"aws_lambda_function.{FN}[0].version" in versions
    )
    assert f"aws_lambda_function.{FN}[0].function_name" in aliases and f"aws_lambda_alias.{ALIAS}[0].name" in aliases


@pytest.mark.parametrize(
    "function, filename",
    [("grant_worker", "grant_worker.tf"), ("revoke", "lambda.tf")],
)
def test_invoker_env_names_the_live_alias(function, filename):
    env = env_block(tf_text(filename), function)
    assert re.search(
        rf"^\s*AZURE_LANE_FUNCTION_NAME\s*=\s*var\.provision_azure_lane \? aws_lambda_alias\.{ALIAS}\[0\]\.arn : \"\"\s*$",
        env,
        re.MULTILINE,
    )


def test_lane_function_env_is_on_no_other_function():
    for filename, text in _clean().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', text):
            if function in {"grant_worker", "revoke"}:
                continue
            assert "AZURE_LANE_FUNCTION_NAME" not in block(text, "aws_lambda_function", function), (
                f"{filename}:{function}"
            )


def test_the_lane_is_a_manifest_entrypoint_with_its_flag():
    assert f"src.app_lane_{LANE}" in ENTRYPOINT_MODULES
    assert ("provider.azure_primary", "provider.azure_dev", "provider.azure_research") == all_manifests()[
        f"src.app_lane_{LANE}"
    ].flags_read


def test_hook_probe_table_excludes_lane():
    from pathlib import Path

    source = (Path(TERRAFORM_DIR).parents[1] / "deploy" / "hook" / "handler.py").read_text()
    table = source.split("AFTER_TRAFFIC_PROBE: dict[str, str] = {", 1)[1].split("\n}\n", 1)[0]
    assert "azure" not in table


def test_no_other_role_may_mint_a_web_identity_token():
    hits = [f for f, text in all_tf_text().items() if "sts:GetWebIdentityToken" in no_comments(text)]
    assert hits == ["azure_lane.tf"] and no_comments(tf_text("azure_lane.tf")).count("sts:GetWebIdentityToken") == 1


def test_the_role_arn_is_an_output_for_the_federated_credential():
    assert re.search(
        r"value\s*=\s*one\(aws_iam_role\.azure_lane_exec\[\*\]\.arn\)",
        _output(_clean()["outputs.tf"], "azure_lane_role_arn"),
    )


def test_only_web_identity_token_in_the_separate_policy():
    [statement] = policy_statements(block(_clean()[FILE], "aws_iam_role_policy", "azure_lane_web_identity"))
    assert _actions(statement) == {"sts:GetWebIdentityToken"}
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert re.search(r'Resource\s*=\s*"\*"', statement)
    assert "ssm:" not in _clean()[FILE]


def test_azure_shared_settings_and_lane_credentials_have_separate_reach():
    callers = {"main", "api", "agent_vend", "grant_worker", "revoke", "slack_boundary", FN}
    seen = set()
    for text in _clean().values():
        for function in re.findall(r'resource "aws_lambda_function" "(\w+)"', text):
            body = block(text, "aws_lambda_function", function)
            if function in callers:
                seen.add(function)
                assert re.search(r"AZURE_TENANT_IDS\s*=\s*local.azure_tenant_ids", body)
                assert re.search(
                    r'AZURE_SOURCE_DOMAINS\s*=\s*join\(",", sort\(tolist\(var.azure_source_domains\)\)\)', body
                )
            assert ("AZURE_TENANTS" in body) == (function == FN)
    assert seen == callers


def test_azure_release_version_is_promoted_once_only_when_provisioned():
    promotion = no_comments(tf_text("promotion.tf"))
    expression = (
        "var.provision_azure_lane ? { (aws_lambda_function.azure_lane[0].function_name) = "
        "aws_lambda_function.azure_lane[0].version } : {}"
    )
    assert promotion.count(expression) == 1
    assert "aws_lambda_alias.azure_lane_live," in promotion
    assert "aws_codedeploy_deployment_group.azure_lane," in promotion
