"""Provisioning controls lane infrastructure independently of new request intake."""

import re

import pytest

from tests.terraform._hcl import block, no_comments, tf_text, variable_block


@pytest.mark.parametrize("provider", ["oci", "gcp"])
def test_intake_requires_opt_in_executor(provider):
    variables = tf_text("variables.tf")
    switch = f"provision_{provider}_lane"
    provision = variable_block(variables, switch)
    assert re.search(r"default\s*=\s*false\b", provision)
    intake = variable_block(variables, f"flag_provider_{provider}")
    assert re.search(r"default\s*=\s*false\b", intake)
    assert re.search(rf"condition\s*=\s*!var\.flag_provider_{provider}\s*\|\|\s*var\.{switch}\b", intake)


@pytest.mark.parametrize("provider", ["oci", "gcp", "azure"])
def test_cleanup_resources_follow_provisioning_even_with_intake_disabled(provider):
    lane = f"{provider}_lane"
    resources = [
        ("aws_iam_role", f"{lane}_exec"),
        ("aws_iam_role_policy", f"{lane}_exec"),
        ("aws_lambda_function", lane),
        ("aws_lambda_alias", f"{lane}_live"),
        ("aws_lambda_function_event_invoke_config", lane),
        ("aws_iam_role_policy", f"grant_worker_{lane}_invoke"),
        ("aws_iam_role_policy", f"revoke_{lane}_invoke"),
        ("aws_cloudwatch_metric_alarm", f"{lane}_errors"),
        ("aws_cloudwatch_metric_alarm", f"{lane}_throttles"),
        ("aws_cloudwatch_log_group", lane),
        ("aws_codedeploy_deployment_group", lane),
    ]
    text = no_comments("\n".join(tf_text(file) for file in [f"{lane}.tf", "logs.tf", "codedeploy_groups.tf"]))
    for kind, name in resources:
        body = block(text, kind, name)
        assert re.search(rf"^\s*count\s*=\s*var\.provision_{lane}\s*\?\s*1\s*:\s*0\s*$", body, re.M), name
