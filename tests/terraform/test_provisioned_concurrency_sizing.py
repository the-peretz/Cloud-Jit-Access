"""Provisioned-concurrency sizing for api and main, as validated variables.

2026-10-11 measurement (f4-f5-measurements.md): api at PC=2 spilled 123
minutes/week with observed peak 5, so api moves to 5. main stays at 2 but
becomes a variable so both values share one validated shape.

During a CodeDeploy shift the old and new versions both hold PC, and PC is
allocated OUT OF the function's reserved concurrency. So 2 * PC must fit the
reservation: api 2*17=34 < 35, main 2*24=48 < 50.
"""

from __future__ import annotations

import re

import pytest

from tests.terraform._hcl import function_block, no_comments, tf_text, variable_block


def _pc_block(filename: str, name: str) -> str:
    text = no_comments(tf_text(filename))
    return text.split(f'resource "aws_lambda_provisioned_concurrency_config" "{name}"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]


@pytest.mark.parametrize(
    ("variable", "default", "upper_bound"),
    [
        ("api_provisioned_concurrency", 5, 17),
        ("main_provisioned_concurrency", 2, 24),
    ],
)
def test_pc_variable_is_a_validated_number_with_the_expected_default_and_bounds(variable, default, upper_bound):
    body = variable_block(tf_text("variables.tf"), variable)

    assert re.search(r"type\s*=\s*number", body)
    assert re.search(rf"default\s*=\s*{default}\s*$", body, re.MULTILINE)
    assert re.search(rf"var\.{variable}\s*>=\s*1\b", body)
    assert re.search(rf"var\.{variable}\s*<=\s*{upper_bound}\b", body)
    assert f"floor(var.{variable})" in body, "must reject non-integer values"


@pytest.mark.parametrize(
    ("variable", "reserved_function"),
    [
        ("api_provisioned_concurrency", "api"),
        ("main_provisioned_concurrency", "main"),
    ],
)
def test_two_times_the_validated_maximum_fits_the_reserved_concurrency(variable, reserved_function):
    """Old and new versions both hold PC during a shift, so the validated
    maximum must satisfy 2 * max < reserved_concurrent_executions."""
    body = variable_block(tf_text("variables.tf"), variable)
    upper = int(re.search(rf"var\.{variable}\s*<=\s*(\d+)", body).group(1))

    filename = "api_v1.tf" if reserved_function == "api" else "lambda.tf"
    fn = function_block(tf_text(filename), reserved_function)
    reserved = int(re.search(r"reserved_concurrent_executions\s*=\s*(\d+)", fn).group(1))

    assert 2 * upper < reserved, (
        f"{variable} allows {upper}; 2x during a release is {2 * upper}, not under {reserved_function}'s reservation of {reserved}"
    )


def test_api_pc_config_is_wired_to_the_api_variable():
    pc = _pc_block("api_v1.tf", "api_version")

    assert "provisioned_concurrent_executions = var.api_provisioned_concurrency" in pc
    assert "aws_lambda_function.api.version" in pc
    assert "aws_lambda_alias" not in pc


def test_main_pc_config_is_wired_to_the_main_variable():
    pc = _pc_block("lambda.tf", "main_version")

    assert "provisioned_concurrent_executions = var.main_provisioned_concurrency" in pc
    assert "aws_lambda_function.main.version" in pc
    assert "aws_lambda_alias" not in pc


def test_neither_pc_value_is_pinned_in_tfvars():
    """The defaults carry the values; a tfvars entry would be a second source."""
    tfvars = tf_text("terraform.tfvars.example")

    assert "provisioned_concurrency" not in tfvars
