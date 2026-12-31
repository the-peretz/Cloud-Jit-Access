"""Which SSM parameters the optional plan role may read.

A plan refreshes only the Terraform-managed parameters. Every other parameter
the project names under /cloud-access-bot/ holds operator-supplied secrets or
identifiers, so the role is denied them by name and denied their decryption.
"""

import re
from fnmatch import fnmatchcase
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "/cloud-access-bot/"
NAME = re.compile(r"(?<![\w.-])/cloud-access-bot/([a-z][a-zA-Z0-9/-]*[a-zA-Z0-9])(?![\w/*{$-])")
#: A role path in an Azure role assignment, not an SSM parameter.
NOT_PARAMETERS = {"azure/role-assignment"}


def _named_parameters() -> set[str]:
    paths = [*(ROOT / "src").rglob("*.py"), *(ROOT / "scripts").rglob("*.py")]
    paths += [*(ROOT / "infrastructure" / "terraform").glob("*.tf"), *(ROOT / "docs").rglob("*.md")]
    return {name for path in paths for name in NAME.findall(path.read_text())} - NOT_PARAMETERS


def _managed_parameters() -> set[str]:
    return {
        name
        for path in (ROOT / "infrastructure" / "terraform").glob("*.tf")
        for name in re.findall(
            r'resource "aws_ssm_parameter" "\w+" \{\s*name\s*=\s*"/cloud-access-bot/([^"]+)"', path.read_text()
        )
    }


def _denied_patterns() -> list[str]:
    text = no_comments(tf_text("ci_iam.tf"))
    families = re.search(r"for name in \[(.*?)\]", text, re.DOTALL).group(1)
    return re.findall(r'"([^"]+)"', families)


def test_a_plan_reads_only_the_origin_verify_parameter():
    assert _managed_parameters() == {"origin-verify-secret"}
    assert not any('data "aws_ssm_parameter"' in path.read_text() for path in (ROOT / "infrastructure").rglob("*.tf"))


def test_every_other_named_parameter_is_denied_by_name():
    patterns = _denied_patterns()
    named = _named_parameters()
    assert {"slack-signing-secret", "jumpcloud-broker-client-secret", "aws-gov/secret-access-key"} <= named
    for name in named - _managed_parameters():
        assert any(fnmatchcase(name, pattern) for pattern in patterns), name
    for name in _managed_parameters():
        assert not any(fnmatchcase(name, pattern) for pattern in patterns), name


def test_the_denies_cover_sign_in_secrets_and_except_only_the_managed_parameter():
    text = no_comments(tf_text("ci_iam.tf"))
    policy = block(text, "aws_iam_role_policy", "cab_ci_plan_deny_secrets")
    for action in ("ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory", "kms:Decrypt"):
        assert f'"{action}"' in policy
    assert policy.count('Effect   = "Deny"') == 2 and '"Allow"' not in policy
    # NotResource or a negated action would also deny parameters that are not this project's.
    assert "NotResource" not in policy and "NotAction" not in policy
    assert "local.broker_secret_arn" in text.split("ci_plan_denied_parameters", 1)[1]
    assert "local.console_identity_path" in policy and "local.broker_secret_arn" in policy
    assert policy.count("StringNotEquals") == 1
    assert "aws_ssm_parameter.origin_verify_secret.name" in policy.split("StringNotEquals", 1)[1]
