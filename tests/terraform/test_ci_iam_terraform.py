"""The public build has no cloud trust. Optional operator CI may only plan."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
IAM = (ROOT / "infrastructure/terraform/ci_iam.tf").read_text()


def test_only_the_selected_branch_may_assume_the_optional_role():
    assert 'count' in IAM and 'var.github_actions == null ? 0 : 1' in IAM
    assert '"token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"' in IAM
    assert '"repo:${var.github_actions.repository}:ref:refs/heads/${var.github_actions.branch}"' in IAM
    assert "pull_request" not in IAM
    trust = IAM.split('resource "aws_iam_role" "cab_ci_plan"', 1)[1].split("\nresource ", 1)[0]
    assert "StringLike" not in trust
    assert "StringEquals" in trust


def test_no_administrative_ci_role_or_function_update():
    assert IAM.count('resource "aws_iam_role"') == 1
    assert "ReadOnlyAccess" in IAM
    assert "AdministratorAccess" not in IAM
    assert "lambda:Update" not in IAM
    assert "iam:PassRole" not in IAM
    assert "s3:PutObject" not in IAM
    assert 'Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]' in IAM
    assert 'table/${var.github_actions.lock_table}' in IAM


def test_public_checks_do_not_deploy_or_request_credentials():
    workflow = (ROOT / ".github/workflows/checks.yml").read_text()
    parsed = yaml.safe_load(workflow)
    assert parsed["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in parsed["jobs"].values())
    for forbidden in ("pull_request_target", "id-token", "secrets.", "terraform apply", "aws-actions/"):
        assert forbidden not in workflow
