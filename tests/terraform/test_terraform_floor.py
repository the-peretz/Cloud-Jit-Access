"""The Terraform floor and the digest variable (design 4.2).

THE FLOOR EXISTS FOR ONE FEATURE. Cross-variable references in `validation`
arrived in 1.9, and github_jit_config_guard.tf's own comment records that
it used a terraform_data precondition ONLY because the floor was 1.5. With
the floor raised, the guard becomes what it wanted to be: a validation
block on each gating variable, which fails at plan time with no resource
and no state entry.

NO `archive` PROVIDER HERE. The brief that seeded this module assumed
deploy_hook.tf (an archive_file data source) already existed in this tree;
it does not -- that file is Plan 2 Task 14's, not this task's. Declaring
`hashicorp/archive` in required_providers before anything references it
would trip tflint's terraform_unused_required_providers rule (the
"recommended" preset enabled in infrastructure/terraform/.tflint.hcl) and
would be a genuinely dead declaration until Task 14 lands. Task 14 adds it.
"""

import re

from tests.terraform._hcl import no_comments, tf_text, variable_block


def test_the_required_version_floor_is_at_least_1_9():
    assert re.search(r'required_version\s*=\s*">=\s*1\.9"', no_comments(tf_text("main.tf")))


def test_the_image_digest_variable_exists_and_refuses_a_tag():
    """Declared in Plan 2 though nothing reads it until Plan 3: `terraform
    plan -var image_digest=...` against a config that does not DECLARE the
    variable is a fatal error, so the PR workflow could not run at all
    without this."""
    body = variable_block(tf_text("variables.tf"), "image_digest")

    assert re.search(r"default\s*=\s*null", body)
    assert "sha256:[0-9a-f]{64}" in body
    assert re.search(r"validation\s*\{", body)


def test_the_terraform_data_guard_is_gone():
    from tests.terraform._hcl import TERRAFORM_DIR

    assert not (TERRAFORM_DIR / "github_jit_config_guard.tf").exists()

    everything = "\n".join(no_comments(p.read_text()) for p in TERRAFORM_DIR.glob("*.tf"))

    identities = re.findall(r'resource\s+"terraform_data"\s+"([^"]+)"', everything)
    assert sorted(identities) == ["promote", "seed_account"]


def test_each_gating_flag_carries_the_organizations_precondition():
    """The guard's semantics, preserved. Inert is always valid; enabling ANY
    of the three lanes requires a non-empty organization list whose every
    entry has all five fields, and an image digest."""
    text = tf_text("variables.tf")

    for gate in ("flag_github_jit_workers_enabled", "flag_github_jit_accept_requests", "flag_github_jit_grant_enabled"):
        body = variable_block(text, gate)

        assert re.search(r"validation\s*\{", body), f"{gate} lost its guard"
        for required in ("length(var.github_organizations) > 0", "var.image_digest != null"):
            assert required in body, f"{gate}'s validation does not require {required}"
        match = re.search(r"alltrue\(\[for o in var\.github_organizations : (.+?)\]\)", body, re.DOTALL)
        assert match, f"{gate}'s validation has no per-entry alltrue over github_organizations"
        for field in ("organization_id", "login", "installation_id", "app_id", "private_key_secret_arn"):
            assert f'o.{field} != ""' in match.group(1), f"{gate} does not require every entry's {field}"
        assert "github_organizations" in body.split("error_message", 1)[1], f"{gate}'s message omits the variable"


def test_the_error_message_still_avoids_naming_the_secret_resource_types():
    """tests/terraform/test_github_jit.py asserts those literals appear in
    no .tf file, so that nobody can add an inline secret value by copying a
    nearby line. Carried over from the guard's own note.

    Scoped to the four validation-carrying variable bodies (the three
    gating flags plus github_organizations itself), not the
    whole file: variables.tf:83 mentions `aws_ssm_parameter` inside the
    UNRELATED agent_vendor_external_id variable's description (the STS
    ExternalId for the cab-agent-vendor StackSet, agent access phase 2 --
    an AWS Organizations account-vending concern with nothing to do with
    GitHub or the GitHub App secret this guard protects). A whole-file grep
    would flag that pre-existing, correct comment as a violation.
    """
    text = tf_text("variables.tf")

    for name in (
        "flag_github_jit_workers_enabled",
        "flag_github_jit_accept_requests",
        "flag_github_jit_grant_enabled",
        "github_organizations",
    ):
        body = variable_block(text, name)
        assert "aws_secretsmanager_secret_version" not in body
        assert "aws_ssm_parameter" not in body
