"""Blocker 4: the deployment configuration must fail at PLAN time, not runtime.

These tests actually RUN ``terraform plan``. That is the whole point. Neither
``terraform validate`` nor a source-text grep evaluates variable values, so
neither can tell a guard that rejects a placeholder from a guard that is merely
spelled correctly and never fires. The five GitHub inputs all default to empty
so the inert configuration stays valid, which means the guard is the ONLY thing
standing between "workers enabled with nothing configured" and a Lambda holding
``administration: write`` discovering it at runtime.

Terraform floor raised to >= 1.9 (Plan 2 Task 12): the guard used to be a
``terraform_data`` resource with a ``lifecycle { precondition }`` in
``github_jit_config_guard.tf``, kept as a separate resource ONLY because a
1.5-pinned ``validation`` block could not see another variable's value.
With the floor at 1.9, the guard is now a cross-variable ``validation``
block directly on each of the three gating variables in ``variables.tf``.
The semantics are IDENTICAL (inert is always valid; enabling any of the
three lanes requires all five values) and every test below is unchanged
except for the file list the scratch plan directory copies.

ISOLATION. The plan runs against a scratch directory holding a COPY of
``variables.tf`` and nothing else -- no provider blocks, no backend, no
resources. So ``terraform init -backend=false`` downloads nothing and no AWS
credential is ever needed or used. ``variables.tf``'s own ``validation``
blocks need no other file: they reference only other declared variables,
which is why ``main.tf`` (providers, backend) is deliberately NOT copied in
-- a variables-only root is sufficient to prove the guard's semantics and
avoids downloading the aws/random providers for no benefit.

THE POSITIVE CONTROL IS LOAD-BEARING. A guard whose condition were simply
``false`` would reject every case here and pass every rejection test. So
``test_inert_configuration_plans_clean`` proves the shipped state -- all three
flags false, all five IDs absent -- still plans successfully. If that test ever
fails, the guard is over-broad and this branch cannot be applied at all.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parents[2]
TERRAFORM_DIR = REPO_ROOT / "infrastructure" / "terraform"
VARIABLES_FILE = TERRAFORM_DIR / "variables.tf"

# A syntactically real Slack team id. slack_workspace_id has NO default and its
# own unconditional shape validation, so every plan below must supply one --
# otherwise the positive control would fail for the wrong reason ("required
# variable not set") and prove nothing about the guard.
VALID_SLACK_ID = "T01ABCDEFGH"
HOST_INPUTS = [
    "-var=aws_account_id=123456789012",
    "-var=spa_bucket_name=example-console-bucket",
    "-var=site_domain=access.example.com",
    "-var=api_domain=api.access.example.com",
    "-var=ops_email=ops@example.com",
]

# A digest of the right shape. The variable's existing validation rejects tags,
# so the enabled-path tests cannot hand it "latest".
VALID_DIGEST = "sha256:" + "0" * 64

COMPLETE_CONFIG = {
    "github_app_id": "1234567",
    "github_organization_id": "87654321",
    "github_organization_login": "example-org",
    "github_app_private_key_secret_arn": ("arn:aws:secretsmanager:us-east-1:123456789012:secret:github-app-key-AbCdEf"),
    "image_digest": VALID_DIGEST,
}

terraform_binary = shutil.which("terraform")
requires_terraform = pytest.mark.skipif(terraform_binary is None, reason="terraform is not installed on this machine")


@pytest.fixture(scope="module")
def plan_dir(tmp_path_factory) -> Path:
    """A scratch Terraform root: variables.tf alone, no providers.

    The guard now lives INSIDE variables.tf as validation blocks on the
    three gating variables, so no separate guard file is copied in.

    Initialised once for the module -- ``init`` is the slow part and nothing a
    test does mutates the directory (each plan passes its values with -var).
    """
    if terraform_binary is None:  # pragma: no cover - skipped below
        pytest.skip("terraform is not installed")
    workdir = tmp_path_factory.mktemp("github_jit_guard")
    shutil.copy(VARIABLES_FILE, workdir / "variables.tf")

    init = _terraform(["init", "-backend=false", "-input=false"], workdir)
    assert init.returncode == 0, f"scratch init failed:\n{init.stdout}\n{init.stderr}"
    return workdir


def _terraform(args: list[str], workdir: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    # Belt and braces: there is no provider in the scratch root, but if one
    # were ever added by accident these make it fail loudly rather than quietly
    # reaching a real account with the developer's ambient credentials.
    env.update(
        {
            "AWS_CONFIG_FILE": os.devnull,
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "AWS_EC2_METADATA_DISABLED": "true",
            "TF_IN_AUTOMATION": "1",
        }
    )
    return subprocess.run(
        [terraform_binary, *args],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _plan(plan_dir: Path, **values: str) -> subprocess.CompletedProcess[str]:
    args = ["plan", *HOST_INPUTS, "-input=false", "-no-color", f"-var=slack_workspace_id={VALID_SLACK_ID}"]
    args.extend(f"-var={key}={value}" for key, value in values.items())
    return _terraform(args, plan_dir)


# ---------------------------------------------------------------------------
# Positive control -- the state this branch actually ships in
# ---------------------------------------------------------------------------


@requires_terraform
def test_inert_configuration_plans_clean(plan_dir: Path) -> None:
    """All flags false and all five IDs at their empty defaults: VALID.

    This is the guard's positive control and it matters as much as any
    rejection below. The empty defaults are correct -- they are what lets this
    branch merge and apply before the GitHub App exists. A guard that rejected
    them would be worse than no guard.
    """
    result = _plan(plan_dir)
    assert result.returncode == 0, (
        f"the inert configuration must still plan cleanly; the guard is over-broad:\n{result.stdout}\n{result.stderr}"
    )


@requires_terraform
def test_fully_configured_and_enabled_plans_clean(plan_dir: Path) -> None:
    """The other positive control: enabled WITH all five values is accepted.

    Without this, a guard that rejected every enabled configuration would pass
    every rejection test in this file.
    """
    result = _plan(plan_dir, flag_github_jit_workers_enabled="true", **COMPLETE_CONFIG)
    assert result.returncode == 0, f"a fully configured enablement must be allowed:\n{result.stdout}\n{result.stderr}"


# ---------------------------------------------------------------------------
# The guard: enabling without configuration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flag",
    ["flag_github_jit_workers_enabled", "flag_github_jit_accept_requests", "flag_github_jit_grant_enabled"],
)
@requires_terraform
def test_enabling_any_flag_without_configuration_fails_plan(plan_dir: Path, flag: str) -> None:
    """Each of the three rollout flags independently demands the full config.

    Parametrised over all three because they are separate switches: a guard
    wired to only the master switch would let intake open against an
    unconfigured organization.
    """
    result = _plan(plan_dir, **{flag: "true"})
    assert result.returncode != 0, f"enabling {flag} with no configuration was accepted:\n{result.stdout}"
    combined = result.stdout + result.stderr
    for name in COMPLETE_CONFIG:
        assert name in combined, f"the error message does not name {name}:\n{combined}"


@pytest.mark.parametrize("omitted", sorted(COMPLETE_CONFIG))
@requires_terraform
def test_each_missing_value_alone_fails_plan(plan_dir: Path, omitted: str) -> None:
    """Any ONE of the five missing is enough to fail, not just all five.

    The empty string is passed explicitly for the omitted key (and the digest
    is dropped entirely, since its own validation rejects ""), so this proves
    the guard checks each conjunct rather than, say, only the first.
    """
    values = dict(COMPLETE_CONFIG)
    if omitted == "image_digest":
        del values[omitted]
    else:
        values[omitted] = ""
    result = _plan(plan_dir, flag_github_jit_workers_enabled="true", **values)
    assert result.returncode != 0, f"omitting {omitted} was accepted:\n{result.stdout}"


# ---------------------------------------------------------------------------
# Unconditional shape validations
# ---------------------------------------------------------------------------


@requires_terraform
def test_slack_workspace_placeholder_is_rejected(plan_dir: Path) -> None:
    """The committed placeholder must never reach an apply, flags or not.

    slack_workspace_id has no legitimate inert value: the signing secret is
    per-app, so an unset workspace id means accepting another workspace's
    approval clicks.
    """
    result = _terraform(
        [
            "plan",
            "-input=false",
            "-no-color",
            *HOST_INPUTS,
            "-var=slack_workspace_id=SET_ME_TO_THE_REAL_SLACK_TEAM_ID",
        ],
        plan_dir,
    )
    assert result.returncode != 0, "the SET_ME placeholder was accepted"
    assert "slack_workspace_id" in result.stdout + result.stderr


@pytest.mark.parametrize(
    ("variable", "bad_value"),
    [
        # The node id is the trap: it is a real GitHub identifier for the org,
        # so it looks right, but catalog.py compares it to the numeric owner.id
        # and would drop every repository as a foreign owner.
        ("github_organization_id", "O_kgDOAbCdEf"),
        ("github_organization_id", "example-org"),
        ("github_app_id", "not-a-number"),
        ("github_organization_login", "https://github.com/example-org"),
        # A PEM pasted where the ARN belongs -- the exact "no secrets in
        # Terraform" mistake the ARN indirection exists to prevent.
        # Runtime-concatenated (not adjacent literals -- ruff format joins
        # those back into one string) so detect-private-key's substring match
        # doesn't trip on this deliberate negative-test value.
        ("github_app_private_key_secret_arn", "-----BEGIN RSA PRIVATE" + " KEY-----"),
        ("github_app_private_key_secret_arn", "github-app-key"),
    ],
)
@requires_terraform
def test_malformed_values_are_rejected_even_while_inert(plan_dir: Path, variable: str, bad_value: str) -> None:
    """Shape is checked unconditionally, so a typo cannot lie dormant.

    These run with every rollout flag FALSE: a wrong value committed today must
    fail the moment it is written, not months later when someone enables the
    lane and the guard finally looks at it.
    """
    result = _plan(plan_dir, **{variable: bad_value})
    assert result.returncode != 0, f"{variable}={bad_value!r} was accepted:\n{result.stdout}"
    assert variable in result.stdout + result.stderr


@requires_terraform
def test_image_digest_rejects_a_tag(plan_dir: Path) -> None:
    """`latest` satisfies a naming convention and defeats the point."""
    result = _plan(plan_dir, image_digest="latest")
    assert result.returncode != 0, "a bare tag was accepted as an image digest"


@requires_terraform
@pytest.mark.parametrize("flag", ["flag_github_jit_accept_requests", "flag_github_jit_grant_enabled"])
def test_intake_and_grants_require_workers(plan_dir, flag):
    result = _plan(plan_dir, **COMPLETE_CONFIG, **{flag: "true"})
    assert result.returncode != 0
    assert "Enable GitHub JIT workers" in result.stdout + result.stderr
