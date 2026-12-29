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

_ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:github-app-key-AbCdEf"


def _org(**overrides: str) -> dict[str, str]:
    entry = {
        "organization_id": "87654321",
        "installation_id": "98765432",
        "login": "example-org",
        "app_id": "1234567",
        "private_key_secret_arn": _ARN,
    }
    entry.update(overrides)
    return entry


def _hcl_list(entries: list[dict[str, str]]) -> str:
    """HCL ``-var`` syntax for a list of objects."""
    rendered = ",".join("{" + ",".join(f'{key}="{value}"' for key, value in entry.items()) + "}" for entry in entries)
    return f"[{rendered}]"


COMPLETE_CONFIG = {
    "github_organizations": _hcl_list([_org()]),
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
    for name in ("github_organizations", "image_digest"):
        assert name in combined, f"the error message does not name {name}:\n{combined}"


@pytest.mark.parametrize("emptied", ["<empty list>", "installation_id", "organization_id", "login", "app_id", "private_key_secret_arn"])
@pytest.mark.parametrize(
    "flag",
    ["flag_github_jit_workers_enabled", "flag_github_jit_accept_requests", "flag_github_jit_grant_enabled"],
)
@requires_terraform
def test_an_empty_list_or_any_empty_field_fails_plan(plan_dir: Path, flag: str, emptied: str) -> None:
    """An empty list, or ONE empty field of ONE entry, is enough to fail.

    An empty field is passed explicitly as "" in the second entry of an
    otherwise valid two-entry list, so the guard must check every element and
    every conjunct rather than, say, only the first entry.
    """
    if emptied == "<empty list>":
        organizations = "[]"
    else:
        second = _org(organization_id="11111111", installation_id="11111112", login="other-org")
        second[emptied] = ""
        organizations = _hcl_list([_org(), second])
    result = _plan(plan_dir, **{flag: "true"}, github_organizations=organizations, image_digest=VALID_DIGEST)
    assert result.returncode != 0, f"{flag} with {emptied} empty was accepted:\n{result.stdout}"
    assert "github_organizations" in result.stdout + result.stderr


@requires_terraform
def test_enabling_a_flag_without_an_image_digest_fails_plan(plan_dir: Path) -> None:
    """The digest conjunct is checked on its own, with a valid list."""
    result = _plan(
        plan_dir, flag_github_jit_workers_enabled="true", github_organizations=COMPLETE_CONFIG["github_organizations"]
    )
    assert result.returncode != 0, f"enabling without an image digest was accepted:\n{result.stdout}"
    assert "image_digest" in result.stdout + result.stderr


@pytest.mark.parametrize(
    "entries",
    [
        [_org(), _org(login="other-org", installation_id="11111112")],
        [_org(), _org(organization_id="11111111", installation_id="11111112", login="EXAMPLE-ORG")],
    ],
    ids=["same-id", "same-login-different-case"],
)
@requires_terraform
def test_duplicate_organization_ids_or_logins_are_rejected_even_while_inert(
    plan_dir: Path, entries: list[dict[str, str]]
) -> None:
    result = _plan(plan_dir, github_organizations=_hcl_list(entries))
    assert result.returncode != 0, f"duplicates were accepted:\n{result.stdout}"
    assert "github_organizations" in result.stdout + result.stderr


def test_the_terraform_locals_serialise_to_what_the_parsers_accept() -> None:
    """The env values terraform builds must round-trip through org_config.

    The locals' per-entry templates are read from github_jit.tf and rendered
    here in Python; the result is fed to the real parsers, so a delimiter or
    field-order drift between terraform and the parser fails here.
    """
    from tests.terraform._hcl import no_comments
    from src.github_jit.org_config import parse_apps, parse_organizations

    text = no_comments((TERRAFORM_DIR / "github_jit.tf").read_text())
    organizations_template = '"${o.organization_id}:${o.login}"'
    apps_template = '"${o.organization_id}:${o.app_id}:${o.private_key_secret_arn}"'
    assert f'join(",", [for o in var.github_organizations : {organizations_template}])' in text
    assert f'join(",", [for o in var.github_organizations : {apps_template}])' in text

    entries = [_org(), _org(organization_id="11111111", installation_id="11111112", login="other-org", app_id="7654321")]
    organizations_env = ",".join(f"{e['organization_id']}:{e['login']}" for e in entries)
    apps_env = ",".join(f"{e['organization_id']}:{e['app_id']}:{e['private_key_secret_arn']}" for e in entries)

    config = parse_organizations(organizations_env)
    apps = parse_apps(apps_env, organizations=config)

    assert config.ids == ("87654321", "11111111")
    assert apps["11111111"].secret_arn == _ARN
    assert apps["87654321"].app_id == "1234567"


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
    ("field", "bad_value"),
    [
        # The node id is the trap: it is a real GitHub identifier for the org,
        # so it looks right, but catalog.py compares it to the numeric owner.id
        # and would drop every repository as a foreign owner.
        ("organization_id", "O_kgDOAbCdEf"),
        ("organization_id", "example-org"),
        ("installation_id", "0"),
        ("installation_id", "98765432"),
        ("app_id", "not-a-number"),
        ("login", "https://github.com/example-org"),
        # A PEM pasted where the ARN belongs -- the exact "no secrets in
        # Terraform" mistake the ARN indirection exists to prevent.
        # Runtime-concatenated (not adjacent literals -- ruff format joins
        # those back into one string) so detect-private-key's substring match
        # doesn't trip on this deliberate negative-test value.
        ("private_key_secret_arn", "-----BEGIN RSA PRIVATE" + " KEY-----"),
        ("private_key_secret_arn", "github-app-key"),
    ],
)
@requires_terraform
def test_malformed_values_are_rejected_even_while_inert(plan_dir: Path, field: str, bad_value: str) -> None:
    """Shape is checked unconditionally, so a typo cannot lie dormant.

    These run with every rollout flag FALSE: a wrong value committed today must
    fail the moment it is written, not months later when someone enables the
    lane and the guard finally looks at it. The bad value is placed in the
    SECOND entry so the check is proven to cover every element.
    """
    second = _org(organization_id="11111111", installation_id="11111112", login="other-org")
    second[field] = bad_value
    result = _plan(plan_dir, github_organizations=_hcl_list([_org(), second]))
    assert result.returncode != 0, f"{field}={bad_value!r} was accepted:\n{result.stdout}"
    assert "github_organizations" in result.stdout + result.stderr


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
