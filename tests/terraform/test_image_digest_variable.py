"""Spec 4.2: Shared digest with an optional worker override.

Uses tests/terraform/_hcl.py's quote/heredoc-aware helpers rather than a
naive comment stripper: github_jit.tf contains ARN globs like
``"${...}/index/*"`` whose ``/*`` a naive block-comment regex treats as
opening a block comment that only closes at some unrelated later ``*/``,
silently deleting several real resource blocks in between (see _hcl.py's
own docstring, "RULE 2" / "Block comments... deliberately NOT stripped").
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import TERRAFORM_DIR, no_comments, tf_text, variable_block

REPO_ROOT = Path(__file__).resolve().parents[2]

VARIABLES = no_comments(tf_text("variables.tf"))
GITHUB_JIT = no_comments(tf_text("github_jit.tf"))
ALL_TF = "\n".join(no_comments(p.read_text()) for p in sorted(TERRAFORM_DIR.glob("*.tf")))

GITHUB_FUNCTION_IMAGE_URI_LINES = [
    line.strip()
    for line in GITHUB_JIT.splitlines()
    if line.strip().startswith("image_uri") and "aws_ecr_repository.app.repository_url" in line
]


def test_exactly_one_image_digest_variable_is_declared():
    # Exactly one `variable "image_digest"` block anywhere in the tree.
    matches = re.findall(r'variable\s+"image_digest"\s*\{', ALL_TF)
    assert len(matches) == 1, f'expected exactly one variable "image_digest" block, found {len(matches)}'

    block = variable_block(tf_text("variables.tf"), "image_digest")
    assert "type        = string" in block or "type = string" in block
    assert r"^sha256:[0-9a-f]{64}$" in block, "must reject a tag"
    # The null default is DELIBERATE (Plan 2): the PR workflow's `-var
    # image_digest=...` requires the variable to be declared, and the guard
    # tests plan the inert configuration with no digest at all. Task 1 does
    # not remove it.
    assert re.search(r"default\s*=\s*null", block), "the null default is deliberate and must remain"


def test_worker_override_is_optional_and_validated():
    block = variable_block(GITHUB_JIT, "github_jit_image_digest")
    assert re.search(r"default\s*=\s*null", block)
    assert "var.github_jit_image_digest == null" in block
    assert "^sha256:[0-9a-f]{64}$" in block
    assert len(GITHUB_FUNCTION_IMAGE_URI_LINES) == 12
    for line in GITHUB_FUNCTION_IMAGE_URI_LINES:
        assert "@${coalesce(var.github_jit_image_digest, var.image_digest)}" in line
    assert "local.github_jit_image" not in ALL_TF


def test_disabled_and_enabled_worker_values(tmp_path):
    """Evaluate the shipped interpolation offline using a count-gated built-in resource."""
    import shutil
    import subprocess

    import pytest

    if not shutil.which("terraform"):
        pytest.skip("Terraform unavailable")
    expression = GITHUB_FUNCTION_IMAGE_URI_LINES[0].split("@", 1)[1].rstrip('"')
    (tmp_path / "main.tf").write_text(
        'variable "image_digest" { default = null }\n'
        + 'variable "github_jit_image_digest" {'
        + variable_block(GITHUB_JIT, "github_jit_image_digest")
        + "}\n"
        + 'variable "enabled" { default = false }\n'
        + 'resource "terraform_data" "worker" {\n count = var.enabled ? 1 : 0\n input = "'
        + expression
        + '"\n}\n'
        + 'output "images" { value = terraform_data.worker[*].input }\n'
    )
    shared, override = ("sha256:" + c * 64 for c in "ab")
    for args, expected in [
        ([], "images = []"),
        (["-var=enabled=true", f"-var=image_digest={shared}"], shared),
        (["-var=enabled=true", f"-var=image_digest={shared}", f"-var=github_jit_image_digest={override}"], override),
    ]:
        result = subprocess.run(
            ["terraform", "plan", "-input=false", "-no-color", *args],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        assert expected in result.stdout
