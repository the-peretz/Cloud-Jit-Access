"""Spec 4.2: ONE digest variable governs every shared-image Lambda.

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


def test_old_jit_digest_variable_is_gone():
    assert 'variable "github_jit_image_digest"' not in ALL_TF
    assert "var.github_jit_image_digest" not in ALL_TF


def test_the_shared_local_is_gone_and_jit_functions_reference_var_image_digest_directly():
    """The old `local.github_jit_image` indirection is deleted (controller
    ruling): with `image_digest` defaulting to null, an unconditional local
    interpolating it would error at plan time even when count-gated to zero,
    because a `locals` block is evaluated regardless of downstream `count`.
    Each JIT function's `image_uri` therefore references `var.image_digest`
    directly rather than through a shared local."""
    assert "local.github_jit_image" not in ALL_TF
    assert "github_jit_image = (" not in GITHUB_JIT

    assert len(GITHUB_FUNCTION_IMAGE_URI_LINES) == 8, GITHUB_FUNCTION_IMAGE_URI_LINES
    for line in GITHUB_FUNCTION_IMAGE_URI_LINES:
        assert "@${var.image_digest}" in line, line
        assert ":latest" not in line, line


def test_plan_policy_pinned_references_drops_the_dead_local():
    from scripts.plan_policy import PINNED_IMAGE_REFERENCES

    assert "local.github_jit_image" not in PINNED_IMAGE_REFERENCES
    assert "var.image_digest" in PINNED_IMAGE_REFERENCES
