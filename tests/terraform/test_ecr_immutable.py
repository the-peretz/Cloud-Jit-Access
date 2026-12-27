"""ECR holds the only artifact a release is. It must be immutable.

A MUTABLE tag resolves to whatever manifest the registry last cached, so
"the image :latest points at" is not a fact about any commit. Every rollback
path in this design assumes an image is content-addressed.
"""

import re

from tests.terraform._hcl import no_comments, tf_text


def test_the_repository_is_immutable():
    text = no_comments(tf_text("ecr.tf"))

    assert re.search(r'image_tag_mutability\s*=\s*"IMMUTABLE"', text)


def test_the_lifecycle_rule_keeps_twenty_sha_tagged_images():
    """Spec 4.2. Twenty at 283 MB is about $0.20/month and covers far more
    than the three-version retention window rollback needs.

    Whitespace-tolerant (R2): `terraform fmt` aligns `=` signs within a
    contiguous assignment group, so the exact column of each `=` shifts
    whenever a neighbouring key's length changes. A literal substring match
    on a specific alignment is a formatting artifact waiting to be "fixed"
    by the next fmt-aware edit -- match the assignment, not its column.
    """
    text = no_comments(tf_text("ecr.tf"))

    assert re.search(r'tagPrefixList\s*=\s*\["sha-"\]', text)
    assert re.search(r'tagStatus\s*=\s*"tagged"', text)
    assert re.search(r'countType\s*=\s*"imageCountMoreThan"', text)
    assert re.search(r"countNumber\s*=\s*20\b", text)


def _rule_priority_before(text: str, marker_pattern: str) -> int:
    """The `rulePriority` value of the rule block CONTAINING the first match
    of `marker_pattern` (a regex, so callers stay whitespace-tolerant).

    Walks backward from the match to the nearest preceding `rulePriority =
    N`, i.e. the one belonging to the same `{ ... }` rule object rather than
    a neighbouring one -- the two rules in this policy are siblings in a
    JSON-in-HCL list, not separate top-level blocks, so `_hcl.block()` (which
    is scoped to `resource "..." "..."` bodies) does not apply here.
    """
    m = re.search(marker_pattern, text)
    assert m, f"no match for {marker_pattern!r}"
    prior = text[: m.start()]
    matches = list(re.finditer(r"rulePriority\s*=\s*(\d+)", prior))
    assert matches, f"no rulePriority found before {marker_pattern!r}"
    return int(matches[-1].group(1))


def test_the_any_tag_rule_has_lower_precedence_than_the_sha_rule():
    """ECR evaluates lifecycle rules in ascending `rulePriority` order, and
    rejects a policy where a `tagStatus = "any"` rule has a rulePriority
    that is not strictly greater than every more specific rule's. A lower
    (or equal) number here would make the catch-all rule fire before -- or
    tie with -- the sha-tagged rule and get the policy rejected at apply
    time, or worse, silently reorder the intended precedence."""
    text = no_comments(tf_text("ecr.tf"))

    sha_priority = _rule_priority_before(text, r'tagStatus\s*=\s*"tagged"')
    any_priority = _rule_priority_before(text, r'tagStatus\s*=\s*"any"')

    assert any_priority > sha_priority


def test_scan_on_push_is_still_enabled():
    assert re.search(r"scan_on_push\s*=\s*true", no_comments(tf_text("ecr.tf")))
