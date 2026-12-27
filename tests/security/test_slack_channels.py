"""Task 4 fix round 1, item 5: ``valid_approval_channel`` is the one place a
configured approval-channel value becomes trusted enough to render as a
``<#...>`` mention (``slack_rendering._CHANNEL_MENTION``). A value that fails
here must come back ``None`` -- never partially accepted, never raising --
so the caller (``display_context``) can treat "no channel configured" and
"a malformed channel id" identically as "render no mention".

The pin that this module's pattern stays byte-for-byte equal to
``submission_delivery.SLACK_APPROVAL_CHANNEL_ID_PATTERN`` is Task 18d's, not
this file's -- see ``src/security/slack_channels.py``'s own docstring.
"""

from __future__ import annotations

import ast
from pathlib import Path

from src.security.slack_channels import valid_approval_channel

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_DIR = REPO_ROOT / "src" / "security"


def test_a_well_formed_channel_id_passes_through_unchanged():
    assert valid_approval_channel("C0123ABCDE") == "C0123ABCDE"


def test_a_group_dm_prefix_is_also_accepted():
    """The copied pattern accepts both ``C`` (public/private channel) and
    ``G`` (a legacy group) prefixes, matching ``submission_delivery``'s own
    pattern."""
    assert valid_approval_channel("G0123ABCDE") == "G0123ABCDE"


def test_a_value_carrying_hostile_slack_markup_is_rejected():
    """The exact concern this function exists for: a config value is
    operator-controlled, not attacker-controlled, but a malformed or hostile
    string must still never reach ``_CHANNEL_MENTION`` unvalidated."""
    assert valid_approval_channel("C123>|<!channel") is None


def test_a_non_string_value_is_rejected():
    assert valid_approval_channel(12345) is None
    assert valid_approval_channel(None) is None
    assert valid_approval_channel(object()) is None


def test_a_lowercase_channel_id_is_rejected():
    """Slack channel ids are uppercase by construction; a lowercase string is
    not a channel id this system has ever issued, so it is treated the same
    as any other malformed value rather than case-folded into acceptance."""
    assert valid_approval_channel("c0123abcde") is None


def test_an_empty_string_is_rejected():
    assert valid_approval_channel("") is None


def test_surrounding_whitespace_is_stripped_before_validation():
    assert valid_approval_channel("  C0123ABCDE  ") == "C0123ABCDE"


def test_the_copied_pattern_is_byte_identical_to_submission_deliverys():
    """Task 18d's pin: the two patterns must never drift apart silently.

    ``slack_channels.py`` copies ``SLACK_APPROVAL_CHANNEL_ID_PATTERN`` BY
    VALUE rather than importing it, specifically so the trusted boundary
    never drags in ``submission_delivery``'s whole closure. Copying by value
    only stays safe as long as the copy is verified to still match the
    original -- an edit to one pattern with the other left behind would pass
    every test in this file (which only exercises this module's own copy)
    while silently accepting or rejecting different channel ids than the
    general submission path does.
    """
    from src.security import slack_channels
    from src.services import submission_delivery

    assert (
        slack_channels.SLACK_APPROVAL_CHANNEL_ID_PATTERN.pattern
        == submission_delivery.SLACK_APPROVAL_CHANNEL_ID_PATTERN.pattern
    )


def test_no_module_under_src_security_imports_submission_delivery():
    """THE CUT EDGE, ASSERTED. ``slack_channels.py``'s whole reason to exist
    is that the trusted boundary must never import
    ``src.services.submission_delivery`` -- that module reaches deep into the
    general submission-delivery machinery the boundary is deliberately kept
    away from.

    THIS PIN IS DELIBERATELY NARROWER than design section 4.5's prose reading
    might suggest: the boundary's own import closure already reaches
    ``submission_delivery`` today, through a FUNCTION-LOCAL import inside
    ``src/handlers/github_jit.py`` (``_resolve_requester_email``, used by the
    general Slack re-request flow, not the boundary's own modules). This plan
    adds no new edge into that closure and does not attempt to remove the
    existing one -- it only asserts that no module living UNDER
    ``src/security/`` itself imports ``submission_delivery``, at module level
    or inside a function body, so the boundary's own code never re-introduces
    the edge ``slack_channels.py`` was written to avoid.
    """
    offenders: list[str] = []
    for path in sorted(SECURITY_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "src.services.submission_delivery":
                offenders.append(str(path.relative_to(REPO_ROOT)))
            elif isinstance(node, ast.ImportFrom) and node.module == "src.services":
                # ``from src.services import submission_delivery`` -- the module
                # itself is the imported NAME here, not the ``ImportFrom.module``,
                # so the check above alone would miss this exact spelling.
                if any(alias.name == "submission_delivery" for alias in node.names):
                    offenders.append(str(path.relative_to(REPO_ROOT)))
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("src.services.submission_delivery"):
                        offenders.append(str(path.relative_to(REPO_ROOT)))

    assert not offenders, (
        f"these modules under src/security/ import submission_delivery, dragging its whole "
        f"closure onto the trusted boundary: {offenders}"
    )
