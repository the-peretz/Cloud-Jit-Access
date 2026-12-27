"""Phase 3, function 1 of 6. agent-vend gains a `live` alias CodeDeploy owns,
its image comes from var.image_digest, and it publishes versions.

Uses tests/terraform/_hcl.py's `block`/`function_block` helpers rather than a
second hand-rolled brace counter, per test_release_contracts.py's own stated
rule (a second counter would silently diverge from the shared one the first
time a heredoc or a stray brace-in-a-string appeared in a new resource).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, function_block, no_comments, tf_text

VEND_WITH_COMMENTS = tf_text("agent_vending.tf")
VEND = no_comments(VEND_WITH_COMMENTS)
GROUPS = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")


def test_agent_vend_image_comes_from_the_digest_variable():
    fn = function_block(VEND_WITH_COMMENTS, "agent_vend")
    assert "var.image_digest" in fn
    assert ":latest" not in fn, "a tag can resolve to a stale cached manifest"


def test_agent_vend_no_longer_ignores_image_uri():
    fn = function_block(VEND_WITH_COMMENTS, "agent_vend")
    assert "ignore_changes" not in fn, (
        "terraform is now the sole owner of the image; ignoring the attribute "
        "means the declared digest was never actually applied"
    )


def test_agent_vend_publishes_versions():
    fn = function_block(VEND_WITH_COMMENTS, "agent_vend")
    assert re.search(r"publish\s*=\s*true", fn)


def test_agent_vend_refuses_a_null_digest_at_plan_time():
    """agent_vend has no out-of-band image path left (unlike the five
    functions still on `:latest`, whose null default is masked by their own
    `ignore_changes`), so a null var.image_digest must fail loudly rather
    than publish a version with an invalid `<repo>@` image_uri."""
    fn = function_block(VEND_WITH_COMMENTS, "agent_vend")
    precondition = re.search(r"precondition\s*\{([^{}]*)\}", fn, re.S)
    assert precondition, "agent_vend must fail loudly on a null image_digest, not silently publish a broken image"
    assert "var.image_digest" in precondition.group(1)
    assert "!= null" in precondition.group(1)


def test_agent_vend_live_alias_is_owned_by_codedeploy():
    alias = block(VEND, "aws_lambda_alias", "agent_vend_live")
    assert re.search(r'name\s*=\s*"live"', alias)
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", alias), (
        "CodeDeploy owns both the version and the weights; terraform must "
        "ignore both or an apply mid-canary would clear the weights"
    )


def test_agent_vend_has_a_deployment_group_entry():
    assert '"cloud-access-bot-agent-vend"' in GROUPS
    entry = re.search(r'"cloud-access-bot-agent-vend"\s*=\s*\{[^}]*\}', GROUPS, re.S)
    assert entry, "no local.release_functions entry"
    assert re.search(r"canary\s*=\s*false", entry.group(0)), (
        "a private worker's caller is a retrying process, not a person on a 3-second Slack budget: all-at-once"
    )
