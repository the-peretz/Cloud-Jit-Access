"""Phase 3, function 2 of 6. The dark-default gate is the subtle part: the
alias suffix must live INSIDE the flag_provider_grant_via_worker true branch, or the
false branch's "" becomes ":live", which is truthy, and the seam arms itself.

Uses tests/terraform/_hcl.py's `block`/`function_block` helpers rather than a
second hand-rolled brace counter, matching test_agent_vend_release.py's own
stated rule.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, function_block, no_comments, tf_text

GW_WITH_COMMENTS = tf_text("grant_worker.tf")
GW = no_comments(GW_WITH_COMMENTS)
LAMBDA = no_comments(tf_text("lambda.tf"))
API_V1 = no_comments(tf_text("api_v1.tf"))
GROUPS = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")


def test_grant_worker_image_comes_from_the_digest_variable():
    fn = function_block(GW_WITH_COMMENTS, "grant_worker")
    assert "var.image_digest" in fn
    assert ":latest" not in fn, "a tag can resolve to a stale cached manifest"


def test_grant_worker_no_longer_ignores_image_uri():
    fn = function_block(GW_WITH_COMMENTS, "grant_worker")
    assert "ignore_changes" not in fn, (
        "terraform is now the sole owner of the image; ignoring the attribute "
        "means the declared digest was never actually applied"
    )


def test_grant_worker_publishes_versions():
    fn = function_block(GW_WITH_COMMENTS, "grant_worker")
    assert re.search(r"publish\s*=\s*true", fn)


def test_grant_worker_live_alias_is_owned_by_codedeploy():
    alias = block(GW, "aws_lambda_alias", "grant_worker_live")
    assert re.search(r'name\s*=\s*"live"', alias)
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", alias), (
        "CodeDeploy owns both the version and the weights; terraform must "
        "ignore both or an apply mid-canary would clear the weights"
    )


def _grant_worker_function_name_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if "GRANT_WORKER_FUNCTION_NAME" in line and "=" in line]


def test_the_dark_default_stays_empty_not_colon_live():
    """THE regression this test exists for: `... : ""` must not become
    `... : ":live"` on either caller (lambda.tf's main block, api_v1.tf's api
    block)."""
    lines = _grant_worker_function_name_lines(LAMBDA) + _grant_worker_function_name_lines(API_V1)
    assert lines, "GRANT_WORKER_FUNCTION_NAME must still be assigned on both main and api"
    for line in lines:
        assert "flag_provider_grant_via_worker ?" in line
        false_branch = line.rsplit(":", 1)[-1].strip()
        assert false_branch == '""', (
            f"the dark branch is {false_branch!r} in {line!r}; anything but an empty string arms "
            "the seam, because grant_worker_enabled() only checks truthiness"
        )


def test_the_armed_branch_names_the_alias():
    lines = _grant_worker_function_name_lines(LAMBDA) + _grant_worker_function_name_lines(API_V1)
    assert lines
    for line in lines:
        assert "aws_lambda_alias.grant_worker_live" in line and ':live"' in line


def test_grant_worker_has_a_deployment_group_entry():
    assert '"cloud-access-bot-grant-worker"' in GROUPS
    entry = re.search(r'"cloud-access-bot-grant-worker"\s*=\s*\{[^}]*\}', GROUPS, re.S)
    assert entry, "no local.release_functions entry"
    assert re.search(r"canary\s*=\s*false", entry.group(0)), (
        "a private worker's caller is already inside a request; all-at-once, no canary window"
    )


def test_grant_worker_log_group_is_terraform_managed():
    """P3-R17: log_group must resolve to a declared aws_cloudwatch_log_group,
    not a hand-typed literal (Task 5 fix round 1, review finding I1)."""
    entry = re.search(r'"cloud-access-bot-grant-worker"\s*=\s*\{([^}]*)\}', GROUPS, re.S)
    assert entry, "no local.release_functions entry"
    assert "aws_cloudwatch_log_group.grant_worker.name" in entry.group(1)
