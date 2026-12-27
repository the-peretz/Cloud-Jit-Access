"""Phase 3, function 6 of 6, and the one Troubleshooting.md warns about.

The alias `main_live` has Provisioned Concurrency pinned to it. An alias move
on a PC-carrying alias either raises InvalidParameterValueException or leaves
AdditionalVersionWeights routing 100% to the OLD version while reporting
success. This module pins the arrangement that makes terraform never perform
such a move: it publishes, it does not touch the alias, and PC lives on the
version.

Uses tests/terraform/_hcl.py's shared helpers, matching test_agent_vend_
release.py / test_grant_worker_release.py / test_revoke_release.py /
test_api_release.py / test_boundary_release.py's own stated house rule (no
second hand-rolled comment-stripper/brace-counter -- Task 8 review M1).

COMMIT PARTITION (P3-R21/P3-R22, Task 8 review C1 / Task 9 review's
verification of the same boundary): this module's tests referencing
`main_version` (a resource that does not exist until Commit B) live in
Commit B alongside the HCL they pin. Commit A ships only the tests that are
true at Commit A alone.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, function_block, no_comments, tf_text
from tests.terraform.test_codedeploy_groups import _release_functions_map_body, _top_level_entries

LAMBDA_WITH_COMMENTS = tf_text("lambda.tf")
LAMBDA = no_comments(LAMBDA_WITH_COMMENTS)


def test_main_image_from_digest_and_publishes():
    fn = function_block(LAMBDA_WITH_COMMENTS, "main")
    assert "var.image_digest" in fn
    assert ":latest" not in fn
    assert re.search(r"publish\s*=\s*true", fn)


def test_main_no_longer_ignores_image_uri():
    """image_uri is no longer ignored (terraform owns it via publish=true).
    Unlike api/slack_boundary, main's lifecycle block never carried a
    tags/tags_all exception -- so at Commit A the whole ignore_changes
    attribute is gone, replaced by the precondition guard alone."""
    fn = function_block(LAMBDA_WITH_COMMENTS, "main")
    assert "ignore_changes" not in fn
    assert "precondition" in fn


def test_main_alias_still_ignores_function_version_and_routing():
    """THE guard. Terraform must never propose moving this alias."""
    alias = block(LAMBDA, "aws_lambda_alias", "main_live")
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", alias), (
        "an alias move on a PC-carrying alias is Troubleshooting.md 2026-08-09; "
        "CodeDeploy owns the version and the weights"
    )


def test_the_alias_pc_config_is_gone():
    """The alias-qualified aws_lambda_provisioned_concurrency_config.main is
    deleted in Commit A. Matched on the exact declaration (trailing brace),
    not a bare substring, so this does not accidentally match
    `main_version`'s declaration once Commit B adds it."""
    assert 'resource "aws_lambda_provisioned_concurrency_config" "main" {' not in LAMBDA_WITH_COMMENTS


def test_reserved_concurrency_still_exceeds_provisioned():
    fn = function_block(LAMBDA_WITH_COMMENTS, "main")
    m = re.search(r"reserved_concurrent_executions\s*=\s*(\d+)", fn)
    assert m and int(m.group(1)) >= 2, "PC is allocated OUT OF the reservation"


def test_main_pc_is_on_the_version_with_skip_destroy():
    """Commit B. qualifier = the published version, not the alias;
    skip_destroy so terraform never removes warm capacity from a version
    that may still be serving; provisioned_concurrent_executions = 2, the
    same headroom the deleted alias config carried."""
    pc = block(LAMBDA, "aws_lambda_provisioned_concurrency_config", "main_version")
    assert "aws_lambda_function.main.version" in pc
    assert "aws_lambda_alias" not in pc
    assert re.search(r"skip_destroy\s*=\s*true", pc), (
        "without it terraform deletes the OLD version's PC before CodeDeploy "
        "has shifted traffic off it -- the serving version goes cold"
    )
    assert "provisioned_concurrent_executions = var.main_provisioned_concurrency" in pc


def test_no_pc_config_in_the_whole_stack_qualifies_an_alias():
    """Spec 4.5 contract test, finally true stack-wide -- this is the last
    of the six shared-image functions to move PC off an alias. Bounded to
    THIS FILE's config resources rather than the whole tree: the
    stack-wide version of this contract lives in
    tests/terraform/test_release_contracts.py's
    test_no_provisioned_concurrency_config_targets_an_alias, un-xfailed in
    Commit A of this task."""
    pc = block(LAMBDA, "aws_lambda_provisioned_concurrency_config", "main_version")
    assert "aws_lambda_alias" not in pc


def test_main_has_a_deployment_group_entry():
    body = _release_functions_map_body()
    entries = dict(_top_level_entries(body))
    assert '(var.main_lambda_function_name)' in entries


MEASURED_DURATION_THRESHOLDS = {
    '"cloud-access-bot-slack-boundary"': 12000,
    '(var.main_lambda_function_name)': 6000,
    '"cloud-access-bot-api"': 5000,
}


def test_main_is_a_canary_with_a_duration_alarm_and_the_override_threshold():
    """Bounded by the shared brace-depth-aware map-entry walker (M1, Task 8
    review), not a `[^}]*` regex. P3-R25: main overrides
    duration_threshold_ms; P3-R36 raised that override to the measured 6000.
    CORRECTED (Task 10 fix round 1, review I1): main does NOT wrap
    api -- the boundary invokes main synchronously on the ack path
    (MAIN_LAMBDA_ALIAS_ARN), and main separately calls back into the
    boundary as a gateway for every Slack Web API call it makes
    (SLACK_GATEWAY_FUNCTION_NAME). See local.release_functions' own comment
    for the full call-graph rationale."""
    entries = dict(_top_level_entries(_release_functions_map_body()))
    body = entries.get('(var.main_lambda_function_name)')
    assert body, "no local.release_functions entry for main"
    assert re.search(r"canary\s*=\s*true", body)
    assert re.search(r"alarm_duration\s*=\s*true", body)
    assert re.search(r"duration_threshold_ms\s*=\s*6000", body)


def test_every_duration_alarm_carries_its_measured_threshold():
    """P3-R36. A duration alarm below its function's own tail is not a
    safety net -- it is a canary that fails itself. Every alarm_duration=true
    entry must therefore carry an EXPLICIT measured override; none may fall
    back to the shared 2500 default, which is below all three measured
    tails."""
    entries = dict(_top_level_entries(_release_functions_map_body()))
    for key, expected in MEASURED_DURATION_THRESHOLDS.items():
        body = entries.get(key)
        assert body, f"no local.release_functions entry for {key}"
        assert re.search(r"alarm_duration\s*=\s*true", body), (
            f"{key} is pinned to a measured duration threshold but no longer has a duration alarm"
        )
        assert re.search(rf"duration_threshold_ms\s*=\s*{expected}\b", body), (
            f"{key} must carry the measured duration_threshold_ms = {expected} (P3-R36); "
            "the pre-Gate-0 guesses (2800 / the shared 2500 default) are below its live tail "
            "and would fail the canary at the first alarm poll"
        )


def test_release_duration_alarm_consumes_the_optional_threshold():
    """The alarm resource must read each entry's override rather than a bare
    2500 literal, or main's/slack_boundary's overrides above are dead
    configuration. `try(each.value.duration_threshold_ms, 2500)` is the one
    accepted form; a `lookup(...)` equivalent would also satisfy the
    substring below since both compile to the same fallback semantics, but
    this repo's convention (api_version/agent_vend precedents) uses `try`."""
    groups = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")
    alarm = block(groups, "aws_cloudwatch_metric_alarm", "release_duration")
    assert re.search(r"try\(\s*each\.value\.duration_threshold_ms\s*,\s*2500\s*\)", alarm), (
        "release_duration must read each entry's optional duration_threshold_ms, "
        "defaulting to 2500, not a bare shared literal"
    )
    assert "threshold" in alarm
    threshold_line = [line for line in alarm.splitlines() if re.search(r"^\s*threshold\s*=", line)]
    assert threshold_line, "no threshold assignment found in release_duration"
    assert "duration_threshold_ms" in threshold_line[0]
