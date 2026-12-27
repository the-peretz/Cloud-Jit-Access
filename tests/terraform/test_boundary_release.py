"""Phase 3, function 5 of 6. The boundary is the Consequence B function: on
2026-09-10 it received /oauth/* routes while running an image whose code had
no such handler. The readiness hook is the structural answer; this module
pins the terraform half.

Uses tests/terraform/_hcl.py's shared helpers, matching test_agent_vend_
release.py / test_grant_worker_release.py / test_revoke_release.py /
test_api_release.py's own stated house rule (no second hand-rolled
comment-stripper/brace-counter -- see Task 8 review M1).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, function_block, no_comments, tf_text
from tests.terraform.test_codedeploy_groups import _release_functions_map_body, _top_level_entries

TA_WITH_COMMENTS = tf_text("trusted_authority.tf")
TA = no_comments(TA_WITH_COMMENTS)
APIGW = no_comments(tf_text("api_gateway.tf"))
APIV1 = no_comments(tf_text("api_v1.tf"))


def test_boundary_image_from_digest_and_publishes():
    fn = function_block(TA_WITH_COMMENTS, "slack_boundary")
    assert "var.image_digest" in fn
    assert ":latest" not in fn
    # image_uri is no longer ignored (terraform owns it via publish=true);
    # tags/tags_all may still be, for the unrelated out-of-band-tags reason.
    m = re.search(r"ignore_changes\s*=\s*\[([^\]]*)\]", fn)
    if m:
        ignored = [item.strip() for item in m.group(1).split(",")]
        assert "image_uri" not in ignored
    assert re.search(r"publish\s*=\s*true", fn), "without publish=true CodeDeploy has no version to shift onto"


def test_boundary_alias_no_longer_pins_version_one():
    alias = block(TA, "aws_lambda_alias", "slack_boundary_live")
    assert 'function_version = "1"' not in alias, (
        "Plan 1 pinned it at the imported value; now it follows the published "
        "version at creation time and CodeDeploy owns it thereafter"
    )
    assert "aws_lambda_function.slack_boundary.version" in alias
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", alias)


def test_boundary_pc_is_on_the_version():
    pc = block(TA, "aws_lambda_provisioned_concurrency_config", "slack_boundary_version")
    assert "aws_lambda_function.slack_boundary.version" in pc
    assert re.search(r"skip_destroy\s*=\s*true", pc), (
        "without it terraform deletes the OLD version's PC before CodeDeploy "
        "has shifted traffic off it -- the serving version goes cold"
    )
    assert re.search(r"provisioned_concurrent_executions\s*=\s*5", pc), (
        "5, not 2 (2026-09-23): ingress and egress share this pool and can nest "
        "synchronously; observed peak concurrency was 7 with 75 spillover "
        "invocations/day at PC=2 (24h, 2026-09-23) -- 5 is a starting point to "
        "be validated by post-deploy spillover metrics, not demonstrated capacity"
    )


def test_no_pc_config_anywhere_qualifies_an_alias():
    """Spec 4.5 contract test, now true for slack_boundary. Still xfail for
    main until Task 10 -- this asserts only the boundary one."""
    pc = block(TA, "aws_lambda_provisioned_concurrency_config", "slack_boundary_version")
    assert "aws_lambda_alias" not in pc


def test_the_alias_pc_config_is_gone():
    assert 'resource "aws_lambda_provisioned_concurrency_config" "slack_boundary_live"' not in TA_WITH_COMMENTS


def test_both_gateways_still_target_the_alias():
    """Plan 1 established this. A regression here is the 2026-09-10 latency
    outage: the boundary is the one cold hop on the Slack trigger_id path."""
    rest = block(APIGW, "aws_api_gateway_integration", "lambda")
    assert "aws_lambda_alias.slack_boundary_live.invoke_arn" in rest
    # HTTP API v2's integration_uri takes the bare alias ARN, not the
    # apigateway-path invoke form -- only the REST integration above uses
    # `.invoke_arn` (see api_v1.tf's comment on this exact point).
    http = block(APIV1, "aws_apigatewayv2_integration", "api_v1")
    assert "aws_lambda_alias.slack_boundary_live.arn" in http


def test_boundary_is_a_canary_with_a_duration_alarm():
    """Bounded by the shared brace-depth-aware map-entry walker rather than a
    `[^}]*` regex, which stops at the FIRST `}` (M1, Task 8 review)."""
    entries = dict(_top_level_entries(_release_functions_map_body()))
    body = entries.get('"cloud-access-bot-slack-boundary"')
    assert body, "no local.release_functions entry for slack-boundary"
    assert re.search(r"canary\s*=\s*true", body)
    assert re.search(r"alarm_duration\s*=\s*true", body)
