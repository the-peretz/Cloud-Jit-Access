"""Phase 3, function 4 of 6, and the first with Provisioned Concurrency.

The load-bearing assertion is test_no_pc_config_anywhere_qualifies_an_alias:
AWS refuses weighted routing on a PC-carrying alias, so PC on the alias means
CodeDeploy cannot canary -- and the failure appears at deployment time, not
apply time.
Sequence B, the scheduled cold window, is the only legal cutover path -- PC
cannot be added to the version while the alias still carries it, so the
alias's config must be deleted before the version's is created.

Uses tests/terraform/_hcl.py's shared helpers, matching test_agent_vend_
release.py / test_grant_worker_release.py / test_revoke_release.py's own
stated house rule (no second hand-rolled comment-stripper/brace-counter).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, function_block, no_comments, tf_text
from tests.terraform.test_codedeploy_groups import _release_functions_map_body, _top_level_entries

API_V1_WITH_COMMENTS = tf_text("api_v1.tf")
API_V1 = no_comments(API_V1_WITH_COMMENTS)


def test_api_image_from_digest_and_publishes():
    fn = function_block(API_V1_WITH_COMMENTS, "api")
    assert "var.image_digest" in fn
    assert ":latest" not in fn
    assert "ignore_changes" not in fn
    assert re.search(r"publish\s*=\s*true", fn)


def test_api_alias_ignores_routing_config_too():
    alias = block(API_V1, "aws_lambda_alias", "api_live")
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version\s*,\s*routing_config\s*\]", alias), (
        "CodeDeploy writes weights during a canary; an apply mid-shift would "
        "clear them and complete the shift instantly"
    )


def test_api_pc_is_on_the_version_with_skip_destroy():
    pc = block(API_V1, "aws_lambda_provisioned_concurrency_config", "api_version")
    assert "aws_lambda_function.api.version" in pc
    assert re.search(r"skip_destroy\s*=\s*true", pc), (
        "without it terraform deletes the OLD version's PC before CodeDeploy "
        "has shifted traffic off it -- the serving version goes cold"
    )
    assert "provisioned_concurrent_executions = var.api_provisioned_concurrency" in pc


def test_the_alias_pc_config_is_gone():
    assert 'resource "aws_lambda_provisioned_concurrency_config" "api"' not in API_V1_WITH_COMMENTS


def test_no_pc_config_anywhere_qualifies_an_alias():
    """Spec 4.5 contract test, now true for api. Still xfail for boundary/main
    until Tasks 9 and 10 -- this asserts only the api one."""
    pc = block(API_V1, "aws_lambda_provisioned_concurrency_config", "api_version")
    assert "aws_lambda_alias" not in pc


def test_api_is_a_canary_with_a_duration_alarm():
    """Spike answer (a) ACCEPTED -- api keeps the canary deployment config.

    Bounded by the shared brace-depth-aware map-entry walker
    (tests/terraform/test_codedeploy_groups.py's `_top_level_entries`)
    rather than a `[^}]*` regex, which stops at the FIRST `}` and would
    silently truncate the body (M1, Task 8 review) if a future entry ever
    nests a block."""
    entries = dict(_top_level_entries(_release_functions_map_body()))
    body = entries.get('"cloud-access-bot-api"')
    assert body, "no local.release_functions entry for api"
    assert re.search(r"canary\s*=\s*true", body)
    assert re.search(r"alarm_duration\s*=\s*true", body)


def test_api_self_invoke_qualifier_is_live_not_latest():
    """Task 7 carry (P3-R21 ruling); rationale corrected per the Task 8
    review's C2. api's `live` alias (aws_lambda_alias.api_live) is NOT new
    to this task -- it has existed since 4eb16d1/d146181, live in
    production since 4f05f59 (MEMORY.md, 2026-08-17 stress test).

    SELF_INVOKE_QUALIFIER governs three enqueues from this Lambda
    (scim_deprovision cross-invoke to revoke, and two self-invokes:
    grant_reconciliation and submission_delivery). It was pinned to
    "$LATEST" because ONE of those three targets -- revoke, the
    scim_deprovision cross-invoke target -- had no alias of its own until
    Task 7. Task 7 gave revoke a `live` alias but deliberately deferred
    flipping this variable, since doing so also changes the qualifier on
    the other two (self-invoke) targets, an unverified runtime behavior
    change out of that task's scope (see Task 7's review, §5/M2).

    Task 8 completes that deferred flip. Now that api's own Provisioned
    Concurrency lives on the VERSION CodeDeploy shifts rather than the
    alias, a self-invoke or cross-invoke left at $LATEST would be a
    PERMANENT rollback gap -- it runs whatever version was last published,
    bypassing both the alias and any CodeDeploy rollback indefinitely, not
    just during a deploy window. Same failure class Task 7's review (I0)
    identified for revoke's own cross-invoke."""
    fn = function_block(API_V1_WITH_COMMENTS, "api")
    match = re.search(r'SELF_INVOKE_QUALIFIER\s*=\s*"([^"]*)"', fn)
    assert match, "SELF_INVOKE_QUALIFIER is not set on api"
    assert match.group(1) == "live"
