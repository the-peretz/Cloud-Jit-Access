"""Phase 1 of the release-engineering design: the 2026-09-10 recovery created
the slack-boundary `live` alias, its PC, two alias invoke permissions and an
api resource-policy statement BY HAND, and repointed both API Gateway
integrations at the alias. This module pins that HCL now describes them, so
`terraform apply` from master cannot undo the recovery.

Plan 3 Task 9 moved the PC config off this alias and onto the published
version (see tests/terraform/test_boundary_release.py) -- the alias-PC test
that lived here (test_boundary_pc_is_on_the_live_alias_for_now) is deleted
for that reason. The other four tests below are unaffected: the alias, its
two permissions, and both integrations targeting it are all still exactly
right, and remain the guard against a Plan 1 regression.

Rules (see test_github_jit_deploy.py): comments stripped first, every search
bounded to its resource block.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import all_tf_text as _all_tf_text
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments as _no_comments

TF = Path(__file__).resolve().parents[2] / "infrastructure" / "terraform"

TA = _no_comments((TF / "trusted_authority.tf").read_text())
APIGW = _no_comments((TF / "api_gateway.tf").read_text())
APIV1 = _no_comments((TF / "api_v1.tf").read_text())


def test_boundary_live_alias_declared_and_never_moved_by_terraform():
    block = _block(TA, "aws_lambda_alias", "slack_boundary_live")
    assert 'name             = "live"' in block or 'name = "live"' in block
    assert "aws_lambda_function.slack_boundary.function_name" in block
    assert re.search(r"ignore_changes\s*=\s*\[\s*function_version", block), (
        "CodeDeploy will own the version; terraform must ignore it"
    )


def test_boundary_alias_permissions_match_live_statements():
    rest = _block(TA, "aws_lambda_permission", "slack_boundary_live_rest")
    assert 'statement_id  = "AllowSlackRestInvokeAlias"' in rest or 'statement_id = "AllowSlackRestInvokeAlias"' in rest
    assert "aws_lambda_alias.slack_boundary_live.name" in rest, "qualifier must be the alias"
    assert "aws_api_gateway_rest_api.main.execution_arn" in rest
    http = _block(TA, "aws_lambda_permission", "slack_boundary_live_http")
    assert "AllowHttpApiInvokeAlias" in http
    assert "aws_lambda_alias.slack_boundary_live.name" in http
    assert "aws_apigatewayv2_api.api_v1.execution_arn" in http


def test_api_recovery_oauth_statement_declared():
    block = _block(APIV1, "aws_lambda_permission", "api_recovery_oauth_invoke")
    assert "recovery-apigw-oauth-invoke" in block
    assert "aws_lambda_function.api.function_name" in block
    assert "qualifier" not in block, "the live statement is on the unqualified function"


def test_both_integrations_target_the_boundary_alias_not_the_function():
    rest = _block(APIGW, "aws_api_gateway_integration", "lambda")
    assert "aws_lambda_alias.slack_boundary_live.invoke_arn" in rest
    assert "aws_lambda_function.slack_boundary.invoke_arn" not in rest
    http = _block(APIV1, "aws_apigatewayv2_integration", "api_v1")
    assert "aws_lambda_alias.slack_boundary_live.arn" in http
    assert "aws_lambda_function.slack_boundary.invoke_arn" not in http


def test_slack_boundary_ignores_the_out_of_band_tags():
    """CreatedAt/CreatedBy were applied outside terraform (observed
    2026-09-10). Without this,
    every plan proposes stripping them, a change AWS never asked for and
    terraform cannot converge on its own (they get re-applied out of band)."""
    block = _block(TA, "aws_lambda_function", "slack_boundary")
    m = re.search(r"ignore_changes\s*=\s*\[([^\]]*)\]", block)
    assert m, "slack_boundary has no lifecycle.ignore_changes block"
    ignored = [item.strip() for item in m.group(1).split(",")]
    assert "tags" in ignored
    assert "tags_all" in ignored


# ---------------------------------------------------------------------------
# Task 25 (T25-R1, fix round 1 -- Opus review I1): the infrastructural
# guarantee `lambda_handler`'s comment (app_identity_boundary.py, just above
# the `action` dispatch) names -- that a public HTTP caller can never make
# this Lambda's event carry a top-level `action` key.
#
# FIX ROUND 1: round 0's version of these two tests filtered to a resource
# whose OWN BODY contained the literal substring "slack_boundary". That is
# bypassable three ways, all of which passed round 0's tests:
#   (a) a Function URL naming the boundary by its LITERAL function_name
#       string (`"${var.project_name}-slack-boundary"`, exactly the form
#       lambda.tf:44 already uses for a reference that must not force a
#       republish) plus `qualifier = "live"` -- no `slack_boundary`
#       substring anywhere in the resource's own body.
#   (b) the same Function URL, but reached through a `local` -- the
#       substring is one hop further removed still.
#   (c) a second, non-proxy (`type = "AWS"`) REST integration reached
#       through a local, carrying `request_templates` that render the
#       `action` key itself.
#
# THE FIX: stop trying to identify "the resource that targets the
# boundary" at all -- there are only ever two API Gateway integrations in
# this WHOLE configuration (confirmed below, non-vacuously), and BOTH
# already target the boundary. The pin is therefore module-wide and
# absolute, with no "targets the boundary" filter to bypass:
#   (i)   no `aws_lambda_function_url` resource exists ANYWHERE in the
#         configuration (a Function URL is itself an HTTP entrypoint with
#         no API Gateway proxy in front of it; if any existed at all, it
#         would need its own review regardless of what it claims to name);
#   (ii)  every `aws_api_gateway_integration`/`aws_apigatewayv2_integration`
#         resource in the ENTIRE configuration is `AWS_PROXY`, with a floor
#         proving at least the known REST + HTTP-v2 pair was actually found;
#   (iii) no `request_templates` key appears ANYWHERE in any .tf file --
#         full-text, not per-block -- since a VTL mapping template is the
#         one HCL construct that can turn request content into a new
#         top-level Lambda-event key (see `_is_http_shaped`'s docstring,
#         app_identity_boundary.py, for what this pin backs up and what it
#         cannot, on its own, ever see from inside the Lambda);
#   (iv)  every `aws_lambda_permission` whose body references
#         `slack_boundary` uses `principal = "apigateway.amazonaws.com"`.
#
#         FIX ROUND 2 (Opus re-review): round 1's version of (iv) filtered
#         permissions by the substring `"slack_boundary"` appearing
#         anywhere in the block's body -- THE SAME BYPASS AS (a)/(b)/(c)
#         ABOVE, applied to a different resource type. Proven bypassable
#         three ways, principal `lambda.amazonaws.com` in every case: P1
#         (a `local` pointing at the boundary), P2 (the literal
#         function-name string plus `qualifier = "live"`), P3 (the literal
#         function-name string with the ONLY `slack_boundary` mention in a
#         TRAILING COMMENT -- stripped by `no_comments` before this scanner
#         ever saw the block at all).
#
#         THE FIX: a prerequisite check, module-wide and absolute, exactly
#         like (i)-(iii) -- every `aws_lambda_permission` in the WHOLE
#         configuration must name its function with a DIRECT
#         `aws_lambda_function.<name>[...].function_name`/`.arn` reference
#         (never a `local`, a `var`, or a literal). Once that holds for
#         EVERY permission, the substring filter for (iv) itself becomes
#         sound: the boundary can no longer be named any way OTHER than
#         through that direct reference, so grepping for it is no longer
#         bypassable. Kept as two separate tests, in this order.
# ---------------------------------------------------------------------------

_ALL_TF = {name: _no_comments(text) for name, text in _all_tf_text().items()}
_ALL_TF_TEXT_CONCATENATED = "\n".join(_ALL_TF.values())

_FUNCTION_URL_PATTERN = re.compile(r'resource\s+"aws_lambda_function_url"\s+"([^"]+)"\s*\{')
_REST_INTEGRATION_PATTERN = re.compile(r'resource\s+"aws_api_gateway_integration"\s+"([^"]+)"\s*\{')
_HTTP_INTEGRATION_PATTERN = re.compile(r'resource\s+"aws_apigatewayv2_integration"\s+"([^"]+)"\s*\{')
_LAMBDA_PERMISSION_PATTERN = re.compile(r'resource\s+"aws_lambda_permission"\s+"([^"]+)"\s*\{')


def _all_blocks(pattern: re.Pattern, resource_type: str) -> list[tuple[str, str, str]]:
    """Every resource block of ``resource_type`` matching ``pattern``, across
    EVERY .tf file, unconditionally -- (filename, resource name,
    comment-free body) triples. No "targets the boundary" filter: that
    filter is exactly what fix round 1 removed."""
    found = []
    for filename, text in _ALL_TF.items():
        for match in pattern.finditer(text):
            name = match.group(1)
            body = _block(text, resource_type, name)
            found.append((filename, name, body))
    return found


def test_no_function_url_exists_anywhere_in_the_configuration():
    """(i). Module-wide, not "targeting the boundary" -- a Function URL
    reached through a local, or naming the boundary only by its literal
    function-name string, is caught the same way a direct reference would
    be, because this test no longer looks at what the resource claims to
    target at all."""
    hits = [f"{filename}:{name}" for filename, name, _ in _all_blocks(_FUNCTION_URL_PATTERN, "aws_lambda_function_url")]
    assert hits == [], f"a Function URL exists, defeating the AWS_PROXY-only guarantee: {hits}"


def test_every_api_gateway_integration_in_the_configuration_is_proxy():
    """(ii)+(iii). Every REST (`aws_api_gateway_integration`) or HTTP API v2
    (`aws_apigatewayv2_integration`) integration in the WHOLE configuration
    must be `AWS_PROXY`, and `request_templates` must not appear ANYWHERE
    in any .tf file (full-text, not per-block -- a non-proxy integration
    reached only through a `local` still carries its `request_templates`
    key literally in the file, even if this test's own block-scoped search
    for the INTEGRATION never resolves the local to a name it recognises).

    Non-vacuous: asserts at least 2 integrations are found (today's REST +
    HTTP-v2 pair), so a regex/scan bug that silently matched nothing could
    never make this pass by finding zero blocks to check.
    """
    rest_blocks = _all_blocks(_REST_INTEGRATION_PATTERN, "aws_api_gateway_integration")
    http_blocks = _all_blocks(_HTTP_INTEGRATION_PATTERN, "aws_apigatewayv2_integration")
    all_blocks = rest_blocks + http_blocks
    assert len(all_blocks) >= 2, f"expected at least the REST + HTTP-v2 integrations, found {all_blocks}"

    for filename, name, body in rest_blocks:
        assert re.search(r'type\s*=\s*"AWS_PROXY"', body), f"{filename}:{name} is not an AWS_PROXY REST integration"

    for filename, name, body in http_blocks:
        assert re.search(r'integration_type\s*=\s*"AWS_PROXY"', body), (
            f"{filename}:{name} is not an AWS_PROXY HTTP API integration"
        )

    assert "request_templates" not in _ALL_TF_TEXT_CONCATENATED, (
        "a request_templates/VTL mapping exists somewhere in the configuration -- "
        "this is the one construct that can render an entire Lambda event, "
        "including omitting every key _is_http_shaped checks for"
    )


#: Fix round 2 (Opus re-review, I1-iv repeat): a DIRECT reference only --
#: `aws_lambda_function.<name>.function_name` or `.arn`, with an optional
#: `[<index>]` (count-gated functions elsewhere in this configuration, e.g.
#: `aws_lambda_function.github_authority[0]`, are a real, existing pattern;
#: a future permission on one of those must not be exempted from this pin).
#: Anchored start-to-end of the (comment-stripped) line: a trailing
#: interpolation (`"${aws_lambda_function.x.function_name}"`), a suffix
#: concatenation (`aws_lambda_function.x.function_name}:live`), a `local.`,
#: a `var.`, or a bare string literal all fail this pattern, which is
#: exactly the point -- see P1/P2/P3 below.
_DIRECT_FUNCTION_REF = re.compile(
    r"^\s*function_name\s*=\s*aws_lambda_function\.[A-Za-z_][A-Za-z0-9_]*(\[[^\]]+\])?\.(function_name|arn)\s*$",
    re.MULTILINE,
)


def test_every_lambda_permission_names_its_function_by_a_direct_reference():
    """(iv), part 1 (fix round 2). Every `aws_lambda_permission` in the
    ENTIRE configuration must name its target with a DIRECT
    `aws_lambda_function.<name>[...].function_name`/`.arn` reference --
    never a `local`, a `var`, a literal string, or an interpolated one.

    THIS RUNS BEFORE THE PRINCIPAL CHECK BELOW, DELIBERATELY: fix round 1's
    version of (iv) filtered permissions by the substring `"slack_boundary"`
    appearing anywhere in the block's body -- bypassable by naming the
    boundary through a `local` (P1), by its literal function-name string
    with a `qualifier` (P2), or by a literal whose ONLY `slack_boundary`
    mention sits in a trailing comment that `no_comments` strips before this
    scanner ever sees it (P3). Once EVERY permission's `function_name` is
    proven to be a direct reference, the substring filter below becomes
    sound: a direct reference cannot hide the boundary behind an
    indirection, so grepping for `slack_boundary` in it is no longer
    bypassable the way it was in round 1.

    Non-vacuous: floors at 10 (today's count across the whole
    configuration), so a scan bug that silently matched zero blocks cannot
    pass by finding nothing to check.
    """
    blocks = _all_blocks(_LAMBDA_PERMISSION_PATTERN, "aws_lambda_permission")
    assert len(blocks) >= 10, f"expected at least the known lambda permissions, found {len(blocks)}"
    for filename, name, body in blocks:
        function_name_lines = [line for line in body.splitlines() if re.match(r"\s*function_name\s*=", line)]
        assert len(function_name_lines) == 1, (
            f"{filename}:{name} has {len(function_name_lines)} function_name lines, expected exactly 1"
        )
        assert _DIRECT_FUNCTION_REF.search(body), (
            f"{filename}:{name} does not name its function with a direct "
            f"aws_lambda_function.<name>.function_name/.arn reference: "
            f"{function_name_lines[0].strip()!r}"
        )


def test_every_boundary_lambda_permission_uses_the_api_gateway_principal():
    """(iv), part 2. Every `aws_lambda_permission` whose body names
    `slack_boundary` grants `apigateway.amazonaws.com`, never a broader or
    different principal -- the actual set of invocation grants this Lambda
    holds, verified positively rather than filtered negatively (this
    resource type has few enough instances, and matters enough, that
    checking every holder individually is the right shape here, unlike
    (i)/(ii) above).

    SOUND ONLY BECAUSE OF THE TEST ABOVE: with every `function_name` proven
    to be a direct reference, `"slack_boundary" in body` can only match
    inside that reference itself (or the resource's own comments, which are
    already stripped) -- never inside a `local`/literal a caller chose to
    make LOOK unrelated to the substring filter.
    """
    hits = [
        (filename, name, body)
        for filename, name, body in _all_blocks(_LAMBDA_PERMISSION_PATTERN, "aws_lambda_permission")
        if "slack_boundary" in body
    ]
    assert len(hits) >= 3, f"expected at least the known boundary invoke permissions, found {len(hits)}"
    for filename, name, body in hits:
        assert re.search(r'principal\s*=\s*"apigateway\.amazonaws\.com"', body), (
            f"{filename}:{name} does not grant apigateway.amazonaws.com"
        )


_SOURCE_ARN_PATTERN = re.compile(r"source_arn\s*=")

#: FINAL WAVE, GROUP E: the two API resources a boundary permission's
#: `source_arn` must scope to -- `aws_api_gateway_rest_api.main` (REST) or
#: `aws_apigatewayv2_api.api_v1` (HTTP v2). Without a `source_arn` at all, a
#: principal-only grant of `apigateway.amazonaws.com` lets ANY API Gateway
#: account-wide invoke this Lambda, not only these two -- exactly the
#: over-broad grant a `source_arn` exists to close.
_SOURCE_ARN_REFERENCES = (
    re.compile(r"aws_api_gateway_rest_api\.main\.execution_arn"),
    re.compile(r"aws_apigatewayv2_api\.api_v1\.execution_arn"),
)


def test_every_boundary_lambda_permission_scopes_its_source_arn_to_a_real_api():
    """FINAL WAVE, GROUP E: every boundary `aws_lambda_permission` granting
    `apigateway.amazonaws.com` (proven above to be every permission that
    mentions `slack_boundary`, via the direct-reference soundness argument
    those two tests establish) must ALSO carry a `source_arn` that scopes
    the grant to one of the two real API resources -- `aws_api_gateway_rest_
    api.main` or `aws_apigatewayv2_api.api_v1` -- not merely grant the
    principal with no `source_arn` at all (which would let any API Gateway
    in the account invoke this Lambda) and not some other, unrelated API
    resource's execution ARN.

    Mutation: drop `source_arn` from any one boundary permission entirely,
    or point it at neither known API -- either way this test fails.
    """
    hits = [
        (filename, name, body)
        for filename, name, body in _all_blocks(_LAMBDA_PERMISSION_PATTERN, "aws_lambda_permission")
        if "slack_boundary" in body
    ]
    assert len(hits) >= 3, f"expected at least the known boundary invoke permissions, found {len(hits)}"
    for filename, name, body in hits:
        assert _SOURCE_ARN_PATTERN.search(body), f"{filename}:{name} has no source_arn at all"
        assert any(pattern.search(body) for pattern in _SOURCE_ARN_REFERENCES), (
            f"{filename}:{name}'s source_arn does not reference aws_api_gateway_rest_api.main or "
            "aws_apigatewayv2_api.api_v1"
        )
