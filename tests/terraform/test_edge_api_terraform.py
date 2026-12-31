"""CloudFront and WAF protection for the HTTP API."""

import re
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

TERRAFORM_DIR = Path(__file__).parents[2] / "infrastructure" / "terraform"


def _edge_tf() -> str:
    return (TERRAFORM_DIR / "edge_api.tf").read_text()


def _distribution_block() -> str:
    return (
        _edge_tf()
        .split('resource "aws_cloudfront_distribution" "api_edge"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )


def test_the_waf_acl_is_cloudfront_scope():
    """REGIONAL cannot attach to a CloudFront distribution, and WAFv2 cannot
    attach to an HTTP API at all -- which is why this distribution exists."""
    block = (
        _edge_tf().split('resource "aws_wafv2_web_acl" "api_edge"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
    )

    assert 'scope = "CLOUDFRONT"' in block


def _acl_rules() -> dict:
    """Each `rule { ... }` block in the ACL, keyed by its own `name`.

    Split per-rule rather than scanning the whole ACL for an action keyword:
    the whole point of the next test is catching a COUNT->BLOCK flip, and a
    whole-ACL substring check would pass on ANY rule carrying the right word.
    """
    acl = _edge_tf().split('resource "aws_wafv2_web_acl" "api_edge"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
    rules = {}
    for chunk in acl.split("\n  rule {")[1:]:
        body = chunk.split("\n  }", maxsplit=1)[0]
        match = re.search(r'name\s+=\s+"([^"]+)"', body)
        if match:
            rules[match.group(1)] = body
    return rules


def test_the_rate_and_reputation_rules_block_but_common_rules_start_in_count():
    """Spec step 7: rate and reputation rules block immediately; body-inspection
    managed rules start in COUNT and flip to BLOCK only after a clean soak."""
    rules = _acl_rules()
    assert rules, "the ACL must declare named rules"

    rate = next(body for body in rules.values() if "rate_based_statement" in body)
    assert "block {}" in rate

    reputation = next(body for body in rules.values() if "AWSManagedRulesAmazonIpReputationList" in body)
    assert "none {}" in reputation
    assert "count {}" not in reputation

    common = next(body for body in rules.values() if "AWSManagedRulesCommonRuleSet" in body)
    assert "count {}" in common
    assert "none {}" not in common


def test_the_origin_is_the_regional_target_domain_not_the_default_endpoint():
    """THE load-bearing topology choice: pointing at the custom domain's
    regional target means disable_execute_api_endpoint can be turned on later
    without breaking the origin. Pointing at api_endpoint would make the two
    mutually exclusive.

    Research finding (AWS knowledge-center "Why was the wrong certificate
    returned when invoking my API Gateway custom domain name?" +
    "How can I set up a public custom domain name for my API Gateway API?"):
    a REGIONAL API Gateway custom domain resolves its mapping by the
    connection reaching the custom domain's own generated regional target
    hostname (SNI-selected certificate unique to that domain-name resource),
    not by a Host header match. So CloudFront's default behavior of sending
    Host = the origin's configured domain_name (the regional target) already
    resolves correctly -- no Host-rewrite trick is required. See edge_api.tf's
    header comment for the full citation.
    """
    block = _distribution_block()

    assert "aws_apigatewayv2_domain_name.api.domain_name_configuration[0].target_domain_name" in block
    assert "aws_apigatewayv2_api.api_v1.api_endpoint" not in block


def test_the_origin_carries_the_verify_secret_header():
    block = _distribution_block()

    assert "custom_header" in block
    assert "X-Origin-Verify" in block
    assert "random_password.origin_verify.result" in block


def test_the_distribution_allows_every_method_the_api_serves():
    """SCIM PATCH and OAuth POST both traverse this; a GET/HEAD-only
    distribution would 405 them at the edge."""
    block = _distribution_block()

    for method in ("PATCH", "POST", "PUT", "DELETE", "OPTIONS"):
        assert f'"{method}"' in block, method


def test_the_distribution_does_not_cache_api_responses():
    block = _distribution_block()

    assert "data.aws_cloudfront_cache_policy.disabled.id" in block


def test_the_default_behavior_forwards_the_full_viewer_request_via_all_viewer():
    """The cache and origin request policies together control forwarding.
    CachingDisabled alone drops authorization, content type and query strings.
    Managed-AllViewer also forwards Host for regional custom-domain mapping.
    No self-loop: the origin CONNECTION still targets the regional target's
    own DNS name regardless of where api_domain's public DNS points.

    Pinned by NAME so a future edit can't satisfy this test by wiring an
    unrelated or whitelist-based custom policy that reintroduces either bug.
    """
    text = _edge_tf()
    block = _distribution_block()

    assert 'resource "aws_cloudfront_origin_request_policy"' not in text, (
        "use the AWS-managed policy by name, not a hand-rolled custom one"
    )
    assert 'data "aws_cloudfront_origin_request_policy" "all_viewer"' in text
    data_block = text.split('data "aws_cloudfront_origin_request_policy" "all_viewer"', maxsplit=1)[1].split(
        "\n}", maxsplit=1
    )[0]
    assert 'name = "Managed-AllViewer"' in data_block
    assert "origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id" in block


def test_the_distribution_is_attached_to_the_waf_and_serves_the_api_domain():
    block = _distribution_block()

    assert "web_acl_id" in block
    assert "aws_wafv2_web_acl.api_edge.arn" in block
    assert "aliases = [var.api_domain]" in block


def test_the_default_endpoint_flag_exists_and_defaults_to_false():
    """Additive and dark: the flag exists so the operator can flip it AFTER
    the DNS cutover soak, not during this apply."""
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()
    variables_tf = (TERRAFORM_DIR / "variables.tf").read_text()

    assert "disable_execute_api_endpoint = var.api_disable_default_endpoint" in api_tf
    block = variables_tf.split('variable "api_disable_default_endpoint"', maxsplit=1)[1].split(
        "\nvariable ", maxsplit=1
    )[0]
    assert "default     = false" in block


def test_the_origin_verify_secret_is_terraform_generated_and_stored_in_ssm():
    text = _edge_tf()

    assert 'resource "random_password" "origin_verify"' in text
    assert 'resource "aws_ssm_parameter" "origin_verify_secret"' in text
    assert "/cloud-access-bot/origin-verify-secret" in text


def test_the_api_lambda_gets_the_secret_and_the_mode_defaulting_to_off():
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()
    variables_tf = (TERRAFORM_DIR / "variables.tf").read_text()

    assert "ORIGIN_VERIFY_SECRET" in api_tf
    assert "ORIGIN_VERIFY_MODE" in api_tf
    block = variables_tf.split('variable "api_edge_origin_verify_mode"', maxsplit=1)[1].split(
        "\nvariable ", maxsplit=1
    )[0]
    assert 'default     = "off"' in block


def test_tfvars_soaks_the_origin_verify_header_in_log_mode():
    """The default stays "off" (pinned above) so the code ships inert; the
    committed tfvars is what moves production to the "log" soak step.

    Pinned to "log", not "any valid mode": the next step (enforce) 403s every
    request without the header, so it must be a deliberate edit of this test in
    the same PR as the tfvars flip, after a clean soak (runbook section 7).
    variables.tf has no validation block and src/api/origin_verify.py treats an
    unrecognised value as "off", so a typo here would silently disable the
    control instead of failing the plan -- hence the membership check.
    """
    from src.api.origin_verify import _MODES

    assert _MODES == {"off", "log", "enforce"}
    tfvars = re.sub(r"(?m)^\s*#.*$", "", (TERRAFORM_DIR / "terraform.tfvars.example").read_text())
    match = re.search(r'^api_edge_origin_verify_mode\s*=\s*"([^"]*)"\s*(?:#.*)?$', tfvars, re.MULTILINE)
    assert match, "terraform.tfvars must set api_edge_origin_verify_mode explicitly"
    assert match.group(1) in _MODES
    assert match.group(1) == "log"


def test_the_api_lambda_env_wiring_sources_the_generated_secret_and_the_mode_variable():
    'Test the api lambda env wiring sources the generated secret and the mode variable.'
    api_tf = (TERRAFORM_DIR / "api_v1.tf").read_text()

    assert "ORIGIN_VERIFY_SECRET" in api_tf
    assert "ORIGIN_VERIFY_MODE" in api_tf
    assert "random_password.origin_verify.result" in api_tf
    assert "var.api_edge_origin_verify_mode" in api_tf


def test_the_origin_verify_secret_arn_is_not_in_the_api_role_ssm_allowlist():
    """The inverse of the dropped test above: api_policy's explicit SSM
    allowlist (Task 6) must NOT grow a grant for a parameter the runtime
    never reads via SSM. The parameter still exists (edge_api.tf) as an
    operator reference copy for runbook curl tests -- it's just not an IAM
    grant target for this role."""
    iam_tf = (TERRAFORM_DIR / "iam.tf").read_text()
    api_policy = iam_tf.split('resource "aws_iam_role_policy" "api_policy"', maxsplit=1)[1].split(
        "\nresource ", maxsplit=1
    )[0]

    assert "aws_ssm_parameter.origin_verify_secret.arn" not in api_policy


def test_the_random_provider_is_declared():
    main_tf = (TERRAFORM_DIR / "main.tf").read_text()

    assert "hashicorp/random" in main_tf


def test_the_distribution_domain_name_is_exposed_for_the_dns_cutover():
    """variables.tf:55-58 records that the zone is in another account and
    records are created BY HAND from this stack's outputs -- the operator
    needs the distribution's domain name as the new DNS record 4 target
    (replacing the bare API Gateway regional target api_dns_target used to
    output pre-cutover)."""
    outputs_tf = (TERRAFORM_DIR / "outputs.tf").read_text()

    assert "aws_cloudfront_distribution.api_edge.domain_name" in outputs_tf


def _rate_rule() -> str:
    return no_comments(next(body for body in _acl_rules().values() if "rate_based_statement" in body))


def test_the_edge_rate_rule_allows_6000_per_ip_per_five_minutes():
    rule = _rate_rule()
    assert re.search(r"\blimit\s*=\s*6000\b", rule)
    assert re.search(r'aggregate_key_type\s*=\s*"IP"', rule)
    assert "evaluation_window_sec" not in rule  # the 300 s default the limit is quoted against
    assert re.search(r"metric_name\s*=\s*local\.api_edge_rate_rule_metric\b", rule)


def test_one_ip_at_the_edge_limit_cannot_take_more_than_half_the_v1_stage_rate():
    limit = int(re.search(r"\blimit\s*=\s*(\d+)", _rate_rule()).group(1))
    stage = block(
        no_comments(tf_text("api_v1.tf")),
        "aws_apigatewayv2_stage",
        "api_v1_default",
    )
    rate = int(re.search(r"default_route_settings\s*\{[^}]*throttling_rate_limit\s*=\s*(\d+)", stage).group(1))
    assert limit / 300 <= rate / 2


def test_the_acl_name_and_its_metric_name_are_the_same_string():
    acl = block(no_comments(_edge_tf()), "aws_wafv2_web_acl", "api_edge")
    name = re.search(r"^\s*name\s*=\s*(.+)$", acl, re.M).group(1).strip()
    top_level_metric = re.findall(r"metric_name\s*=\s*(.+)", acl)[-1].strip()
    assert name == top_level_metric == '"${var.project_name}-api-edge"'


def test_a_rate_rule_block_pages_ops():
    body = no_comments(block(_edge_tf(), "aws_cloudwatch_metric_alarm", "api_edge_rate_limit_blocks"))
    expected = {
        "alarm_name": '"${var.project_name}-api-edge-rate-limit-blocks"',
        "namespace": '"AWS/WAFV2"',
        "metric_name": '"BlockedRequests"',
        "statistic": '"Sum"',
        "period": "300",
        "evaluation_periods": "1",
        "comparison_operator": '"GreaterThanThreshold"',
        "threshold": "0",
        "treat_missing_data": '"notBreaching"',
        "alarm_actions": "local.ops_alarm_actions",
    }
    for key, value in expected.items():
        assert re.search(rf"^\s*{key}\s*=\s*{re.escape(value)}\s*$", body, re.M), key
    assert "ok_actions" not in body  # test_alarm_signal_tuning pins the five alarms that may have it
    dims = body.split("dimensions", 1)[1]
    assert re.search(r"WebACL\s*=\s*aws_wafv2_web_acl\.api_edge\.name\b", dims)
    assert re.search(r"Rule\s*=\s*local\.api_edge_rate_rule_metric\b", dims)
    assert "Region" not in dims  # CLOUDFRONT-scope metrics carry WebACL + Rule only (metrics.md 2.1)


def test_the_web_ingress_function_gets_the_same_origin_verify_settings():
    """It serves several routes itself, so it needs the secret and mode too."""
    tf = (Path(__file__).resolve().parents[2] / "infrastructure" / "terraform" / "trusted_authority.tf").read_text()
    block = tf.split('resource "aws_lambda_function" "slack_boundary"', 1)[1]
    assert re.search(r"ORIGIN_VERIFY_SECRET\s*=\s*random_password\.origin_verify\.result", block)
    assert re.search(r"ORIGIN_VERIFY_MODE\s*=\s*var\.api_edge_origin_verify_mode", block)
