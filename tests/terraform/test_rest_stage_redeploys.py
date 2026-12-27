"""Rules (see test_hcl_helpers.py): comments stripped first, every search
bounded to its resource block -- and, for the trigger hash specifically,
bounded further to the `triggers = { ... }` sub-expression itself, not the
whole `aws_api_gateway_deployment.main` body. A naive `"aws_api_gateway_
integration.lambda" in dep` search over the whole resource body also matches
this resource's own `depends_on = [aws_api_gateway_integration.lambda]`
line, which would let the assertion pass even if the hash never referenced
the integration at all.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import all_tf_text, block, no_comments, tf_text

APIGW = no_comments(tf_text("api_gateway.tf"))

#: Resource types whose change must force a redeployment: anything that
#: shapes the request/response path API Gateway serves out of a deployment
#: snapshot. Declared explicitly (not "everything under aws_api_gateway_")
#: so a genuinely non-redeploy-relevant type (the account/global setting,
#: the REST API container itself, the deployment/stage resources, and
#: stage-level settings that apply live without a new deployment) doesn't
#: silently get demanded in the hash.
REDEPLOY_RELEVANT_TYPES = frozenset(
    {
        "aws_api_gateway_resource",
        "aws_api_gateway_method",
        "aws_api_gateway_integration",
        "aws_api_gateway_method_response",
        "aws_api_gateway_integration_response",
        "aws_api_gateway_authorizer",
        "aws_api_gateway_gateway_response",
        "aws_api_gateway_request_validator",
        "aws_api_gateway_model",
    }
)

#: Resource types that are legitimately `aws_api_gateway_*` but do NOT need
#: to appear in the deployment's trigger hash: the account-global CloudWatch
#: role setting, the REST API container, the deployment/stage resources
#: themselves, and stage-level settings (throttling) that API Gateway
#: applies to the live stage directly, without going through a deployment
#: snapshot.
NOT_REDEPLOY_RELEVANT_TYPES = frozenset(
    {
        "aws_api_gateway_account",
        "aws_api_gateway_rest_api",
        "aws_api_gateway_deployment",
        "aws_api_gateway_stage",
        "aws_api_gateway_method_settings",
    }
)


def _triggers_body(deployment_block: str) -> str:
    match = re.search(r"triggers\s*=\s*\{(.*?)\n\s*\}", deployment_block, re.DOTALL)
    assert match, "aws_api_gateway_deployment.main has no triggers block"
    return match.group(1)


def test_stage_no_longer_ignores_deployment_id():
    stage = block(APIGW, "aws_api_gateway_stage", "prod")
    assert "ignore_changes" not in stage, (
        "ignore_changes = [deployment_id] is exactly what left Prod on the old integration on 2026-09-10"
    )


def test_deployment_has_a_trigger_hash_and_create_before_destroy():
    dep = block(APIGW, "aws_api_gateway_deployment", "main")
    assert "triggers" in dep
    assert "sha1(jsonencode(" in dep
    assert "create_before_destroy = true" in dep


def test_trigger_hash_covers_every_integration_and_method_in_this_file():
    dep = block(APIGW, "aws_api_gateway_deployment", "main")
    triggers = _triggers_body(dep)

    declared_methods = set(re.findall(r'resource\s+"aws_api_gateway_method"\s+"(\w+)"', APIGW))
    declared_integrations = set(re.findall(r'resource\s+"aws_api_gateway_integration"\s+"(\w+)"', APIGW))
    declared_resources = set(re.findall(r'resource\s+"aws_api_gateway_resource"\s+"(\w+)"', APIGW))
    assert declared_methods and declared_integrations and declared_resources, (
        "no REST methods/integrations/resources found -- has the HCL moved?"
    )

    for name in declared_methods:
        assert f"aws_api_gateway_method.{name}" in triggers, f"method {name} missing from the trigger hash"
    for name in declared_integrations:
        assert f"aws_api_gateway_integration.{name}" in triggers, f"integration {name} missing from the trigger hash"
    for name in declared_resources:
        assert f"aws_api_gateway_resource.{name}" in triggers, f"resource {name} missing from the trigger hash"


def test_the_integration_uri_itself_is_hashed():
    dep = block(APIGW, "aws_api_gateway_deployment", "main")
    triggers = _triggers_body(dep)
    assert "aws_api_gateway_integration.lambda.uri" in triggers, (
        "the uri is the attribute that moved on 2026-09-10; hashing only the id would not have caught it"
    )


def test_the_method_authorization_is_hashed():
    """A method's `authorization` can change (NONE -> a custom authorizer)
    without its `id` changing, and that is exactly the kind of edit that
    must force a redeploy: it changes who is allowed to invoke the route.
    """
    dep = block(APIGW, "aws_api_gateway_deployment", "main")
    triggers = _triggers_body(dep)
    assert "aws_api_gateway_method.post_events.authorization" in triggers, (
        "authorization is not covered by hashing only method.id -- an auth change would not force a redeploy"
    )


def test_every_declared_api_gateway_resource_type_is_classified():
    """Self-updating guard: every `aws_api_gateway_*` resource TYPE declared
    anywhere in the tree must be sorted into exactly one of
    REDEPLOY_RELEVANT_TYPES / NOT_REDEPLOY_RELEVANT_TYPES here. When a later
    task (an authorizer, a gateway response, a request validator, a model)
    adds a new type, this fails loudly instead of silently letting it skip
    the trigger hash.
    """
    declared_types: set[str] = set()
    for text in all_tf_text().values():
        stripped = no_comments(text)
        declared_types.update(re.findall(r'resource\s+"(aws_api_gateway_\w+)"', stripped))

    known = REDEPLOY_RELEVANT_TYPES | NOT_REDEPLOY_RELEVANT_TYPES
    unclassified = declared_types - known
    assert not unclassified, (
        f"unclassified aws_api_gateway_* resource type(s) {sorted(unclassified)} -- decide whether "
        "they belong in the deployment's trigger hash (REDEPLOY_RELEVANT_TYPES) or not "
        "(NOT_REDEPLOY_RELEVANT_TYPES) and add them to this test"
    )


def test_every_redeploy_relevant_resource_declared_is_in_the_trigger_hash():
    """Derives the required set from the tree itself (not a fixed list), so
    it self-updates when Task 5+ adds a new integration, method, resource,
    authorizer, etc. -- and fails if any redeploy-relevant resource
    declared anywhere is missing from the hash.

    Scanned across EVERY .tf file, not just api_gateway.tf: a REST (v1)
    method or integration declared in some other file (a future task could
    do this without anyone noticing the split) would still change what the
    live stage serves and must still redeploy it. REDEPLOY_RELEVANT_TYPES
    itself is scoped to v1 resource type names only, so api_v1.tf's HTTP
    API (v2) `aws_apigatewayv2_*` resources never match this scan -- no
    per-file allowlist is needed to keep them out.
    """
    dep = block(APIGW, "aws_api_gateway_deployment", "main")
    triggers = _triggers_body(dep)

    missing = []
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for resource_type in REDEPLOY_RELEVANT_TYPES:
            for match in re.finditer(rf'resource\s+"{resource_type}"\s+"(\w+)"', stripped):
                name = match.group(1)
                if f"{resource_type}.{name}" not in triggers:
                    missing.append(f"{filename}:{resource_type}.{name}")

    assert not missing, f"redeploy-relevant resource(s) missing from the trigger hash: {missing}"
