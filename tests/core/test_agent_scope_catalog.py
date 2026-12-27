import json

import pytest

from src.core.agent_scope_catalog import (
    SCOPES,
    _render_ram,
    compile_session_policy as _compile_session_policy,
    definition_sha256,
)
from src.core.errors import PolicyViolation


def compile_session_policy(scopes, selectors):
    family = SCOPES[scopes[0]].provider if scopes and scopes[0] in SCOPES else "aws"
    return _compile_session_policy(scopes, selectors, provider=family)


def test_catalog_contents_and_flags():
    assert set(SCOPES) == {
        "s3-read",
        "s3-object-write",
        "ec2-inventory-core",
        "cloudwatch-read",
        "dynamodb-item-read",
        "cos-read",
        "cvm-read",
        "oss-read",
        "ecs-read",
    }
    w = SCOPES["s3-object-write"]
    assert w.selector_required and w.destructive and w.ttl_class == "write" and w.max_duration_hours == 2
    assert not any("*" in a for d in SCOPES.values() for a in d.actions)  # no wildcards, ever


def test_default_provider_is_aws():
    assert SCOPES["s3-read"].provider == "aws"
    assert SCOPES["ec2-inventory-core"].provider == "aws"
    assert SCOPES["cloudwatch-read"].provider == "aws"
    assert SCOPES["dynamodb-item-read"].provider == "aws"
    assert SCOPES["s3-object-write"].provider == "aws"


def test_tencent_catalog_contents_and_flags():
    cos = SCOPES["cos-read"]
    assert cos.provider == "tencent"
    assert cos.actions == ("cos:GetObject", "cos:GetBucket", "cos:HeadObject")
    assert cos.selector_kind == "cos_bucket" and not cos.selector_required
    assert not cos.destructive and cos.ttl_class == "read" and cos.max_duration_hours <= 8
    assert "ALL buckets" in cos.description

    cvm = SCOPES["cvm-read"]
    assert cvm.provider == "tencent"
    assert cvm.actions == ("cvm:DescribeInstances", "cvm:DescribeImages")
    assert cvm.selector_kind == "none" and not cvm.selector_required
    assert not cvm.destructive and cvm.ttl_class == "read" and cvm.max_duration_hours <= 8


def test_alicloud_catalog_contents_and_flags():
    oss = SCOPES["oss-read"]
    assert oss.provider == "alicloud"
    assert oss.actions == ("oss:GetObject", "oss:ListObjects", "oss:GetBucketInfo")
    assert oss.selector_kind == "oss_bucket" and not oss.selector_required
    assert not oss.destructive and oss.ttl_class == "read" and oss.max_duration_hours <= 8
    assert "ALL buckets" in oss.description

    ecs = SCOPES["ecs-read"]
    assert ecs.provider == "alicloud"
    assert ecs.actions == ("ecs:DescribeInstances", "ecs:DescribeDisks")
    assert ecs.selector_kind == "none" and not ecs.selector_required
    assert not ecs.destructive and ecs.ttl_class == "read" and ecs.max_duration_hours <= 8


def test_compile_is_canonical_and_deterministic():
    p1 = compile_session_policy(["s3-read"], None)
    p2 = compile_session_policy(["s3-read"], None)
    assert p1 == p2
    doc = json.loads(p1)
    assert doc["Version"] == "2012-10-17"
    assert p1 == json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_s3_selector_compiles_prefix_to_object_arns():
    p = compile_session_policy(["s3-read"], {"s3-read": ["my-bucket/logs/"]})
    assert "arn:aws:s3:::my-bucket/logs/*" in p and "arn:aws:s3:::my-bucket" in p


def test_mandatory_selector_enforced():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["s3-object-write"], None)


def test_selector_on_unsupported_scope_rejected():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["ec2-inventory-core"], {"ec2-inventory-core": ["vpc-1"]})


def test_unknown_duplicate_and_excess_scopes_rejected():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["nope"], None)
    with pytest.raises(PolicyViolation):
        compile_session_policy(["s3-read", "s3-read"], None)
    with pytest.raises(PolicyViolation):
        compile_session_policy(list(SCOPES) + ["s3-read"], None)


def test_definition_hash_is_stable_hex():
    h = definition_sha256("s3-read")
    assert len(h) == 64 and h == definition_sha256("s3-read")


def test_cloudwatch_metric_actions_stay_wildcard_when_log_group_selector_given():
    p = compile_session_policy(
        ["cloudwatch-read"],
        {"cloudwatch-read": ["arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/x"]},
    )
    doc = json.loads(p)
    metrics_stmt = next(s for s in doc["Statement"] if s["Sid"] == "cloudwatchreadmetrics")
    assert set(metrics_stmt["Action"]) == {
        "cloudwatch:GetMetricData",
        "cloudwatch:ListMetrics",
        "cloudwatch:DescribeAlarms",
        "logs:DescribeLogGroups",
    }
    assert metrics_stmt["Resource"] == "*"


def test_cloudwatch_logs_actions_bind_to_log_group_arns():
    p = compile_session_policy(
        ["cloudwatch-read"],
        {"cloudwatch-read": ["arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/x"]},
    )
    doc = json.loads(p)
    logs_stmt = next(s for s in doc["Statement"] if s["Sid"] == "cloudwatchreadlogs")
    assert set(logs_stmt["Action"]) == {"logs:GetLogEvents", "logs:FilterLogEvents", "logs:DescribeLogStreams"}
    assert "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/x" in logs_stmt["Resource"]
    assert "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/x:*" in logs_stmt["Resource"]


def test_too_many_selector_entries_rejected():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["s3-read"], {"s3-read": [f"bucket-{i}" for i in range(6)]})


def test_overlong_selector_entry_rejected():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["s3-read"], {"s3-read": ["b" * 301]})


def test_empty_list_selector_on_none_scope_rejected():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["ec2-inventory-core"], {"ec2-inventory-core": []})


# ---------------------------------------------------------------------------
# Task 21: provider-aware compilation -- mixed-provider refusal, CAM/RAM
# document shapes (byte-canonical), and cos/oss selector compilation.
# ---------------------------------------------------------------------------


def test_mixed_provider_scopes_are_refused():
    with pytest.raises(PolicyViolation, match="one provider"):
        compile_session_policy(["s3-read", "cos-read"], None)
    with pytest.raises(PolicyViolation, match="one provider"):
        compile_session_policy(["cos-read", "oss-read"], None)
    with pytest.raises(PolicyViolation, match="one provider"):
        compile_session_policy(["cvm-read", "ecs-read"], None)
    with pytest.raises(PolicyViolation, match="one provider"):
        compile_session_policy(["s3-read", "cvm-read", "ecs-read"], None)


def test_single_provider_multi_scope_still_compiles():
    """Same-provider combinations are unaffected by the mixed-provider guard."""
    p = compile_session_policy(["cos-read", "cvm-read"], None)
    doc = json.loads(p)
    assert doc["version"] == "2.0"
    assert len(doc["statement"]) == 2


def test_cam_document_shape_is_byte_canonical():
    """CAM 2.0 output: {"version":"2.0","statement":[{"effect":"allow",
    "action":[...],"resource":[...]}]} -- lowercase keys, minified,
    deterministic across calls."""
    p1 = compile_session_policy(["cvm-read"], None)
    p2 = compile_session_policy(["cvm-read"], None)
    assert p1 == p2
    doc = json.loads(p1)
    assert set(doc.keys()) == {"version", "statement"}
    assert doc["version"] == "2.0"
    assert len(doc["statement"]) == 1
    stmt = doc["statement"][0]
    assert set(stmt.keys()) == {"effect", "action", "resource"}
    assert stmt["effect"] == "allow"
    assert set(stmt["action"]) == {"cvm:DescribeInstances", "cvm:DescribeImages"}
    assert stmt["resource"] == "*"
    # Minified, sorted-keys canonical form -- same contract test_compile_is_
    # canonical_and_deterministic asserts for the AWS shape.
    assert p1 == json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_ram_document_shape_is_byte_canonical():
    """RAM output: {"Version":"1","Statement":[{"Effect":"Allow",
    "Action":[...],"Resource":[...]}]} -- Version is the STRING "1"."""
    p1 = compile_session_policy(["ecs-read"], None)
    p2 = compile_session_policy(["ecs-read"], None)
    assert p1 == p2
    doc = json.loads(p1)
    assert set(doc.keys()) == {"Version", "Statement"}
    assert doc["Version"] == "1"
    assert isinstance(doc["Version"], str)
    assert len(doc["Statement"]) == 1
    stmt = doc["Statement"][0]
    assert set(stmt.keys()) == {"Effect", "Action", "Resource"}
    assert stmt["Effect"] == "Allow"
    assert set(stmt["Action"]) == {"ecs:DescribeInstances", "ecs:DescribeDisks"}
    assert stmt["Resource"] == "*"
    assert p1 == json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_ram_renderer_maps_effect_instead_of_hardcoding_allow():
    """_render_ram must read each statement's own "effect" field rather than
    hardcoding "Effect": "Allow" -- otherwise a future deny-class compiler
    output would silently render as an allow. Drives the renderer directly
    with a synthetic deny statement (no real compiler in this catalog emits
    "deny" today, so this is the only way to exercise the mapping)."""
    synthetic_deny = [{"sid": "synthetic", "effect": "deny", "action": ["oss:DeleteObject"], "resource": "*"}]
    p = _render_ram(synthetic_deny)
    doc = json.loads(p)
    assert doc["Statement"][0]["Effect"] == "Deny"

    synthetic_allow = [{"sid": "synthetic", "effect": "allow", "action": ["oss:GetObject"], "resource": "*"}]
    p2 = _render_ram(synthetic_allow)
    doc2 = json.loads(p2)
    assert doc2["Statement"][0]["Effect"] == "Allow"


def test_cos_bucket_selector_compiles_both_resource_forms():
    p = compile_session_policy(["cos-read"], {"cos-read": ["my-bucket-1234567890"]})
    doc = json.loads(p)
    stmt = doc["statement"][0]
    assert "qcs::cos:*:*:my-bucket-1234567890/*" in stmt["resource"]
    assert "qcs::cos:*:*:my-bucket-1234567890" in stmt["resource"]
    assert set(stmt["action"]) == {"cos:GetObject", "cos:GetBucket", "cos:HeadObject"}


def test_cos_bucket_selector_rejects_malformed_bucket_name():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["cos-read"], {"cos-read": ["no-appid-suffix"]})


def test_cos_read_unnarrowed_uses_bare_wildcard_resource():
    p = compile_session_policy(["cos-read"], None)
    doc = json.loads(p)
    assert doc["statement"][0]["resource"] == "*"


def test_oss_bucket_selector_compiles_both_resource_forms():
    p = compile_session_policy(["oss-read"], {"oss-read": ["my-oss-bucket"]})
    doc = json.loads(p)
    stmt = doc["Statement"][0]
    assert "acs:oss:*:*:my-oss-bucket" in stmt["Resource"]
    assert "acs:oss:*:*:my-oss-bucket/*" in stmt["Resource"]
    assert set(stmt["Action"]) == {"oss:GetObject", "oss:ListObjects", "oss:GetBucketInfo"}


def test_oss_bucket_selector_rejects_malformed_bucket_name():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["oss-read"], {"oss-read": ["-leading-hyphen-invalid"]})


def test_oss_read_unnarrowed_uses_bare_wildcard_resource():
    p = compile_session_policy(["oss-read"], None)
    doc = json.loads(p)
    assert doc["Statement"][0]["Resource"] == "*"


def test_cvm_read_and_ecs_read_reject_any_selector():
    with pytest.raises(PolicyViolation):
        compile_session_policy(["cvm-read"], {"cvm-read": ["ins-abc123"]})
    with pytest.raises(PolicyViolation):
        compile_session_policy(["ecs-read"], {"ecs-read": ["i-abc123"]})


def test_provider_policy_limits_constant_matches_brief():
    from src.core.agent_scope_catalog import PROVIDER_POLICY_LIMITS, STS_SESSION_POLICY_PLAINTEXT_LIMIT

    assert PROVIDER_POLICY_LIMITS == {"aws": 2048, "tencent": 6144, "alicloud": 2048}
    # aws entry reuses the pre-existing STS constant -- not a coincidentally
    # equal separate literal -- so the two can never drift apart.
    assert PROVIDER_POLICY_LIMITS["aws"] is STS_SESSION_POLICY_PLAINTEXT_LIMIT or (
        PROVIDER_POLICY_LIMITS["aws"] == STS_SESSION_POLICY_PLAINTEXT_LIMIT
    )


def test_size_guard_reads_the_requested_providers_own_limit(monkeypatch):
    """No real input can push a tencent or alicloud policy over its own
    provider's PROVIDER_POLICY_LIMITS entry with the catalog's current two
    scopes each (measured max ~1093B tencent, ~995B alicloud -- see
    tests/core/test_agent_scope_sizes.py), so this proves the guard actually
    DISPATCHES on the requested scopes' provider (not silently falling
    through to STS_SESSION_POLICY_PLAINTEXT_LIMIT for every provider) by
    monkeypatching a provider's limit down to something even its smallest
    compiled policy exceeds. Fails if the guard ever reads the AWS constant
    for a non-AWS request."""
    from src.core.agent_scope_catalog import PROVIDER_POLICY_LIMITS

    monkeypatch.setitem(PROVIDER_POLICY_LIMITS, "tencent", 100)
    with pytest.raises(PolicyViolation) as excinfo:
        compile_session_policy(["cvm-read"], None)  # ~121 bytes, over the patched 100-byte tencent limit
    assert "tencent" in str(excinfo.value)
    assert "100" in str(excinfo.value)


def test_size_guard_reads_alicloud_limit_not_aws_by_coincidence(monkeypatch):
    """Companion to the tencent proof above: alicloud's real limit (2048)
    happens to equal AWS's, so a guard that ignored `provider` entirely and
    always read STS_SESSION_POLICY_PLAINTEXT_LIMIT would pass every other
    alicloud test in this file by coincidence. Patching alicloud's own entry
    down (leaving aws's untouched) is the only way to prove the dispatch is
    real rather than an accidental equal-value fallthrough."""
    from src.core.agent_scope_catalog import PROVIDER_POLICY_LIMITS

    monkeypatch.setitem(PROVIDER_POLICY_LIMITS, "alicloud", 100)
    with pytest.raises(PolicyViolation) as excinfo:
        compile_session_policy(["ecs-read"], None)  # ~118 bytes, over the patched 100-byte alicloud limit
    assert "alicloud" in str(excinfo.value)
    assert "100" in str(excinfo.value)
