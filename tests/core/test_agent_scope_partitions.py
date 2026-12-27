import json
import hashlib
from pathlib import Path

import pytest

from src.core.agent_scope_catalog import (
    PROVIDER_POLICY_LIMITS,
    SCOPES,
    PolicyViolation,
    compile_session_policy,
    definition_sha256,
)


def test_provider_keyword_is_required():
    with pytest.raises(TypeError):
        compile_session_policy(["s3-read"], None)


def test_definition_hashes_unchanged():
    from tests.core.test_agent_scope_golden import SCOPE_HASHES

    assert set(SCOPE_HASHES) == set(SCOPES)
    assert {scope: definition_sha256(scope) for scope in SCOPES} == SCOPE_HASHES


def test_aws_gov_renders_gov_partition_arns():
    policy = json.loads(compile_session_policy(["s3-read"], {"s3-read": ["golden-bucket"]}, provider="aws-gov"))
    resources = [r for statement in policy["Statement"] for r in statement["Resource"]]
    assert "arn:aws-us-gov:s3:::golden-bucket" in resources
    assert all("arn:aws:" not in resource for resource in resources)


@pytest.mark.parametrize(
    ("scope", "selector"),
    [
        ("dynamodb-item-read", "arn:aws:dynamodb:us-gov-west-1:123456789012:table/Records"),
        ("cloudwatch-read", "arn:aws:logs:us-gov-west-1:123456789012:log-group:/app/service"),
    ],
)
def test_aws_gov_refuses_commercial_partition_selectors(scope, selector):
    reason = "malformed dynamodb_table selector" if scope == "dynamodb-item-read" else "malformed log_group selector"
    with pytest.raises(PolicyViolation, match=reason):
        compile_session_policy([scope], {scope: [selector]}, provider="aws-gov")


@pytest.mark.parametrize(
    ("scope", "selector"),
    [
        ("dynamodb-item-read", "arn:aws-us-gov:dynamodb:us-gov-west-1:123456789012:table/Records"),
        ("cloudwatch-read", "arn:aws-us-gov:logs:us-gov-west-1:123456789012:log-group:/app/service"),
    ],
)
def test_aws_refuses_gov_arn(scope, selector):
    reason = "malformed dynamodb_table selector" if scope == "dynamodb-item-read" else "malformed log_group selector"
    with pytest.raises(PolicyViolation, match=reason):
        compile_session_policy([scope], {scope: [selector]}, provider="aws")


def test_family_mismatch_refused():
    with pytest.raises(PolicyViolation, match="family"):
        compile_session_policy(["cos-read"], None, provider="aws-gov")


def test_aws_output_byte_identical_with_explicit_provider():
    fixture_path = Path(__file__).parent / "fixtures" / "aws_session_policy_golden.json"
    cases = json.loads(fixture_path.read_text())
    for case in cases.values():
        policy = compile_session_policy(case["scopes"], case["selectors"], provider="aws")
        assert policy == case["text"]
        assert hashlib.sha256(policy.encode()).hexdigest() == case["sha256"]
    assert PROVIDER_POLICY_LIMITS == {"aws": 2048, "tencent": 6144, "alicloud": 2048}


def test_policy_limit_looked_up_by_family():
    assert PROVIDER_POLICY_LIMITS == {"aws": 2048, "tencent": 6144, "alicloud": 2048}
    prefix_length = 300 - 63 - 1
    just_over = {"s3-read": [f"{'a' * 63}/{index}{'x' * (prefix_length - 1)}" for index in range(5)]}
    just_under = {"s3-read": [f"{'a' * 63}/{index}{'x' * (prefix_length - 1)}" for index in range(4)]}
    with pytest.raises(PolicyViolation, match="limit is 2048"):
        compile_session_policy(["s3-read"], just_over, provider="aws-gov")
    assert compile_session_policy(["s3-read"], just_under, provider="aws-gov")
