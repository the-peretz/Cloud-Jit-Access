import hashlib
import json
from src.core.agent_facts import build_request_facts, canonical_json, sha256_hex


def test_canonical_json_is_sorted_and_minified():
    assert canonical_json({"b": 1, "a": {"y": 2, "x": 1}}) == '{"a":{"x":1,"y":2},"b":1}'


def test_sha256_hex_matches_hashlib():
    assert sha256_hex("abc") == hashlib.sha256(b"abc").hexdigest()


def _facts_kwargs(**over):
    kw = dict(
        request_id="req-1",
        owner_subject="scim-123",
        owner_slack_user_id="U1",
        provider="aws",
        account_id="123456789012",
        scopes=["s3-read"],
        selectors={},
        shown_descriptions=["Read objects/buckets — ALL buckets"],
        compiled_session_policy='{"Statement":[],"Version":"2012-10-17"}',
        catalog_version="v1",
        definition_hashes={"s3-read": "aa" * 32},
        grant_expiry="2026-08-26T12:00:00+00:00",
        credential_ttl_class="read",
        vending_generation="none",
    )
    kw.update(over)
    return kw


def test_facts_digest_is_stable_and_decision_free():
    json1, sha1 = build_request_facts(**_facts_kwargs())
    json2, sha2 = build_request_facts(**_facts_kwargs())
    assert (json1, sha1) == (json2, sha2)
    parsed = json.loads(json1)
    assert "owner_decision" not in parsed and "admin_decision" not in parsed
    assert parsed["artifact_type"] == "agent_session_grant"
    assert sha256_hex(json1) == sha1
