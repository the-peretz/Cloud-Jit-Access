import hashlib
import json
from pathlib import Path

from src.core.agent_scope_catalog import SCOPES, compile_session_policy, definition_sha256


SCOPE_HASHES = {
    "s3-read": "cecf28982eb2969982ea4f6fc2fc56abc3767c77b4eed02fb82cf55efe6d0402",
    "s3-object-write": "48fa9433f3d4ab38fc7e4eedcf9e99919933ba52c0acc2b7b8993e904fe75f63",
    "ec2-inventory-core": "c23439dd4f5ed854f0bcaf1e90a55568b030568c8419a786b521d1baff9a7979",
    "cloudwatch-read": "da37df2e1fd71a2ca1dc427cd9477f647db32862b33ca3c0e44b67d8744ad2d2",
    "dynamodb-item-read": "b25685f943540874a5e5a725d5c125752b0c19ed48195f0a165940385a8b653e",
    "cos-read": "dc4b233c78beded771cd3d1b9c8ea0114bc6413157115b448367c5a0cf32513c",
    "cvm-read": "80c546e916461a97030b245aae4c9709f9af95e2f5eec3b9d0a39f8d0ea7a0c5",
    "oss-read": "df8ddf8226d6f2a64eb5d611db164986e1a2094e39e535662715204a17cda1f3",
    "ecs-read": "ba45d2426fceff875f344715b492111c694ce17c486725f9d54da7f4cb3cd759",
}

CASE_HASHES = {
    "s3-read:none": "a1211a632f6dd0b591b30f512450361eb5049ad6cf532b8c25c18e4017e6a197",
    "s3-read:sel": "7eb929dd3cc09de817d5573b11bd3ae1e647e43a17c361826fc8b65ba460afea",
    "s3-object-write:sel": "a793c839e9aa917eb6c763adf792061c56af4628388cdc9ad2a0b6657a8849f7",
    "ec2-inventory-core": "344244b5b4d00e5be8feb5f615a03cb8a2ec87896ea7f24372491b5b2dbad504",
    "cloudwatch-read:none": "a686ff3fad867d9e462f5bb1dc5c3741429dff04abf6493d5428346768dea4f2",
    "cloudwatch-read:sel": "64d887cde9dde11b59135290ae7b1cbfd43922bbeca7acd1e979cf137130d904",
    "dynamodb-item-read:none": "7cc64bc034f47887c831c0377a085c12dfbc747be7ff863b1160d2a5a4e54b0b",
    "dynamodb-item-read:sel": "cc466634f68358e18ca60802e910759ce71095383c8e752790e683193f2dffff",
    "combo": "f64b6064141ec8a178ae9ec29040e735d90972de7ffd42fe9a00379ffb73d2c9",
}


def test_every_scope_definition_hash_is_pinned():
    assert set(SCOPE_HASHES) == set(SCOPES)
    for scope_id, expected in SCOPE_HASHES.items():
        assert definition_sha256(scope_id) == expected


def test_aws_compiled_policies_match_base_golden():
    fixture_path = Path(__file__).parent / "fixtures" / "aws_session_policy_golden.json"
    cases = json.loads(fixture_path.read_text())
    assert set(cases) == set(CASE_HASHES)
    for case_id, case in cases.items():
        compiled = compile_session_policy(case["scopes"], case["selectors"], provider="aws")
        digest = hashlib.sha256(compiled.encode()).hexdigest()
        assert case["sha256"] == CASE_HASHES[case_id]
        assert digest == CASE_HASHES[case_id]
        assert compiled == case["text"]
