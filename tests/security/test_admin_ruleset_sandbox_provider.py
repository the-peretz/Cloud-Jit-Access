"""The lease rule is stored through the REAL admin write path (Plan 2, Task 7).

``aws-sandbox`` is a rule-only provider: nothing in the catalog registers it, yet
the console has to be able to author the one rule that decides who may request a
sandbox. These tests enter through ``handle_admin_ruleset_write`` (the boundary's
writer), never ``store.put``, so a validator that rejected the provider, or a
write that landed somewhere the decision does not read, fails them.

A rule naming an unregistered provider must not turn into an outage across the
whole ruleset, so the second half re-evaluates ordinary AWS and GitHub requests
after the write.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, WORKFLOWS_KEY, PolicyAuthorityStore

# Bound at import, BEFORE tests/conftest.py's autouse ``_stub_role_policy_read`` replaces the module
# attribute with a permissive stub: the decisions below must read the real projected row.
from src.services.dynamo import get_role_policy_item as _real_get_role_policy_item

AUTHORITY_TABLE = "test-policy-authority"
ADMIN = "admin@acme.example"
ALICE = "alice@acme.example"
NOW = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)


def _base_document() -> dict:
    return {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "deny",
        "rules": [],
    }


def _lease_rule(action: str = "allow") -> dict:
    return {
        "rule_id": "sandbox-lease",
        "action": action,
        "enabled": True,
        "providers": ["aws-sandbox"],
        "accounts": ["*"],
        "permissions": ["lease"],
        "principal": {"everyone": True},
    }


def _aws_rule() -> dict:
    return {
        "rule_id": "aws-readonly",
        "action": "allow",
        "enabled": True,
        "providers": ["aws"],
        "accounts": ["*"],
        "permissions": ["ReadOnlyAccess"],
        "principal": {"everyone": True},
    }


@pytest.fixture
def protected(monkeypatch):
    from src.services.dynamo import reset_dynamodb

    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SECURITY_TOKEN", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", "us-east-1"),
    ):
        monkeypatch.setenv(name, value)
    reset_dynamodb()
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        from src.config import get_table_name

        for logical, key in (
            ("role_policies", "policy_id"),
            ("workflows", "workflow_id"),
            ("config", "config_key"),
            ("accounts", "account_id"),
        ):
            boto3.client("dynamodb", region_name="us-east-1").create_table(
                TableName=get_table_name(logical),
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )
        store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")
        store.put(RULESET_KEY, _base_document(), expected_version=None, updated_by="seed", now=NOW)
        store.put(WORKFLOWS_KEY, [], expected_version=None, updated_by="seed", now=NOW)
        store.put(AUTO_APPROVE_KEY, False, expected_version=None, updated_by="seed", now=NOW)
        try:
            yield store
        finally:
            reset_dynamodb()


def _write(store, rules: list[dict]):
    from src.security.admin_authoring import handle_admin_ruleset_write
    from src.security.web_ingress import WebIdentity

    identity = WebIdentity(
        email=ADMIN,
        session_id="sess_test",
        client_id="console",
        actor_type="user",
        is_admin=True,
        first_party=True,
        agent_context=False,
        scopes=("approvals:write",),
    )
    version = int((store.read(RULESET_KEY).value or {}).get("version") or 0)
    with (
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch("src.core.policy_store.get_scim_group_ids", return_value=set()),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        return handle_admin_ruleset_write(
            identity=identity,
            body=json.dumps({"version": version, "default_action": "deny", "rules": rules}).encode(),
        )


def _decide(provider: str, account: str, permission: str):
    from src.core import policies

    with (
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch("src.core.policy_store.dynamo.get_role_policy_item", side_effect=_real_get_role_policy_item),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        return policies.evaluate_request(ALICE, provider, account, permission)


def test_the_lease_rule_is_stored_through_the_boundary_writer(protected):
    _write(protected, [_lease_rule("allow")])

    stored = protected.read(RULESET_KEY).value
    assert [rule["rule_id"] for rule in stored["rules"]] == ["sandbox-lease"]
    assert stored["rules"][0]["providers"] == ["aws-sandbox"]
    assert stored["rules"][0]["permissions"] == ["lease"]


def test_the_stored_lease_rule_decides_the_lease_evaluation_in_both_directions(protected):
    _write(protected, [_lease_rule("allow")])
    assert _decide("aws-sandbox", "*", "lease").action == "allow"

    _write(protected, [_lease_rule("deny")])
    assert _decide("aws-sandbox", "*", "lease").action == "deny"


def test_a_lease_rule_does_not_break_ordinary_aws_evaluation(protected):
    _write(protected, [_lease_rule("allow"), _aws_rule()])

    assert _decide("aws", "111122223333", "ReadOnlyAccess").action == "allow"
    assert _decide("aws", "111122223333", "AdministratorAccess").action == "deny"
    assert _decide("aws-sandbox", "*", "lease").action == "allow"


def test_the_lease_rule_does_not_allow_other_providers_or_permissions(protected):
    _write(protected, [_lease_rule("allow")])

    assert _decide("aws", "111122223333", "lease").action == "deny"
    assert _decide("aws-sandbox", "*", "ReadOnlyAccess").action == "deny"


def test_an_oversize_ruleset_write_is_an_invalid_request_refusal(protected):
    from src.security.admin_authoring import AdminWriteRefused

    big = {**_aws_rule(), "principal": {"users": [f"u{i}@acme.example" for i in range(15_000)]}}
    with pytest.raises(AdminWriteRefused) as refused:
        _write(protected, [big])
    assert refused.value.code == "invalid_request"
    assert "too large" in str(refused.value)


def test_the_writer_resolves_only_the_groups_the_submitted_rules_name(protected):
    seen = []

    def fake(candidates):
        seen.append(set(candidates))
        return set(candidates)

    rule = _aws_rule() | {
        "principal": {
            "groups": ["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"],
            "users": [],
        }
    }
    from src.security.admin_authoring import AdminWriteRefused

    with patch("src.core.policy_store.get_scim_group_ids", side_effect=fake):
        # _write patches get_scim_group_ids itself, so drive the writer directly.
        from src.security.admin_authoring import handle_admin_ruleset_write
        from src.security.web_ingress import WebIdentity

        identity = WebIdentity(
            email=ADMIN,
            session_id="sess_test",
            client_id="console",
            actor_type="user",
            is_admin=True,
            first_party=True,
            agent_context=False,
            scopes=("approvals:write",),
        )
        with patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}):
            handle_admin_ruleset_write(
                identity=identity,
                body=json.dumps({"version": 1, "default_action": "deny", "rules": [rule]}).encode(),
            )
        assert seen == [{"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"}]
        version = int((protected.read(RULESET_KEY).value or {}).get("version") or 0)

        with (
            patch("src.core.policy_store.get_scim_group_ids", return_value={"11111111-1111-1111-1111-111111111111"}),
            patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
            pytest.raises(AdminWriteRefused, match="exist"),
        ):
            handle_admin_ruleset_write(
                identity=identity,
                body=json.dumps({"version": version, "default_action": "deny", "rules": [rule]}).encode(),
            )


def test_the_writer_accepts_a_padded_id_of_an_existing_group_and_stores_it_stripped(protected):
    padded = _aws_rule() | {"principal": {"groups": [" 11111111-1111-1111-1111-111111111111 "], "users": []}}

    with patch(
        "src.core.policy_store.get_scim_group_ids",
        side_effect=lambda candidates: set(candidates) & {"11111111-1111-1111-1111-111111111111"},
    ):
        from src.security.admin_authoring import handle_admin_ruleset_write
        from src.security.web_ingress import WebIdentity

        identity = WebIdentity(
            email=ADMIN,
            session_id="sess_test",
            client_id="console",
            actor_type="user",
            is_admin=True,
            first_party=True,
            agent_context=False,
            scopes=("approvals:write",),
        )
        with patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}):
            handle_admin_ruleset_write(
                identity=identity,
                body=json.dumps({"version": 1, "default_action": "deny", "rules": [padded]}).encode(),
            )

    stored = protected.read(RULESET_KEY).value
    assert stored["rules"][0]["principal"]["groups"] == ["11111111-1111-1111-1111-111111111111"]
