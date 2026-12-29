import json
from datetime import datetime, timezone
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

from src.api.keys import generate_key


@pytest.fixture
def stores(monkeypatch):
    from src.services.dynamo import reset_dynamodb

    reset_dynamodb()
    with mock_aws():
        monkeypatch.setenv("BOUNDARY_API_KEYS_TABLE", "protected-keys")
        monkeypatch.setenv("API_KEYS_TABLE", "legacy-keys")
        db = boto3.resource("dynamodb", region_name="us-east-1")
        for name in ("protected-keys", "legacy-keys"):
            db.create_table(
                TableName=name,
                KeySchema=[{"AttributeName": "key_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "key_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        yield db
    reset_dynamodb()


def human():
    return SimpleNamespace(
        actor_type="oauth_user", email="admin@example.com", is_admin=True, first_party=True, agent_context=False
    )


def event(method, path="/v1/api-keys", body=None):
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "requestContext": {"http": {"method": method, "path": path}},
        "body": json.dumps(body) if body is not None else "",
    }


def test_public_forgery_cannot_author_configuration(stores):
    from src.security import api_key_authority as authority

    key = generate_key()
    stores.Table("legacy-keys").put_item(
        Item={
            "key_id": key.key_id,
            "salt": key.salt,
            "hashed_secret": key.hashed_secret,
            "owner_email": "admin@example.com",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "scopes": ["requests:read", "config:write"],
            "first_party": True,
            "revoked": False,
        }
    )
    record = authority.authenticate(key.full_key)
    assert record is not None
    assert "config:write" not in record["scopes"]
    assert record["first_party"] is False


def test_human_admin_can_issue_use_and_revoke_protected_key(stores):
    from src.security import api_key_authority as authority

    result = authority.handle(
        event("POST", body={"owner_email": "admin@example.com", "scopes": ["config:write", "requests:read"]}), human()
    )
    assert result["statusCode"] == 201
    body = json.loads(result["body"])
    record = authority.authenticate(body["api_key"])
    assert record["scopes"] == ["config:write", "requests:read"]
    assert record["first_party"] is True
    assert "hashed_secret" not in body
    assert stores.Table("legacy-keys").scan()["Items"] == []
    assert authority.handle(event("DELETE", f"/v1/api-keys/{body['key_id']}"), human())["statusCode"] == 204
    assert authority.authenticate(body["api_key"]) is None


def test_public_shadow_cannot_override_protected_revocation(stores):
    from src.security import api_key_authority as authority

    key = generate_key()
    record = {
        "key_id": key.key_id,
        "salt": key.salt,
        "hashed_secret": key.hashed_secret,
        "owner_email": "admin@example.com",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scopes": ["config:write"],
        "first_party": True,
    }
    stores.Table("protected-keys").put_item(Item={**record, "revoked": True})
    stores.Table("legacy-keys").put_item(Item={**record, "revoked": False})
    assert authority.authenticate(key.full_key) is None


def test_api_key_cannot_mint_another_key(stores):
    from src.security import api_key_authority as authority

    identity = human()
    identity.actor_type = "api_key"
    identity.scopes = ("config:write", "approvals:write")
    result = authority.handle(
        event("POST", body={"owner_email": "admin@example.com", "scopes": ["config:write"]}), identity
    )
    assert result["statusCode"] == 403
    assert stores.Table("protected-keys").scan()["Items"] == []


def test_missing_protected_table_configuration_never_trusts_public_key(stores, monkeypatch):
    from src.security import api_key_authority as authority

    monkeypatch.delenv("BOUNDARY_API_KEYS_TABLE")
    with pytest.raises(KeyError, match="BOUNDARY_API_KEYS_TABLE"):
        authority.authenticate(generate_key().full_key)


def test_key_read_request_forwards_assertion_not_reusable_secret(stores, monkeypatch):
    from src.security import api_key_authority as authority
    from src import app_identity_boundary as app

    result = authority.handle(
        event("POST", body={"owner_email": "admin@example.com", "scopes": ["config:write", "requests:read"]}), human()
    )
    token = json.loads(result["body"])["api_key"]
    request = event("GET", "/v1/workflows")
    request["headers"] = {"authorization": f"Bearer {token}"}
    signed = []

    class Signer:
        def sign(self, assertion):
            signed.append(assertion)
            return "signed-proof"

    monkeypatch.setattr(app, "_get_web_signer", lambda: Signer())
    monkeypatch.setattr(app, "_forward_web", lambda forwarded: forwarded)
    forwarded = app.handle_web_request(request)
    assert "authorization" not in forwarded["headers"]
    assert token not in json.dumps(forwarded)
    assert signed[0].actor_type == "api_key"
    assert signed[0].audit_actor == json.loads(result["body"])["key_id"]


def test_general_lambda_refuses_direct_key_bearer(monkeypatch):
    from src.api import auth

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "general-api")
    monkeypatch.setattr(
        auth.key_store, "authenticate", lambda token: pytest.fail("raw key reached general authentication")
    )
    assert auth.authenticate_request("Bearer " + generate_key().full_key) is None


def test_protected_key_rate_limit_and_last_used(stores):
    from src.security import api_key_authority as authority

    result = authority.handle(
        event("POST", body={"owner_email": "admin@example.com", "scopes": ["requests:read"]}), human()
    )
    key_id = json.loads(result["body"])["key_id"]
    assert authority.consume_rate_limit(key_id)
    table = stores.Table("protected-keys")
    record = table.get_item(Key={"key_id": key_id})["Item"]
    assert record["last_used"]
    from decimal import Decimal
    import time

    table.update_item(
        Key={"key_id": key_id},
        UpdateExpression="SET bucket_tokens = :zero, bucket_updated_at = :future",
        ExpressionAttributeValues={":zero": Decimal(0), ":future": Decimal(str(time.time() + 60))},
    )
    assert authority.consume_rate_limit(key_id) is False


def test_rate_accounting_fault_preserves_existing_fail_open_behavior(stores, monkeypatch):
    from src.security import api_key_authority as authority
    from src.core import api_keys

    monkeypatch.setattr(
        api_keys,
        "consume_bucket_token",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("bucket unavailable")),
    )
    assert authority.consume_rate_limit("a" * 16)


def test_only_boundary_role_can_write_protected_keys():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "infrastructure/terraform"
    protected = (root / "boundary_api_keys.tf").read_text()
    assert "role = aws_iam_role.slack_boundary_exec.id" in protected
    assert "deletion_protection_enabled = true" in protected
    for file in root.glob("*.tf"):
        if file.name != "boundary_api_keys.tf":
            assert "aws_dynamodb_table.boundary_api_keys.arn" not in file.read_text(), file
    import re

    iam = (root / "iam.tf").read_text()
    statements = re.findall(r"Action\s*=\s*\[([^\]]+)\]\s*Resource\s*=\s*aws_dynamodb_table.api_keys.arn", iam)
    assert statements
    assert all("PutItem" not in s and "UpdateItem" not in s and "DeleteItem" not in s for s in statements)


def test_protected_key_scope_is_enforced_and_read_scope_is_explicit(stores):
    from src.security import api_key_authority as authority, web_ingress
    from src.security.admin_gate import require_admin, AdminWriteRefused

    for scopes, permitted in ((["config:write", "requests:read"], True), (["requests:read"], False)):
        result = authority.handle(event("POST", body={"owner_email": "admin@example.com", "scopes": scopes}), human())
        token = json.loads(result["body"])["api_key"]
        identity = web_ingress.authenticate_api_key(token)
        assert "requests:read" in identity.scopes
        if permitted:
            assert require_admin(identity) == "admin@example.com"
        else:
            with pytest.raises(AdminWriteRefused, match="config:write"):
                require_admin(identity)


def test_protected_key_signed_assertion_reaches_real_mcp_mount(stores, monkeypatch):
    from fastapi.testclient import TestClient
    from src.api import auth
    from src.api.app import create_app
    from src.security import api_key_authority as authority, web_ingress
    from tests.support.web_assertions import minting, install_assertion_hook

    result = authority.handle(
        event("POST", body={"owner_email": "admin@example.com", "scopes": ["requests:read"]}), human()
    )
    identity = web_ingress.authenticate_api_key(json.loads(result["body"])["api_key"])
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "general-api")
    with minting() as minter:
        monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier)
        with TestClient(create_app(), raise_server_exceptions=False) as client:
            install_assertion_hook(client, minter, identity)
            response = client.post(
                "/mcp",
                headers={"Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
    assert response.status_code == 200, response.text
    assert response.json()["result"]["tools"]


def test_legacy_write_removal_is_staged_without_protected_permission():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "infrastructure/terraform"
    policy = (
        (root / "boundary_api_keys.tf").read_text().split('resource "aws_iam_role_policy" "legacy_api_key_writes"')[1]
    )
    assert "var.api_key_authority_cutover_stage == 0 ? 1 : 0" in policy
    assert "aws_dynamodb_table.api_keys.arn" in policy
    assert "boundary_api_keys.arn" not in policy
    assert "depends_on = [aws_iam_role_policy.legacy_api_key_writes]" in (root / "iam.tf").read_text()
