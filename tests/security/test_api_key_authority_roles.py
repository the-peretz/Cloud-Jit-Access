"""API-key routes in the boundary: console role gate, creation cap, created_by."""

from __future__ import annotations

import dataclasses
import json

import boto3
import pytest
from moto import mock_aws
from src.security.api_key_authority import handle
from src.security.console_permissions import scopes_for_levels
from tests.support.web_assertions import AssertionMinter


@pytest.fixture
def tables(monkeypatch):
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


def human(email, **overrides):
    return dataclasses.replace(AssertionMinter.identity(None, email=email), **overrides)


def holder(level, **overrides):
    return human("dana@example.com", scopes=frozenset(scopes_for_levels({"api_keys": level})), **overrides)


def admin():
    return human("admin@example.com", is_admin=True)


def event(method, body=None, path="/v1/api-keys"):
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "requestContext": {"http": {"method": method, "path": path}},
        "body": json.dumps(body) if body is not None else "",
    }


def scan(tables):
    return tables.Table("protected-keys").scan()["Items"] + tables.Table("legacy-keys").scan()["Items"]


def listed(tables):
    return json.loads(handle(event("GET"), admin())["body"])["api_keys"]


def mint(who, owner="dana@example.com", scopes=("requests:create",)):
    return handle(event("POST", {"owner_email": owner, "scopes": list(scopes)}), who)


@pytest.mark.parametrize(
    "level,get,post,delete", [("none", 403, 403, 403), ("read", 200, 403, 403), ("edit", 200, 201, 204)]
)
def test_role_holder_level_matrix(tables, level, get, post, delete):
    seed = json.loads(mint(admin(), owner="dana@example.com")["body"])
    who = holder(level)
    assert handle(event("GET"), who)["statusCode"] == get
    assert mint(who)["statusCode"] == post
    assert handle(event("DELETE", path=f"/v1/api-keys/{seed['key_id']}"), who)["statusCode"] == delete
    assert handle(event("PUT"), who)["statusCode"] == 403


@pytest.mark.parametrize(
    "scope,status",
    [("approvals:write", 403), ("config:write", 403), ("audit:read", 403), ("console:api_keys:edit", 400)],
)
def test_role_holder_cannot_mint_a_forbidden_scope(tables, scope, status):
    r = mint(holder("edit"), scopes=["requests:read", scope])
    assert r["statusCode"] == status
    assert scan(tables) == []


def test_role_holder_forbidden_scope_message(tables):
    r = mint(holder("edit"), scopes=["approvals:write"])
    assert r["statusCode"] == 403
    assert json.loads(r["body"])["code"] == "not_authorized"
    assert "Only full administrators can create keys for another owner" in json.loads(r["body"])["message"]


def test_admin_cannot_mint_a_console_scope(tables):
    assert mint(admin(), scopes=["console:api_keys:edit"])["statusCode"] == 400
    assert scan(tables) == []


def test_role_holder_cannot_mint_for_someone_else(tables):
    r = mint(holder("edit"), owner="other@example.com")
    assert r["statusCode"] == 403
    assert scan(tables) == []


def test_role_holder_owner_match_ignores_case(tables):
    assert mint(holder("edit"), owner=" Dana@Example.com ")["statusCode"] == 201


def test_role_holder_owner_is_stored_canonically(tables):
    assert mint(holder("edit"), owner=" Dana@Example.COM ")["statusCode"] == 201
    assert [i["owner_email"] for i in scan(tables)] == ["dana@example.com"]


def test_admin_owner_spelling_is_kept(tables):
    assert mint(admin(), owner="Someone@Example.COM")["statusCode"] == 201
    assert [i["owner_email"] for i in scan(tables)] == ["Someone@Example.COM"]


def test_created_by_is_recorded_and_listed(tables):
    r = mint(holder("edit"))
    assert json.loads(r["body"])["created_by"] == "dana@example.com"
    assert listed(tables)[0]["created_by"] == "dana@example.com"


def test_admin_mint_records_the_admin_as_created_by(tables):
    r = mint(admin(), owner="someone@example.com", scopes=["config:write", "requests:read"])
    assert r["statusCode"] == 201
    assert json.loads(r["body"])["created_by"] == "admin@example.com"
    assert scan(tables)[0]["created_by"] == "admin@example.com"


def test_role_holder_lists_admin_keys_without_secrets(tables):
    mint(admin(), owner="admin@example.com")
    r = handle(event("GET"), holder("read"))
    items = json.loads(r["body"])["api_keys"]
    assert len(items) == 1
    assert not {"salt", "hashed_secret", "api_key"} & set(items[0])
    assert "salt" not in r["body"] and "hashed_secret" not in r["body"]


def _seed(tables, key_id, owner, *, legacy=False, **extra):
    record = {"key_id": key_id, "revoked": False, "scopes": ["requests:read"], **extra}
    if owner is not None:
        record["owner_email"] = owner
    tables.Table("legacy-keys" if legacy else "protected-keys").put_item(Item=record)


def _delete(key_id, who):
    return handle(event("DELETE", path=f"/v1/api-keys/{key_id}"), who)


def _revoked(tables, key_id, *, legacy=False):
    table = tables.Table("legacy-keys" if legacy else "protected-keys")
    return table.get_item(Key={"key_id": key_id})["Item"]["revoked"]


@pytest.fixture
def events(monkeypatch):
    from src.security import api_key_authority

    captured = []
    monkeypatch.setattr(api_key_authority, "emit", lambda **kw: captured.append(kw))
    return captured


def test_role_holder_revokes_a_key_they_own(tables, events):
    seed = json.loads(mint(holder("edit"))["body"])
    assert _delete(seed["key_id"], holder("edit"))["statusCode"] == 204
    assert _revoked(tables, seed["key_id"]) is True
    assert events[-1]["action"] == "api_key.revoked" and events[-1]["actor"] == "dana@example.com"


@pytest.mark.parametrize("owner", ["Dana@Example.COM", "  dana@example.com  "])
def test_role_holder_ownership_ignores_case_and_spaces(tables, events, owner):
    _seed(tables, "a" * 16, owner)
    assert _delete("a" * 16, holder("edit"))["statusCode"] == 204
    assert _revoked(tables, "a" * 16) is True


def test_role_holder_cannot_revoke_an_admin_owned_key(tables, events):
    seed = json.loads(mint(admin(), owner="admin@example.com")["body"])
    r = _delete(seed["key_id"], holder("edit"))
    assert r["statusCode"] == 403
    body = json.loads(r["body"])
    assert body["code"] == "not_authorized"
    assert body["message"] == "Only full administrators can revoke keys owned by someone else"
    assert _revoked(tables, seed["key_id"]) is False
    assert not [e for e in events if e["action"] == "api_key.revoked"]


def test_role_holder_cannot_revoke_another_role_holders_key(tables, events):
    other = human("sam@example.com", scopes=holder("edit").scopes)
    seed = json.loads(mint(other, owner="sam@example.com")["body"])
    assert _delete(seed["key_id"], holder("edit"))["statusCode"] == 403
    assert _revoked(tables, seed["key_id"]) is False
    assert not [e for e in events if e["action"] == "api_key.revoked"]


def test_role_holder_legacy_record_owned_by_someone_else_is_refused(tables, events):
    _seed(tables, "b" * 16, "other@example.com", legacy=True)
    assert _delete("b" * 16, holder("edit"))["statusCode"] == 403
    assert _revoked(tables, "b" * 16, legacy=True) is False
    assert not [e for e in events if e["action"] == "api_key.revoked"]


def test_role_holder_revokes_their_own_legacy_record(tables, events):
    _seed(tables, "b" * 16, "dana@example.com", legacy=True)
    assert _delete("b" * 16, holder("edit"))["statusCode"] == 204
    assert _revoked(tables, "b" * 16, legacy=True) is True


def test_role_holder_protected_record_wins_over_an_owned_legacy_shadow(tables, events):
    _seed(tables, "c" * 16, "admin@example.com")
    _seed(tables, "c" * 16, "dana@example.com", legacy=True)
    assert _delete("c" * 16, holder("edit"))["statusCode"] == 403
    assert _revoked(tables, "c" * 16) is False
    assert _revoked(tables, "c" * 16, legacy=True) is False


@pytest.mark.parametrize("owner", [None, "", "   ", 7])
def test_role_holder_cannot_revoke_a_record_without_a_usable_owner(tables, events, owner):
    _seed(tables, "d" * 16, None)
    if owner is not None:
        tables.Table("protected-keys").update_item(
            Key={"key_id": "d" * 16},
            UpdateExpression="SET owner_email = :o",
            ExpressionAttributeValues={":o": owner},
        )
    assert _delete("d" * 16, holder("edit"))["statusCode"] == 403
    assert _revoked(tables, "d" * 16) is False
    assert not [e for e in events if e["action"] == "api_key.revoked"]


def test_role_holder_without_an_email_owns_nothing(tables, events):
    _seed(tables, "e" * 16, "")
    who = human("", scopes=holder("edit").scopes)
    assert _delete("e" * 16, who)["statusCode"] == 403
    assert _revoked(tables, "e" * 16) is False


def test_admin_revokes_any_key(tables, events):
    mine = json.loads(mint(admin(), owner="admin@example.com")["body"])
    theirs = json.loads(mint(admin(), owner="someone@example.com")["body"])
    assert _delete(mine["key_id"], admin())["statusCode"] == 204
    assert _delete(theirs["key_id"], admin())["statusCode"] == 204
    assert _revoked(tables, mine["key_id"]) and _revoked(tables, theirs["key_id"])


def test_role_holder_unknown_and_invalid_key_ids_are_404(tables, events):
    assert _delete("f" * 16, holder("edit"))["statusCode"] == 404
    assert _delete("not-a-valid-id", holder("edit"))["statusCode"] == 404


@pytest.mark.parametrize("who", ["api_key_with_console_scopes", "mcp_holder", "agent_holder"])
def test_non_console_identities_with_console_scopes_are_refused(tables, who):
    overrides = {
        "api_key_with_console_scopes": {"actor_type": "api_key"},
        "mcp_holder": {"actor_type": "mcp", "first_party": False},
        "agent_holder": {"agent_context": True},
    }[who]
    ident = holder("edit", **overrides)
    assert handle(event("GET"), ident)["statusCode"] == 403
    assert mint(ident)["statusCode"] == 403
    assert scan(tables) == []
