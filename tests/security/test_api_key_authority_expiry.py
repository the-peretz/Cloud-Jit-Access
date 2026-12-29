"""90-day expiry in the boundary API-key authority (both tables)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.api.keys import generate_key
from src.security.api_key_authority import authenticate, handle
from tests.security.test_api_key_authority_roles import admin, event, mint

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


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
        with patch("src.security.api_key_authority._utc_now", return_value=NOW):
            yield db
    reset_dynamodb()


def seed(tables, table, created_at="__now__", **extra):
    key = generate_key()
    row = {
        "key_id": key.key_id,
        "owner_email": "dana@example.com",
        "scopes": ["requests:create"],
        "salt": key.salt,
        "hashed_secret": key.hashed_secret,
        "revoked": False,
        **extra,
    }
    if created_at == "__now__":
        row["created_at"] = NOW.isoformat()
    elif created_at is not None:
        row["created_at"] = created_at
    tables.Table(table).put_item(Item=row)
    return key


def days_ago(n):
    return (NOW - timedelta(days=n)).isoformat()


def test_fresh_protected_key_authenticates(tables):
    key = seed(tables, "protected-keys")
    assert authenticate(key.full_key) is not None


def test_protected_key_older_than_90_days_is_refused(tables):
    key = seed(tables, "protected-keys", created_at=days_ago(91))
    assert authenticate(key.full_key) is None


def test_legacy_row_without_expires_at_is_refused_after_90_days(tables):
    key = seed(tables, "legacy-keys", created_at=days_ago(91))
    assert authenticate(key.full_key) is None


def test_legacy_row_within_90_days_still_authenticates(tables):
    key = seed(tables, "legacy-keys", created_at=days_ago(10))
    assert authenticate(key.full_key) is not None


def test_row_without_created_at_is_refused(tables):
    assert authenticate(seed(tables, "protected-keys", created_at=None).full_key) is None
    assert authenticate(seed(tables, "legacy-keys", created_at=None).full_key) is None


def test_mint_stamps_expires_at_90_days_after_created_at(tables):
    body = json.loads(mint(admin())["body"])
    row = tables.Table("protected-keys").get_item(Key={"key_id": body["key_id"]})["Item"]
    assert datetime.fromisoformat(row["expires_at"]) - datetime.fromisoformat(row["created_at"]) == timedelta(days=90)
    assert body["expires_at"] == row["expires_at"]


def test_list_reports_effective_expiry_for_rows_without_the_field(tables):
    key = seed(tables, "legacy-keys", created_at="2026-12-01T00:00:00+00:00")
    items = json.loads(handle(event("GET"), admin())["body"])["api_keys"]
    item = next(i for i in items if i["key_id"] == key.key_id)
    assert item["expires_at"] == "2027-03-01T00:00:00+00:00"


def test_expired_key_refusal_logs_no_credential_material(tables, caplog):
    key = seed(tables, "protected-keys", created_at=days_ago(91))
    with caplog.at_level(logging.DEBUG):
        assert authenticate(key.full_key) is None
    assert "api key expired" in caplog.text
    assert all(key.key_id not in r.getMessage() for r in caplog.records if r.name == "src.security.api_key_authority")
    secret = key.full_key.split("_", 2)[-1]
    assert all(secret not in r.getMessage() and key.full_key not in r.getMessage() for r in caplog.records)
