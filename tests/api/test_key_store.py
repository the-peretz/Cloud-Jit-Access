from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.api import key_store, keys


@pytest.fixture
def api_keys_table(monkeypatch):
    monkeypatch.setenv("API_KEYS_TABLE", "CloudAccess-ApiKeys")
    with mock_aws():
        boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="CloudAccess-ApiKeys",
            KeySchema=[{"AttributeName": "key_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "key_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


@pytest.fixture(autouse=True)
def stub_audit():
    with patch("src.api.key_store.emit") as mock:  # reconciled Task 1: was record_event
        yield mock


class TestCreateApiKey:
    def test_returns_full_key_once_and_record_without_secret(self, api_keys_table):
        record, full_key = key_store.create_api_key(
            "agent@acme.example", ["requests:create"], created_by="admin@acme.example"
        )
        assert full_key.startswith("cab_")
        assert record["key_id"] == keys.parse_key(full_key)[0]
        assert "hashed_secret" not in record
        assert "salt" not in record
        assert record["owner_email"] == "agent@acme.example"
        assert record["scopes"] == ["requests:create"]
        assert record["revoked"] is False

    def test_stores_only_the_digest_not_the_secret(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, secret = keys.parse_key(full_key)
        stored = key_store.get_api_key(key_id)
        assert secret not in str(stored)
        assert stored["hashed_secret"] == keys.hash_secret(secret, stored["salt"])

    def test_rejects_unknown_scope(self, api_keys_table):
        with pytest.raises(ValueError, match="unknown scope"):
            key_store.create_api_key("a@acme.example", ["root"], created_by="admin@acme.example")

    def test_audits_creation_without_the_secret(self, api_keys_table, stub_audit):
        record, full_key = key_store.create_api_key(
            "a@acme.example", ["requests:read"], created_by="admin@acme.example"
        )
        stub_audit.assert_called_once()
        kwargs = stub_audit.call_args.kwargs
        assert kwargs["action"] == "api_key.created"
        assert kwargs["actor"] == "admin@acme.example"
        assert kwargs["actor_type"] == "user"
        assert full_key not in str(kwargs)


class TestAuthenticate:
    def test_accepts_a_valid_key_and_returns_owner_and_scopes(self, api_keys_table):
        _, full_key = key_store.create_api_key(
            "agent@acme.example",
            ["requests:create", "requests:read"],
            created_by="admin@acme.example",
        )
        record = key_store.authenticate(full_key)
        assert record is not None
        assert record["owner_email"] == "agent@acme.example"
        assert record["scopes"] == ["requests:create", "requests:read"]

    def test_rejects_a_tampered_secret(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, _ = keys.parse_key(full_key)
        assert key_store.authenticate(f"cab_{key_id}_tampered") is None

    def test_rejects_a_revoked_key(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, _ = keys.parse_key(full_key)
        assert key_store.revoke_api_key(key_id, revoked_by="admin@acme.example") is True
        assert key_store.authenticate(full_key) is None

    def test_rejects_unknown_key_id(self, api_keys_table):
        assert key_store.authenticate("cab_" + "0" * 16 + "_secret") is None

    def test_malformed_key_is_denied_without_a_dynamo_call(self, api_keys_table):
        with patch("src.api.key_store.get_api_key") as mock_get:
            assert key_store.authenticate("garbage") is None
            mock_get.assert_not_called()


class TestRevoke:
    def test_revoke_is_idempotent_and_audited(self, api_keys_table, stub_audit):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, _ = keys.parse_key(full_key)
        stub_audit.reset_mock()
        assert key_store.revoke_api_key(key_id, revoked_by="admin@acme.example") is True
        assert key_store.revoke_api_key(key_id, revoked_by="admin@acme.example") is False
        assert stub_audit.call_args_list[0].kwargs["action"] == "api_key.revoked"

    def test_revoking_unknown_key_returns_false(self, api_keys_table):
        assert key_store.revoke_api_key("0" * 16, revoked_by="admin@acme.example") is False


class TestListApiKeys:
    def test_list_never_leaks_hash_or_salt(self, api_keys_table):
        key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_store.create_api_key("b@acme.example", ["audit:read"], created_by="admin@acme.example")
        listed = key_store.list_api_keys()
        assert len(listed) == 2
        for record in listed:
            assert "hashed_secret" not in record
            assert "salt" not in record
            assert set(record) >= {"key_id", "owner_email", "scopes", "created_at", "revoked"}


class TestTouchLastUsed:
    def test_first_touch_writes(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, _ = keys.parse_key(full_key)
        assert key_store.touch_last_used(key_id) is True
        assert key_store.get_api_key(key_id)["last_used"]

    def test_second_touch_within_a_minute_is_throttled(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, _ = keys.parse_key(full_key)
        now = datetime(2026, 8, 8, 12, 0, 0, tzinfo=timezone.utc)
        assert key_store.touch_last_used(key_id, now=now) is True
        assert key_store.touch_last_used(key_id, now=now + timedelta(seconds=30)) is False

    def test_touch_after_a_minute_writes_again(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        key_id, _ = keys.parse_key(full_key)
        now = datetime(2026, 8, 8, 12, 0, 0, tzinfo=timezone.utc)
        assert key_store.touch_last_used(key_id, now=now) is True
        assert key_store.touch_last_used(key_id, now=now + timedelta(seconds=61)) is True


def test_key_lifecycle_logs_omit_identifiers(api_keys_table, caplog):
    with caplog.at_level("INFO", logger=key_store.__name__):
        record, wire = key_store.create_api_key(
            "owner@acme.example", ["requests:create"], created_by="admin@acme.example"
        )
        assert key_store.revoke_api_key(record["key_id"], revoked_by="admin@acme.example")
    assert "api key revoked" in caplog.text
    for value in (record["key_id"], wire, "owner@acme.example", "admin@acme.example"):
        assert value not in caplog.text


class TestExpiry:
    def test_create_api_key_returns_expires_at(self, api_keys_table):
        record, full_key = key_store.create_api_key(
            "a@acme.example", ["requests:read"], created_by="admin@acme.example"
        )
        assert datetime.fromisoformat(record["expires_at"]) - datetime.fromisoformat(record["created_at"]) == timedelta(
            days=90
        )
        stored = key_store.get_api_key(keys.parse_key(full_key)[0])
        assert stored["expires_at"] == record["expires_at"]

    def test_key_store_refuses_a_key_older_than_90_days(self, api_keys_table):
        _, full_key = key_store.create_api_key("a@acme.example", ["requests:read"], created_by="admin@acme.example")
        assert key_store.authenticate(full_key) is not None
        later = datetime.now(timezone.utc) + timedelta(days=91)
        with patch("src.api.key_store._utc_now", return_value=later):
            assert key_store.authenticate(full_key) is None

    def test_key_store_refuses_a_row_without_created_at(self, api_keys_table):
        from src.services import dynamo

        generated = keys.generate_key()
        dynamo.put_api_key_item(
            {
                "key_id": generated.key_id,
                "salt": generated.salt,
                "hashed_secret": generated.hashed_secret,
                "owner_email": "a@acme.example",
                "scopes": ["requests:read"],
                "revoked": False,
            }
        )
        assert key_store.authenticate(generated.full_key) is None
