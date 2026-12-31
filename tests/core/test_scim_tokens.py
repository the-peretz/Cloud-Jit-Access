"""``src.core.scim_tokens`` -- recording when a SCIM token was last used."""

from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from src.core import scim_tokens

NOW = datetime(2026, 8, 17, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setenv("SCIM_TOKENS_TABLE", "CloudAccess-ScimTokens")
    with mock_aws():
        client = boto3.resource("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="CloudAccess-ScimTokens",
            KeySchema=[{"AttributeName": "token_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "token_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.Table("CloudAccess-ScimTokens").put_item(Item={"token_id": "t1", "revoked": False})
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


def test_fresh_last_used_skips_the_write_entirely(monkeypatch):
    from src.services import dynamo

    calls = []
    monkeypatch.setattr(dynamo, "touch_scim_token_last_used", lambda *a, **k: calls.append(1) or True)

    fresh = (NOW - timedelta(minutes=59)).isoformat()
    assert scim_tokens.touch_scim_token_record_last_used("t", last_used=fresh, now=NOW) is False
    assert calls == []


@pytest.mark.parametrize("last_used", [None, "garbage", "2026-08-17T11:00:00", 5])
def test_unusable_last_used_writes(monkeypatch, last_used):
    from src.services import dynamo

    seen = {}

    def fake(token_id, *, now_iso, cutoff_iso):
        seen.update(token_id=token_id, now_iso=now_iso, cutoff_iso=cutoff_iso)
        return True

    monkeypatch.setattr(dynamo, "touch_scim_token_last_used", fake)
    assert scim_tokens.touch_scim_token_record_last_used("t", last_used=last_used, now=NOW) is True
    assert seen["cutoff_iso"] == (NOW - timedelta(hours=1)).isoformat()
    assert seen["now_iso"] == NOW.isoformat()


def test_stale_last_used_writes_with_a_one_hour_cutoff(monkeypatch):
    from src.services import dynamo

    seen = {}
    monkeypatch.setattr(dynamo, "touch_scim_token_last_used", lambda t, **k: seen.update(k) or False)
    stale = (NOW - timedelta(hours=2)).isoformat()
    assert scim_tokens.touch_scim_token_record_last_used("t", last_used=stale, now=NOW) is False
    assert seen["cutoff_iso"] == (NOW - timedelta(hours=1)).isoformat()


def test_the_dynamo_writer_sets_only_last_used_and_returns_nothing_from_the_row(table):
    from src.services import dynamo

    table = boto3.resource("dynamodb", region_name="us-east-1").Table("CloudAccess-ScimTokens")

    table.put_item(Item={"token_id": "tok", "revoked": False})
    assert dynamo.touch_scim_token_last_used(
        "tok", now_iso=NOW.isoformat(), cutoff_iso=(NOW - timedelta(hours=1)).isoformat()
    )
    assert table.get_item(Key={"token_id": "tok"})["Item"]["last_used"] == NOW.isoformat()
    # Throttled: a second call inside the window does not write.
    assert not dynamo.touch_scim_token_last_used(
        "tok", now_iso=NOW.isoformat(), cutoff_iso=(NOW - timedelta(hours=1)).isoformat()
    )
    # Unknown token: condition fails, no row is created.
    assert not dynamo.touch_scim_token_last_used("nope", now_iso=NOW.isoformat(), cutoff_iso=NOW.isoformat())
    assert "Item" not in table.get_item(Key={"token_id": "nope"})


def test_the_last_used_writer_uses_the_bounded_ack_client(monkeypatch):
    from unittest.mock import MagicMock

    from src.security.deadline import ack_client_config
    from src.services import dynamo

    seen = {}

    def fake_resource(*args, **kwargs):
        seen.update(kwargs)
        return MagicMock()

    dynamo.reset_dynamodb()
    monkeypatch.setattr(dynamo.boto3, "resource", fake_resource)
    try:
        dynamo.touch_scim_token_last_used("tok", now_iso=NOW.isoformat(), cutoff_iso=NOW.isoformat())
    finally:
        dynamo.reset_dynamodb()
    config = seen["config"]
    assert config.connect_timeout == ack_client_config().connect_timeout <= 0.5
    assert config.read_timeout == ack_client_config().read_timeout <= 1.0
    assert config.retries["total_max_attempts"] == 1
