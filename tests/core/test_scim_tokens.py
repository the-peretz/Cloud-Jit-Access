"""``src.core.scim_tokens.consume_bucket_token`` -- the SCIM token bucket
algorithm (read, refill math, capacity clamp, race retry).

Mirrors ``tests/api/test_rate_limit.py``'s ``TestTokenBucket`` /
``TestConcurrencyControl`` suites for the api_keys bucket, adapted to the
scim_tokens table/writer: same fixture shape (moto-backed DynamoDB table,
``dynamo.reset_dynamodb()`` around the test), same behavioral assertions
(full bucket on first consume, exhaustion denies, refill over time, capacity
clamp, corrupt row denied, unknown token denied, lost-race retry). This
module exercises ``src.core.scim_tokens.consume_bucket_token`` directly
(the core algorithm), not the ``src.api.rate_limit.consume_scim_token``
pass-through -- that thin wrapper is covered separately in
``tests/api/test_rate_limit.py``.
"""

from datetime import datetime, timedelta, timezone
from decimal import Decimal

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


class TestTokenBucket:
    def test_first_request_is_allowed(self, table):
        assert scim_tokens.consume_bucket_token("t1", now=NOW, capacity=100, refill_per_second=10.0) is True

    def test_burst_up_to_capacity_is_allowed(self, table):
        assert all(
            scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=10.0) for _ in range(5)
        )

    def test_request_beyond_capacity_is_denied(self, table):
        for _ in range(5):
            scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=10.0)
        assert scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=10.0) is False

    def test_tokens_refill_over_time(self, table):
        for _ in range(5):
            scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=1.0)
        assert scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=1.0) is False
        later = NOW + timedelta(seconds=3)
        assert scim_tokens.consume_bucket_token("t1", now=later, capacity=5, refill_per_second=1.0) is True

    def test_refill_never_exceeds_capacity(self, table):
        scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=10.0)
        far_future = NOW + timedelta(hours=1)
        for _ in range(5):
            assert scim_tokens.consume_bucket_token("t1", now=far_future, capacity=5, refill_per_second=10.0) is True
        assert scim_tokens.consume_bucket_token("t1", now=far_future, capacity=5, refill_per_second=10.0) is False

    def test_buckets_are_independent_per_token(self, table):
        from src.services.dynamo import _get_dynamodb
        from src.config import get_table_name

        _get_dynamodb().Table(get_table_name("scim_tokens")).put_item(Item={"token_id": "t2", "revoked": False})
        for _ in range(5):
            scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=10.0)
        assert scim_tokens.consume_bucket_token("t1", now=NOW, capacity=5, refill_per_second=10.0) is False
        assert scim_tokens.consume_bucket_token("t2", now=NOW, capacity=5, refill_per_second=10.0) is True

    def test_unknown_token_is_denied(self, table):
        assert scim_tokens.consume_bucket_token("nope", now=NOW, capacity=100, refill_per_second=10.0) is False

    def test_a_corrupt_bucket_row_is_denied_not_treated_as_fresh(self, table):
        """Mutation-mindset: a non-numeric bucket_tokens/bucket_updated_at (a
        crafted or corrupted row) must not fall through to 'no bucket state
        yet -> full capacity'. That direction (treat corrupt as trustworthy)
        would let a broken row silently grant a full new bucket forever."""
        from src.services.dynamo import _get_dynamodb
        from src.config import get_table_name

        _get_dynamodb().Table(get_table_name("scim_tokens")).update_item(
            Key={"token_id": "t1"},
            UpdateExpression="SET bucket_tokens = :t, bucket_updated_at = :u",
            ExpressionAttributeValues={":t": "not-a-number", ":u": "also-not-a-number"},
        )
        assert scim_tokens.consume_bucket_token("t1", now=NOW, capacity=100, refill_per_second=10.0) is False


class TestConcurrencyControl:
    """Mirrors ``tests/api/test_rate_limit.py::TestConcurrencyControl`` --
    the ConditionExpression must key on the STORED TOKEN COUNT, not only the
    timestamp, or an intervening write with a colliding timestamp could
    double-spend a token. See ``dynamo.write_api_key_bucket_tokens``'s
    docstring (mirrored verbatim by ``write_scim_token_bucket_tokens``) for
    the full argument.
    """

    def test_an_intervening_write_with_a_colliding_timestamp_is_not_allowed_to_double_spend(self, table):
        scim_tokens.consume_bucket_token("t1", now=NOW, capacity=2, refill_per_second=10.0)  # tokens: 2 -> 1

        from src.services import dynamo as dynamo_module
        from src.config import get_table_name

        real_writer = dynamo_module.write_scim_token_bucket_tokens
        calls = []

        def racing_writer(*args, **kwargs):
            if not calls:
                racer_table = dynamo_module._get_dynamodb().Table(get_table_name("scim_tokens"))
                racer_table.update_item(
                    Key={"token_id": "t1"},
                    UpdateExpression="SET bucket_tokens = :t, bucket_updated_at = :u",
                    ConditionExpression="attribute_exists(token_id)",
                    ExpressionAttributeValues={":t": Decimal(0), ":u": Decimal(str(NOW.timestamp()))},
                )
            calls.append((args, kwargs))
            return real_writer(*args, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(dynamo_module, "write_scim_token_bucket_tokens", side_effect=racing_writer):
            result = scim_tokens.consume_bucket_token("t1", now=NOW, capacity=2, refill_per_second=10.0)

        assert result is False, (
            "a racing consume whose write collides on timestamp must not be "
            "allowed to double-spend -- the ConditionExpression must key on "
            "the token count (which changes every write), not only the "
            "timestamp (which cannot distinguish a colliding intervening "
            "write from no write at all)"
        )
        assert len(calls) == 1
        write_kwargs = calls[0][1]
        assert write_kwargs["expected_tokens"] == Decimal("1.0"), (
            "the write must have been attempted with the PRE-race expected "
            "token count (1.0), proving it was evaluated against the row "
            "this call itself read, not the racer's post-race state"
        )


class TestNoCredentialMaterialInLogs:
    def test_a_corrupt_row_logs_with_the_scim_rate_limit_prefix(self, table, caplog):
        """token_id itself is not secret (the bearer secret is a separate
        component per src/api/scim/tokens.py's SCIM_TOKEN_PREFIX contract),
        but the log line is checked to stay on the "scim rate limit" prefix
        the brief specifies, not a generic/leaky message. Drives the
        corrupt-row branch specifically (rather than a plain exhaustion,
        which never logs at all) so this test actually exercises a log call
        instead of vacuously passing over an empty ``caplog.records``."""
        import logging

        from src.config import get_table_name
        from src.services.dynamo import _get_dynamodb

        _get_dynamodb().Table(get_table_name("scim_tokens")).update_item(
            Key={"token_id": "t1"},
            UpdateExpression="SET bucket_tokens = :t, bucket_updated_at = :u",
            ExpressionAttributeValues={":t": "not-a-number", ":u": "also-not-a-number"},
        )
        with caplog.at_level(logging.WARNING):
            scim_tokens.consume_bucket_token("t1", now=NOW, capacity=1, refill_per_second=10.0)

        assert len(caplog.records) >= 1, "expected the corrupt-row branch to log a warning"
        for record in caplog.records:
            assert record.getMessage().startswith("scim rate limit")


# --- last_used (hourly, best effort) -----------------------------------------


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
