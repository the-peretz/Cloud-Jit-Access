"""Existence-based tombstones (design spec 2026-08-25, section 3.9).

The entire contract under test: any row at the key means denied, regardless
of what that row's attributes say -- see src/services/tombstones.py's module
docstring. Four properties, each proven a distinct way:

  1. existence-is-denial even when the row's own attributes claim otherwise
     ({"revoked": False}) -- moto-backed, behavioral.
  2. ConsistentRead=True is actually passed on every GetItem -- asserted on
     call kwargs against a patched seam, since moto accepts the flag
     silently and can never prove it was passed.
  3. replace-tolerance: writing a tombstone twice for the same key succeeds
     both times and the row still reads as tombstoned -- moto-backed.
  4. every one of the four public functions raises ValueError on a
     blank/non-string id BEFORE any DynamoDB call is made -- no caller may
     depend on the backend to catch this. Confirmed empirically: moto's
     get_item fails OPEN for a None key (returns no Item, i.e. "not
     tombstoned", rather than raising) and only raises for an empty string
     -- and even that raise is an opaque botocore ClientError, not this
     module's own clear ValueError naming the bad argument.
"""

from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def dynamodb():
    import boto3
    from moto import mock_aws

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-grant-tombstones",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName="test-token-family-tombstones",
            KeySchema=[{"AttributeName": "family_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "family_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import tombstones

        tombstones.reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1")
        tombstones.reset_dynamodb()


@pytest.fixture(autouse=True)
def _table_env(monkeypatch):
    monkeypatch.setenv("GRANT_TOMBSTONES_TABLE", "test-grant-tombstones")
    monkeypatch.setenv("TOKEN_FAMILY_TOMBSTONES_TABLE", "test-token-family-tombstones")


class TestGrantTombstoneExistenceBehavior:
    def test_no_row_is_not_tombstoned(self, dynamodb):
        from src.services.tombstones import is_grant_tombstoned

        assert is_grant_tombstoned("req-never-touched") is False

    def test_tombstone_grant_then_is_grant_tombstoned_is_true(self, dynamodb):
        from src.services.tombstones import is_grant_tombstoned, tombstone_grant

        tombstone_grant("req-1", reason="revoked by U-ADMIN")

        assert is_grant_tombstoned("req-1") is True

    def test_existence_is_denial_even_when_the_row_claims_not_revoked(self, dynamodb):
        """The security invariant: a row's attributes are never consulted.

        Hand-write a row that explicitly says {"revoked": False} -- bypassing
        tombstone_grant entirely -- and prove is_grant_tombstoned still
        returns True purely because a row exists at the key.
        """
        from src.config import get_table_name
        from src.services.tombstones import is_grant_tombstoned

        dynamodb.Table(get_table_name("grant_tombstones")).put_item(Item={"request_id": "req-2", "revoked": False})

        assert is_grant_tombstoned("req-2") is True

    def test_replace_tolerant_double_tombstone_succeeds_and_stays_tombstoned(self, dynamodb):
        from src.services.tombstones import is_grant_tombstoned, tombstone_grant

        tombstone_grant("req-3", reason="first reason")
        tombstone_grant("req-3", reason="second reason")  # must not raise

        assert is_grant_tombstoned("req-3") is True

    def test_tombstone_grant_writes_no_ttl_shaped_attribute(self, dynamodb):
        """Load-bearing per the module docstring / agent_vending.tf: a TTL
        attribute here would let DynamoDB's background expiry resurrect a
        deliberately-revoked grant.
        """
        from src.config import get_table_name
        from src.services.tombstones import tombstone_grant

        tombstone_grant("req-4", reason="revoked by U-ADMIN")

        item = dynamodb.Table(get_table_name("grant_tombstones")).get_item(Key={"request_id": "req-4"})["Item"]
        assert "ttl" not in item
        assert "expires_at" not in item
        assert item["reason"] == "revoked by U-ADMIN"
        assert item["tombstoned_at"]


class TestTokenFamilyTombstoneExistenceBehavior:
    def test_no_row_is_not_tombstoned(self, dynamodb):
        from src.services.tombstones import is_token_family_tombstoned

        assert is_token_family_tombstoned("family-never-touched") is False

    def test_tombstone_token_family_then_is_token_family_tombstoned_is_true(self, dynamodb):
        from src.services.tombstones import is_token_family_tombstoned, tombstone_token_family

        tombstone_token_family("family-1", reason="employee departed")

        assert is_token_family_tombstoned("family-1") is True

    def test_existence_is_denial_even_when_the_row_claims_not_revoked(self, dynamodb):
        from src.config import get_table_name
        from src.services.tombstones import is_token_family_tombstoned

        dynamodb.Table(get_table_name("token_family_tombstones")).put_item(
            Item={"family_id": "family-2", "revoked": False}
        )

        assert is_token_family_tombstoned("family-2") is True

    def test_replace_tolerant_double_tombstone_succeeds_and_stays_tombstoned(self, dynamodb):
        from src.services.tombstones import is_token_family_tombstoned, tombstone_token_family

        tombstone_token_family("family-3", reason="first reason")
        tombstone_token_family("family-3", reason="second reason")  # must not raise

        assert is_token_family_tombstoned("family-3") is True


class TestConsistentReadIsAlwaysPassed:
    """moto accepts ConsistentRead silently either way, so it can never prove
    the flag was actually sent. Patch the module's own dynamodb seam and
    assert the kwarg on the call instead.
    """

    def test_is_grant_tombstoned_passes_consistent_read_true(self):
        from src.services.tombstones import is_grant_tombstoned

        mock_dynamodb = MagicMock()
        mock_dynamodb.Table.return_value.get_item.return_value = {}

        with patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb):
            result = is_grant_tombstoned("req-x")

        assert result is False
        _, kwargs = mock_dynamodb.Table.return_value.get_item.call_args
        assert kwargs["ConsistentRead"] is True
        assert kwargs["Key"] == {"request_id": "req-x"}

    def test_is_token_family_tombstoned_passes_consistent_read_true(self):
        from src.services.tombstones import is_token_family_tombstoned

        mock_dynamodb = MagicMock()
        mock_dynamodb.Table.return_value.get_item.return_value = {"Item": {"family_id": "family-x"}}

        with patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb):
            result = is_token_family_tombstoned("family-x")

        assert result is True
        _, kwargs = mock_dynamodb.Table.return_value.get_item.call_args
        assert kwargs["ConsistentRead"] is True
        assert kwargs["Key"] == {"family_id": "family-x"}


class TestPutItemHasNoConditionExpression:
    """Replace-tolerance is a promise about the DynamoDB call shape, not just
    an observed outcome: assert put_item is called with no
    ConditionExpression at all (a plain, unconditional PutItem), matching the
    module docstring's "no attribute_not_exists condition" claim.
    """

    def test_tombstone_grant_put_item_has_no_condition_expression(self):
        from src.services.tombstones import tombstone_grant

        mock_dynamodb = MagicMock()

        with patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb):
            tombstone_grant("req-y", reason="revoked by U-ADMIN")

        _, kwargs = mock_dynamodb.Table.return_value.put_item.call_args
        assert "ConditionExpression" not in kwargs
        assert kwargs["Item"]["request_id"] == "req-y"
        assert kwargs["Item"]["reason"] == "revoked by U-ADMIN"
        assert "ttl" not in kwargs["Item"]

    def test_tombstone_token_family_put_item_has_no_condition_expression(self):
        from src.services.tombstones import tombstone_token_family

        mock_dynamodb = MagicMock()

        with patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb):
            tombstone_token_family("family-y", reason="employee departed")

        _, kwargs = mock_dynamodb.Table.return_value.put_item.call_args
        assert "ConditionExpression" not in kwargs
        assert kwargs["Item"]["family_id"] == "family-y"
        assert kwargs["Item"]["reason"] == "employee departed"
        assert "ttl" not in kwargs["Item"]


class TestIdGuardsRaiseBeforeAnyDynamoDBCall:
    """Coordinator carry-item (Task 16 review round): no caller may depend on
    the backend to validate an id. moto's get_item fails OPEN for a None key
    (see the module docstring's "Confirmed empirically" note) -- a fail-open
    shape that must never be the only thing standing between a caller's bug
    and a false "not tombstoned" answer.

    Each case patches _get_dynamodb to a MagicMock and asserts BOTH that
    ValueError is raised AND that the mock was never touched -- proving the
    guard runs strictly before any DynamoDB call, not just before a
    particular one.
    """

    @pytest.mark.parametrize("bad_id", [None, "", 123, 1.5, [], {}, ["req-1"]])
    def test_tombstone_grant_rejects_bad_request_id(self, bad_id):
        from src.services.tombstones import tombstone_grant

        mock_dynamodb = MagicMock()
        with (
            patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb),
            pytest.raises(ValueError, match="request_id"),
        ):
            tombstone_grant(bad_id, reason="revoked by U-ADMIN")

        mock_dynamodb.Table.assert_not_called()

    @pytest.mark.parametrize("bad_id", [None, "", 123, 1.5, [], {}, ["req-1"]])
    def test_is_grant_tombstoned_rejects_bad_request_id(self, bad_id):
        from src.services.tombstones import is_grant_tombstoned

        mock_dynamodb = MagicMock()
        with (
            patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb),
            pytest.raises(ValueError, match="request_id"),
        ):
            is_grant_tombstoned(bad_id)

        mock_dynamodb.Table.assert_not_called()

    @pytest.mark.parametrize("bad_id", [None, "", 123, 1.5, [], {}, ["family-1"]])
    def test_tombstone_token_family_rejects_bad_family_id(self, bad_id):
        from src.services.tombstones import tombstone_token_family

        mock_dynamodb = MagicMock()
        with (
            patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb),
            pytest.raises(ValueError, match="family_id"),
        ):
            tombstone_token_family(bad_id, reason="employee departed")

        mock_dynamodb.Table.assert_not_called()

    @pytest.mark.parametrize("bad_id", [None, "", 123, 1.5, [], {}, ["family-1"]])
    def test_is_token_family_tombstoned_rejects_bad_family_id(self, bad_id):
        from src.services.tombstones import is_token_family_tombstoned

        mock_dynamodb = MagicMock()
        with (
            patch("src.services.tombstones._get_dynamodb", return_value=mock_dynamodb),
            pytest.raises(ValueError, match="family_id"),
        ):
            is_token_family_tombstoned(bad_id)

        mock_dynamodb.Table.assert_not_called()

    def test_a_well_formed_id_passes_the_guard_and_reaches_dynamodb(self, dynamodb):
        """Sanity check the guard isn't overzealous: a normal string id still
        works end-to-end against moto, for both tables and both directions.
        """
        from src.services.tombstones import (
            is_grant_tombstoned,
            is_token_family_tombstoned,
            tombstone_grant,
            tombstone_token_family,
        )

        tombstone_grant("req-well-formed", reason="revoked by U-ADMIN")
        assert is_grant_tombstoned("req-well-formed") is True

        tombstone_token_family("family-well-formed", reason="employee departed")
        assert is_token_family_tombstoned("family-well-formed") is True
