"""``src/core/policy_store.py`` is thin delegation, and these tests pin that.

Two properties matter here and nothing else:

1. Every function delegates to a NAMED ``src.services.dynamo`` function (or to
   ``src.core.scim_store``) rather than touching boto3 itself -- the same shape
   ``src/core/scim_store.py`` and ``src/core/api_keys.py`` use.
2. The module never imports ``src/api/`` -- the SCIM write-side store lives at
   ``src/api/scim/store.py``, and ``tests/core/test_layering.py`` forbids core
   reaching into it. The reads eligibility needs are satisfied through
   ``src/core/scim_store.py`` instead.
"""

import pathlib
import re
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.core import policy_store
from src.services import dynamo


class TestScimReadsGoThroughCoreScimStore:
    def test_get_scim_user_by_email_uses_the_email_index_query(self):
        with patch(
            "src.core.policy_store.scim_store.get_user_record_by_email", return_value={"scim_id": "u-1"}
        ) as reader:
            assert policy_store.get_scim_user_by_email("a@acme.example") == {"scim_id": "u-1"}
        reader.assert_called_once_with("a@acme.example")

    def test_get_scim_group_ids_delegates_the_named_candidates_to_the_keyed_read(self):
        with patch("src.core.policy_store.scim_store.existing_group_ids", return_value={"g-1"}) as reader:
            assert policy_store.get_scim_group_ids({"g-1", "g-2"}) == {"g-1"}
        reader.assert_called_once_with({"g-1", "g-2"})

    def test_get_scim_group_ids_never_scans_the_directory(self):
        with patch("src.core.policy_store.scim_store.list_group_records") as scan:
            with patch("src.core.policy_store.scim_store.existing_group_ids", return_value=set()):
                policy_store.get_scim_group_ids({"g-1"})
        scan.assert_not_called()


class TestLayering:
    def test_policy_store_never_imports_api(self):
        source = pathlib.Path(policy_store.__file__).read_text()
        assert re.search(r"^\s*(from|import)\s+src\.api", source, re.MULTILINE) is None

    def test_policy_store_makes_no_inline_dynamo_writes(self):
        """Raw ops belong in ``src/services/dynamo.py``; this file only names them."""
        source = pathlib.Path(policy_store.__file__).read_text()
        for forbidden in (".put_item(", ".update_item(", ".delete_item(", ".scan(", ".get_item(", ".query("):
            assert forbidden not in source, forbidden


class TestRulesetStore:
    """The single-document ruleset: read normalization and conditional writes."""

    def test_get_ruleset_reads_the_reserved_key(self):
        item = {"policy_id": "ruleset", "version": Decimal(3), "rules": [], "default_action": "deny"}
        with patch.object(policy_store.dynamo, "get_role_policy_item", return_value=item) as read:
            result = policy_store.get_ruleset()
        read.assert_called_once_with("ruleset")
        assert result["version"] == 3
        assert isinstance(result["version"], int)  # Decimal from DynamoDB must be coerced

    def test_get_ruleset_returns_none_when_absent(self):
        with patch.object(policy_store.dynamo, "get_role_policy_item", return_value=None):
            assert policy_store.get_ruleset() is None

    def test_put_ruleset_record_forwards_expected_version(self):
        with patch.object(policy_store.dynamo, "put_ruleset_item") as write:
            policy_store.put_ruleset_record({"policy_id": "ruleset", "version": 4}, expected_version=3)
        write.assert_called_once_with({"policy_id": "ruleset", "version": 4}, expected_version=3)

    def test_put_ruleset_record_propagates_the_conflict(self):
        """The store wrapper adds no handling of its own: a conflict raised by
        the dynamo layer (see ``TestPutRulesetItemConditionalWrite`` below for
        the real conditional-expression behavior) passes straight through."""
        from src.core.errors import RulesetVersionConflict

        with (
            patch.object(policy_store.dynamo, "put_ruleset_item", side_effect=RulesetVersionConflict("v")),
            pytest.raises(RulesetVersionConflict),
        ):
            policy_store.put_ruleset_record({"policy_id": "ruleset"}, expected_version=1)


class TestPutRulesetItemConditionalWrite:
    """``dynamo.put_ruleset_item``'s actual conditional-write behavior.

    ``TestRulesetStore`` above only pins that ``policy_store`` delegates by
    name; it stubs ``put_ruleset_item`` itself, so it proves nothing about the
    ConditionExpression this function builds or the ClientError it translates.
    These tests mock only the boto3 Table (the same seam
    ``tests/services/test_dynamo_workflows.py`` uses), so the real
    ``expected_version=None`` vs. ``int`` branching and the
    ConditionalCheckFailedException -> RulesetVersionConflict translation run
    for real.
    """

    @pytest.fixture()
    def table(self):
        mock_table = MagicMock()
        with patch("src.services.dynamo._get_dynamodb") as resource:
            resource.return_value.Table.return_value = mock_table
            yield mock_table

    def test_create_only_condition_when_no_expected_version(self, table):
        dynamo.put_ruleset_item({"policy_id": "ruleset", "version": 1}, expected_version=None)

        table.put_item.assert_called_once_with(
            Item={"policy_id": "ruleset", "version": 1},
            ConditionExpression="attribute_not_exists(policy_id)",
        )

    def test_version_match_condition_when_expected_version_given(self, table):
        dynamo.put_ruleset_item({"policy_id": "ruleset", "version": 4}, expected_version=3)

        table.put_item.assert_called_once_with(
            Item={"policy_id": "ruleset", "version": 4},
            ConditionExpression="version = :expected",
            ExpressionAttributeValues={":expected": 3},
        )

    def test_conditional_check_failure_raises_ruleset_version_conflict(self, table):
        from src.core.errors import RulesetVersionConflict

        table.put_item.side_effect = ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem")

        with pytest.raises(RulesetVersionConflict):
            dynamo.put_ruleset_item({"policy_id": "ruleset", "version": 4}, expected_version=3)

    def test_other_client_errors_are_not_swallowed(self, table):
        """Only a lost optimistic-lock race becomes RulesetVersionConflict --
        e.g. throttling must surface as-is so the caller's retry policy (not
        this function) decides what to do with it."""
        table.put_item.side_effect = ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException"}}, "PutItem"
        )

        with pytest.raises(ClientError):
            dynamo.put_ruleset_item({"policy_id": "ruleset", "version": 4}, expected_version=3)
