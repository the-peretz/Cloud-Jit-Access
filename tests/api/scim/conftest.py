"""Shared moto fixtures for the SCIM package's tests.

The ``scim_tables`` fixture here is the one Task 3's store tests and Task 6's
router tests both build on. It is deliberately NOT autouse: this conftest also
applies to ``test_tokens.py`` and ``test_phase6_seams.py``, neither of which
wants these tables (or a second nested ``mock_aws``) stood up around it.
Request it by name.

Modelled on ``test_tokens.py``'s ``scim_tokens_table`` fixture: set the table
env vars, enter ``mock_aws``, create the tables, then bracket the body with
``dynamo.reset_dynamodb()`` so the module-level boto3 resource cached inside
``src/services/dynamo.py`` is never carried across the mock boundary in
either direction.
"""

import boto3
import pytest
from moto import mock_aws

USERS_TABLE = "CloudAccess-ScimUsers"
GROUPS_TABLE = "CloudAccess-ScimGroups"
EMAIL_INDEX = "email-index"


def _create_scim_tables(dynamodb):
    """Both Phase 6 store tables, with the ``email-index`` GSI on ScimUsers.

    ``AttributeDefinitions`` must declare BOTH ``scim_id`` (the base table
    hash) and ``email`` (the GSI hash) -- DynamoDB (and moto) reject a
    CreateTable whose GSI key is not in the definitions.
    """
    dynamodb.create_table(
        TableName=USERS_TABLE,
        KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "scim_id", "AttributeType": "S"},
            {"AttributeName": "email", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": EMAIL_INDEX,
                "KeySchema": [{"AttributeName": "email", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    dynamodb.create_table(
        TableName=GROUPS_TABLE,
        KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "scim_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )


@pytest.fixture
def scim_tables(monkeypatch):
    """``CloudAccess-ScimUsers`` (+ ``email-index`` GSI) and
    ``CloudAccess-ScimGroups`` under moto, for the duration of one test."""
    monkeypatch.setenv("SCIM_USERS_TABLE", USERS_TABLE)
    monkeypatch.setenv("SCIM_GROUPS_TABLE", GROUPS_TABLE)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        _create_scim_tables(boto3.resource("dynamodb", region_name="us-east-1"))
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


@pytest.fixture
def scim_tables_and_tokens(monkeypatch):
    """``scim_tables`` plus the ``CloudAccess-ScimTokens`` table, for tests
    (Task 6 onwards) that exercise an authenticated route end to end and so
    need the token table standing alongside the store tables."""
    monkeypatch.setenv("SCIM_USERS_TABLE", USERS_TABLE)
    monkeypatch.setenv("SCIM_GROUPS_TABLE", GROUPS_TABLE)
    monkeypatch.setenv("SCIM_TOKENS_TABLE", "CloudAccess-ScimTokens")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        _create_scim_tables(dynamodb)
        dynamodb.create_table(
            TableName="CloudAccess-ScimTokens",
            KeySchema=[{"AttributeName": "token_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "token_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()
