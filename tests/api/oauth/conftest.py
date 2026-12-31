import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws


@pytest.fixture
def oauth_tables(monkeypatch):
    monkeypatch.setenv("OAUTH_CLIENTS_TABLE", "CloudAccess-OauthClients")
    monkeypatch.setenv("OAUTH_FLOWS_TABLE", "CloudAccess-OauthFlows")
    monkeypatch.setenv("OAUTH_TOKENS_TABLE", "CloudAccess-OauthTokens")
    monkeypatch.setenv("TOKEN_FAMILY_TOMBSTONES_TABLE", "CloudAccess-TokenFamilyTombstones")
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        for name, key in (
            ("CloudAccess-OauthClients", "client_id"),
            ("CloudAccess-OauthFlows", "flow_id"),
            ("CloudAccess-OauthTokens", "token_id"),
            ("CloudAccess-TokenFamilyTombstones", "family_id"),
        ):
            resource.create_table(
                TableName=name,
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


@pytest.fixture
def make_client(monkeypatch):
    """A TestClient hitting REAL oauth token auth, not the parent fixture's
    overridden ``require_principal``.

    The parent ``tests/api/conftest.py`` ``make_client`` fixture overrides
    ``require_principal`` via FastAPI dependency_overrides, which would bypass
    the real bearer-token verification these /oauth/revoke tests exist to
    exercise. This fixture shadows it for tests under ``tests/api/oauth/``
    only: it patches ``src.api.auth.get_admin_emails`` and returns a plain
    TestClient with no principal override, so requests are authenticated (or
    not) exactly as they would be in production.

    Built on ``create_oauth_app`` as of the 2026-09-05 web-boundary split: the
    OAuth flow routes these tests drive are no longer mounted on the general
    API at all -- they are served by the trusted boundary Lambda, which is
    the only process holding the JumpCloud secret or token-table writes. Same
    router, same handlers, different (and now correct) process.
    """

    def _make(admin_emails=None):
        from src.security.oauth_boundary import create_oauth_app

        from src.api import auth

        monkeypatch.setattr(auth, "get_admin_emails", lambda: list(admin_emails or []))
        return TestClient(create_oauth_app())

    return _make
