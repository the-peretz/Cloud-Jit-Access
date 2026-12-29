"""Task 4: the gate's refusals through the api and mcp adapters.

These run the REAL ``create_request`` and the REAL gate (the suite-wide
``_stub_sandbox_pool_read`` is overridden), with only the catalog row faked, so
they prove the mapping end to end: pool -> 422 policy_violation, unreadable
catalog -> 503 transient, and the same two as an MCP ToolError.
"""

from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from mcp import Client

from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal

POOL = "222222222222"
SENTENCE = (
    "This account is in the AWS sandbox pool and is not leased to anyone right now. "
    "Request a sandbox from the console's Sandbox section."
)
CREATOR = ApiPrincipal(
    "key123", "api_key", "agent@acme.example", frozenset({"requests:create", "requests:read"}), False
)


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


def _throttle():
    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "GetItem")


def _post(client):
    return client.post(
        "/v1/requests",
        json={"provider": "aws", "account_id": POOL, "role": "ReadOnly", "justification": "testing"},
        headers={"Idempotency-Key": "sandbox-gate-test"},
    )


def test_api_refuses_a_pool_account_with_422_and_writes_nothing(make_client):
    client = make_client(email="alice@example.test", is_admin=False, actor_type="oauth_user", first_party=True)
    row = {"account_id": POOL, "cloud_provider": "aws", "sandbox_pool": True}
    with (
        patch("src.api.routers.write_requests.get_slack_client"),
        patch("src.services.dynamo.get_account", return_value=row),
        patch("src.core.requests.check_eligibility") as eligibility,
        patch("src.services.dynamo.create_or_get_submission_request") as write,
    ):
        response = _post(client)
    assert response.status_code == 422
    assert response.json()["code"] == "policy_violation"
    assert response.json()["message"] == f"sandbox_not_leased: {SENTENCE}"
    eligibility.assert_not_called()
    write.assert_not_called()


def test_api_refuses_retryably_with_503_when_the_catalog_is_unreadable(make_client):
    client = make_client(email="alice@example.test", is_admin=False, actor_type="oauth_user", first_party=True)
    with (
        patch("src.api.routers.write_requests.get_slack_client"),
        patch("src.services.dynamo.get_account", side_effect=_throttle()),
        patch("src.core.requests.check_eligibility") as eligibility,
        patch("src.services.dynamo.create_or_get_submission_request") as write,
    ):
        response = _post(client)
    assert response.status_code == 503
    assert response.json()["code"] == "transient"
    eligibility.assert_not_called()
    write.assert_not_called()


def _text(result):
    return "".join(block.text for block in result.content if hasattr(block, "text"))


@pytest.mark.anyio
async def test_mcp_refuses_a_pool_account_as_a_tool_error():
    current_principal.set(CREATOR)
    row = {"account_id": POOL, "cloud_provider": "aws", "sandbox_pool": True}
    try:
        with (
            patch("src.api.mcp_tools.get_slack_client"),
            patch("src.services.dynamo.get_account", return_value=row),
            patch("src.services.dynamo.create_or_get_submission_request") as write,
        ):
            async with Client(build_mcp_server()) as client:
                result = await client.call_tool(
                    "request_access",
                    {"provider": "aws", "account": POOL, "role": "ReadOnly", "justification": "testing"},
                )
    finally:
        current_principal.set(None)
    assert result.is_error is True
    assert f"sandbox_not_leased: {SENTENCE}" in _text(result)
    write.assert_not_called()


@pytest.mark.anyio
async def test_mcp_refuses_retryably_when_the_catalog_is_unreadable():
    current_principal.set(CREATOR)
    try:
        with (
            patch("src.api.mcp_tools.get_slack_client"),
            patch("src.services.dynamo.get_account", side_effect=_throttle()),
            patch("src.services.dynamo.create_or_get_submission_request") as write,
        ):
            async with Client(build_mcp_server()) as client:
                result = await client.call_tool(
                    "request_access",
                    {"provider": "aws", "account": POOL, "role": "ReadOnly", "justification": "testing"},
                )
    finally:
        current_principal.set(None)
    assert result.is_error is True
    assert "Could not confirm" in _text(result)
    write.assert_not_called()
