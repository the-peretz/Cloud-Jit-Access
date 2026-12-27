"""Task 5 (fix round 1): approving a sandbox pool account through the headless
surfaces (web console / API / MCP) must RAISE, not answer 200/``pending``.

These run the REAL ``approve_for_actor`` and the REAL gate (the suite-wide
``_stub_sandbox_pool_read`` is overridden), with only the request row, the rules
decision and the catalog row faked. ``approve`` is the engine behind the
pre-check: it must not be reached.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from mcp import Client

from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal
from src.core.policies import RuleDecision
from src.models.request import AccessRequest

POOL = "222222222222"
SENTENCE = (
    "This account is in the AWS sandbox pool and is not leased to anyone right now. "
    "Request a sandbox from the console's Sandbox section."
)
ADMIN_KEY = ApiPrincipal(
    "keyadmin", "api_key", "admin-agent@acme.example", frozenset({"requests:read", "approvals:write"}), True
)


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


def _throttle():
    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "GetItem")


def _pending_aws_request():
    return AccessRequest(
        request_id="r-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id=POOL,
        cloud_provider="aws",
        permission="ReadOnly",
        justification="testing",
        status="pending",
        created_at=datetime.now(timezone.utc).isoformat(),
    )


@pytest.fixture
def engine():
    """Everything around the gate faked; ``claim`` proves approve() was not reached."""
    with (
        patch("src.core.approvals.get_access_request", return_value=_pending_aws_request()),
        patch("src.core.approvals.require_provider_enabled"),
        patch("src.core.approvals.evaluate_request", return_value=RuleDecision(action="allow", rule_id="r_ok")),
        patch("src.core.approvals.claim_request_processing") as claim,
        patch("src.api.routers.admin_actions.get_slack_client", return_value=MagicMock()),
        patch("src.api.mcp_tools.get_slack_client", return_value=MagicMock()),
    ):
        yield claim


def _audit_rows(put_audit_event):
    return [call.args[0] for call in put_audit_event.call_args_list]


def test_api_approve_of_a_pool_account_is_422_and_audited(make_client, engine):
    client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
    row = {"account_id": POOL, "cloud_provider": "aws", "sandbox_pool": True}
    with (
        patch("src.services.dynamo.get_account", return_value=row),
        patch("src.core.audit.put_audit_event") as audit_write,
    ):
        response = client.post("/v1/requests/r-1/approve", json={})

    assert response.status_code == 422
    assert response.json()["code"] == "policy_violation"
    assert response.json()["message"] == f"sandbox_not_leased: {SENTENCE}"
    engine.assert_not_called()
    rows = _audit_rows(audit_write)
    assert [r["action"] for r in rows] == ["request.approve_failed"]
    assert rows[0]["request_id"] == "r-1"


def test_api_approve_with_an_unreadable_account_row_is_a_retryable_503(make_client, engine):
    client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
    with (
        patch("src.services.dynamo.get_account", side_effect=_throttle()),
        patch("src.core.audit.put_audit_event") as audit_write,
    ):
        response = client.post("/v1/requests/r-1/approve", json={})

    assert response.status_code == 503
    assert response.json()["code"] == "transient"
    engine.assert_not_called()
    assert [r["action"] for r in _audit_rows(audit_write)] == ["request.approve_failed"]


def _text(result):
    return "".join(block.text for block in result.content if hasattr(block, "text"))


@pytest.mark.anyio
async def test_mcp_approve_of_a_pool_account_is_a_tool_error_and_audited(engine):
    current_principal.set(ADMIN_KEY)
    row = {"account_id": POOL, "cloud_provider": "aws", "sandbox_pool": True}
    try:
        with (
            patch("src.services.dynamo.get_account", return_value=row),
            patch("src.api.mcp_tools.emit") as emit,
        ):
            async with Client(build_mcp_server()) as client:
                result = await client.call_tool("approve_request", {"request_id": "r-1"})
    finally:
        current_principal.set(None)

    assert result.is_error is True
    assert f"sandbox_not_leased: {SENTENCE}" in _text(result)
    engine.assert_not_called()
    assert emit.call_args.args[0] == "request.approve_failed"
    assert emit.call_args.kwargs["details"]["code"] == "policy_violation"


@pytest.mark.anyio
async def test_mcp_approve_with_an_unreadable_account_row_is_a_retryable_tool_error(engine):
    current_principal.set(ADMIN_KEY)
    try:
        with (
            patch("src.services.dynamo.get_account", side_effect=_throttle()),
            patch("src.api.mcp_tools.emit") as emit,
        ):
            async with Client(build_mcp_server()) as client:
                result = await client.call_tool("approve_request", {"request_id": "r-1"})
    finally:
        current_principal.set(None)

    assert result.is_error is True
    assert "Could not confirm" in _text(result)
    engine.assert_not_called()
    assert emit.call_args.kwargs["details"]["code"] == "transient"
