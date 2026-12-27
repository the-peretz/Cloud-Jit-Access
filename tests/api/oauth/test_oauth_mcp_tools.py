"""OAuth principals must behave IDENTICALLY to API keys at the tool surface.

Same harness as tests/api/test_mcp_read_tools.py: the SDK's in-memory Client,
identity set directly on the ContextVar, no HTTP layer.
"""

from unittest.mock import patch

import pytest
from mcp import Client

from src.api.mcp_server import build_mcp_server
from src.api.principal import current_principal, principal_from_oauth_token_record
from src.core.errors import NotFound

RECORD = {
    "token_id": "a" * 16,
    "kind": "access",
    "email": "alice@acme.example",
    "client_id": "mcpc_" + "a" * 32,
    "session_id": "sess-1",
}

USER = principal_from_oauth_token_record(RECORD, admin_emails=[])
ADMIN = principal_from_oauth_token_record(RECORD, admin_emails=["alice@acme.example"])


@pytest.fixture
def mcp():
    return build_mcp_server()


@pytest.mark.anyio
async def test_a_logged_in_user_can_list_their_own_access(mcp, anyio_backend):
    token = current_principal.set(USER)
    try:
        with patch("src.api.mcp_tools.list_active_grants", return_value=([], None)):
            async with Client(mcp) as client:
                result = await client.call_tool("list_my_access", {})
    finally:
        current_principal.reset(token)
    assert result.is_error is False, result


@pytest.mark.anyio
async def test_the_my_in_list_my_access_is_the_tokens_email(mcp, anyio_backend):
    """Privilege-escalation guard: 'my' means the TOKEN's email, never a
    caller-supplied one -- the same rule the API-key path already holds."""
    token = current_principal.set(USER)
    try:
        with patch("src.api.mcp_tools.list_active_grants", return_value=([], None)) as listed:
            async with Client(mcp) as client:
                await client.call_tool("list_my_access", {})
    finally:
        current_principal.reset(token)
    assert listed.call_args.kwargs["requester_scope"] == "alice@acme.example"


@pytest.mark.anyio
async def test_a_non_admin_is_denied_approve_request(mcp, anyio_backend):
    token = current_principal.set(USER)
    try:
        async with Client(mcp) as client:
            result = await client.call_tool("approve_request", {"request_id": "req-1"})
    finally:
        current_principal.reset(token)
    assert result.is_error is True, result


@pytest.mark.anyio
async def test_an_admin_reaches_approve_request(mcp, anyio_backend):
    token = current_principal.set(ADMIN)
    try:
        with patch("src.api.mcp_tools.approve_for_actor") as approved, patch("src.api.mcp_tools.get_slack_client"):
            approved.return_value = type("R", (), {"request_id": "req-1", "status": "granted"})()
            async with Client(mcp) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-1"})
    finally:
        current_principal.reset(token)
    assert result.is_error is False, result


@pytest.mark.anyio
async def test_an_admin_reaches_approve_request_and_the_audit_actor_type_is_oauth_user(mcp, anyio_backend):
    """Ruling 1 (controller): the three hardcoded actor_type="api_key"
    arguments in src/api/mcp_tools.py become actor_type=principal.actor_type,
    so an OAuth admin's approve_for_actor call carries actor_type="oauth_user"
    -- spec section 5 requires audit rows to reflect the real caller type, not
    a hardcoded literal that only ever matched an api_key caller."""
    token = current_principal.set(ADMIN)
    try:
        with patch("src.api.mcp_tools.approve_for_actor") as approved, patch("src.api.mcp_tools.get_slack_client"):
            approved.return_value = type("R", (), {"request_id": "req-1", "status": "granted"})()
            async with Client(mcp) as client:
                await client.call_tool("approve_request", {"request_id": "req-1"})
    finally:
        current_principal.reset(token)
    assert approved.call_args.kwargs["actor"] == "alice@acme.example"
    assert approved.call_args.kwargs["actor_type"] == "oauth_user"


@pytest.mark.anyio
async def test_an_admin_reaches_deny_request_and_the_audit_actor_type_is_oauth_user(mcp, anyio_backend):
    """Deny path's sibling of the approve assertion above -- same ruling."""
    token = current_principal.set(ADMIN)
    try:
        with patch("src.api.mcp_tools.deny_for_actor") as denied, patch("src.api.mcp_tools.get_slack_client"):
            denied.return_value = type("R", (), {"request_id": "req-1", "status": "denied"})()
            async with Client(mcp) as client:
                result = await client.call_tool(
                    "deny_request",
                    {"request_id": "req-1", "reason": "policy violation"},
                )
    finally:
        current_principal.reset(token)
    assert result.is_error is False, result
    assert denied.call_args.kwargs["actor"] == "alice@acme.example"
    assert denied.call_args.kwargs["actor_type"] == "oauth_user"


@pytest.mark.anyio
async def test_a_failed_approve_audits_with_the_oauth_actor_type_too(mcp, anyio_backend):
    'Test a failed approve audits with the oauth actor type too.'
    token = current_principal.set(ADMIN)
    try:
        with (
            patch("src.api.mcp_tools.approve_for_actor", side_effect=NotFound("no such request")),
            patch("src.api.mcp_tools.get_slack_client"),
            patch("src.api.mcp_tools.emit") as emitted,
        ):
            async with Client(mcp) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-1"})
    finally:
        current_principal.reset(token)
    assert result.is_error is True, result
    emitted.assert_called_once()
    assert emitted.call_args.args[0] == "request.approve_failed"
    assert emitted.call_args.args[1] == "alice@acme.example"
    assert emitted.call_args.args[2] == "oauth_user"


@pytest.mark.anyio
async def test_a_failed_deny_audits_with_the_oauth_actor_type_too(mcp, anyio_backend):
    """Deny path's sibling of the approve assertion above -- same ruling."""
    token = current_principal.set(ADMIN)
    try:
        with (
            patch("src.api.mcp_tools.deny_for_actor", side_effect=NotFound("no such request")),
            patch("src.api.mcp_tools.get_slack_client"),
            patch("src.api.mcp_tools.emit") as emitted,
        ):
            async with Client(mcp) as client:
                result = await client.call_tool(
                    "deny_request",
                    {"request_id": "req-1", "reason": "policy violation"},
                )
    finally:
        current_principal.reset(token)
    assert result.is_error is True, result
    emitted.assert_called_once()
    assert emitted.call_args.args[0] == "request.deny_failed"
    assert emitted.call_args.args[1] == "alice@acme.example"
    assert emitted.call_args.args[2] == "oauth_user"


@pytest.mark.anyio
async def test_a_failed_request_access_audits_with_the_oauth_actor_type_too(mcp, anyio_backend):
    """create_request's failure path's sibling of the two assertions above."""
    token = current_principal.set(USER)
    try:
        with (
            patch("src.api.mcp_tools.create_request", side_effect=NotFound("no such account")),
            patch("src.api.mcp_tools.get_slack_client"),
            patch("src.api.mcp_tools.emit") as emitted,
        ):
            async with Client(mcp) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "debugging",
                    },
                )
    finally:
        current_principal.reset(token)
    assert result.is_error is True, result
    emitted.assert_called_once()
    assert emitted.call_args.args[0] == "request.create_failed"
    assert emitted.call_args.args[1] == "alice@acme.example"
    assert emitted.call_args.args[2] == "oauth_user"


@pytest.mark.anyio
async def test_request_access_is_created_for_the_tokens_email(mcp, anyio_backend):
    token = current_principal.set(USER)
    try:
        with patch("src.api.mcp_tools.create_request") as created, patch("src.api.mcp_tools.get_slack_client"):
            created.return_value = type("R", (), {"request_id": "req-9", "status": "pending"})()
            async with Client(mcp) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "debugging",
                    },
                )
    finally:
        current_principal.reset(token)
    assert created.call_args.kwargs["requester_email"] == "alice@acme.example"


@pytest.mark.anyio
async def test_the_audit_actor_is_the_email_and_the_type_is_oauth_user(mcp, anyio_backend):
    token = current_principal.set(USER)
    try:
        with patch("src.api.mcp_tools.create_request") as created, patch("src.api.mcp_tools.get_slack_client"):
            created.return_value = type("R", (), {"request_id": "req-9", "status": "pending"})()
            async with Client(mcp) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "debugging",
                    },
                )
    finally:
        current_principal.reset(token)
    assert created.call_args.kwargs["actor"] == "alice@acme.example"
    assert created.call_args.kwargs["actor_type"] == "oauth_user"
