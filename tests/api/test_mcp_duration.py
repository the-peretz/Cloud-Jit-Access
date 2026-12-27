"""request_access takes an optional duration_hours; get_request_status shows both.

The MCP surface is an LLM-facing API, so the tool DESCRIPTION carries the rule
(a model that cannot read the constraint will guess), and the error message
names the maximum so a model can retry correctly on the first attempt rather
than by bisection.

Ruling 21 (progress.md): the plan's ``_tool_signature``/``_tool_doc``/
``_call_tool`` placeholders do not exist. This file mirrors
tests/api/test_mcp_request_access.py's real harness verbatim: tools are driven
through the SDK's in-memory ``Client`` under ``@pytest.mark.anyio``, with the
principal set via the ``as_principal`` fixture (a ContextVar setter), and
``server``/``as_principal`` as fixtures. Results are read off
``result.structured_content``; ``result.is_error`` is a field on the result,
not an exception -- ``request_access``'s own errors (ToolError raised inside
the tool body) surface as ``result.is_error is True`` with the message folded
into ``result.content``, exactly like test_mcp_request_access.py's denial
tests assert, so the same shape is used here rather than
``pytest.raises(ToolError)``.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from mcp import Client
from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal

CREATOR = ApiPrincipal(
    "key123", "api_key", "agent@acme.example", frozenset({"requests:create", "requests:read"}), False
)


class FakeRequest:
    request_id = "req-abc"
    status = "pending"
    cloud_provider = "aws"
    account_id = "123456789012"
    permission = "ReadOnly"
    requester_email = "agent@acme.example"
    user_email = "agent@acme.example"
    created_at = "2026-08-16T00:00:00+00:00"
    justification = "investigating alert 4821"
    requested_duration_hours = None
    approved_duration_hours = None


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    """Set the ContextVar for the duration of a test. Mirrors
    tests/api/test_mcp_request_access.py's fixture exactly -- see that file's
    docstring for why teardown uses ``set(None)`` rather than ``reset(token)``."""

    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


class TestRequestAccessDuration:
    @pytest.mark.anyio
    async def test_the_tool_accepts_a_duration(self, server):
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        schema = tools["request_access"].input_schema
        assert "duration_hours" in schema["properties"]
        # Optional, not required -- a required field here would break every
        # shipped MCP caller, which omits it entirely.
        assert "duration_hours" not in schema.get("required", [])

    @pytest.mark.anyio
    async def test_the_description_documents_the_rule(self, server):
        """The description is the only place a model learns the constraint --
        an undocumented optional parameter is one the model will either never
        use or use wrongly."""
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        description = tools["request_access"].description
        assert "duration_hours" in description
        assert "maximum" in description.lower() or "role" in description.lower()

    @pytest.mark.anyio
    async def test_the_duration_reaches_create_request(self, server, as_principal):
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
            async with Client(server) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnly",
                        "justification": "investigating alert 4821",
                        "duration_hours": 12,
                    },
                )
        assert mock_create.call_args.kwargs["requested_duration_hours"] == 12

    @pytest.mark.anyio
    async def test_an_absent_duration_forwards_none(self, server, as_principal):
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
            async with Client(server) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnly",
                        "justification": "investigating alert 4821",
                    },
                )
        assert mock_create.call_args.kwargs["requested_duration_hours"] is None

    @pytest.mark.anyio
    async def test_an_over_ask_is_a_tool_error_naming_the_maximum(self, server, as_principal):
        as_principal(CREATOR)
        from src.core.errors import PolicyViolation

        with patch(
            "src.api.mcp_tools.create_request",
            side_effect=PolicyViolation("requested duration exceeds this permission's maximum of 8 hours"),
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnly",
                        "justification": "investigating alert 4821",
                        "duration_hours": 24,
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "8" in text

    @pytest.mark.anyio
    async def test_an_over_ask_reaches_create_request_with_the_duration(self, server, as_principal):
        """Discriminates this from the tool's pre-existing except-CoreError
        handling alone (which would pass identically if the parameter were
        entirely reverted, since create_request would just be called without
        it): the duration genuinely reached create_request as a kwarg."""
        as_principal(CREATOR)
        from src.core.errors import PolicyViolation

        with patch(
            "src.api.mcp_tools.create_request",
            side_effect=PolicyViolation("requested duration exceeds this permission's maximum of 8 hours"),
        ) as mock_create:
            async with Client(server) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnly",
                        "justification": "investigating alert 4821",
                        "duration_hours": 24,
                    },
                )
        assert mock_create.call_args.kwargs["requested_duration_hours"] == 24

    @pytest.mark.anyio
    async def test_a_zero_duration_is_rejected_before_any_write(self, server, as_principal):
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request") as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnly",
                        "justification": "investigating alert 4821",
                        "duration_hours": 0,
                    },
                )
        assert result.is_error is True
        mock_create.assert_not_called()


class TestGetRequestStatusDurations:
    @pytest.mark.anyio
    async def test_both_durations_are_returned(self, server, as_principal):
        """The capped requester's 12 -> 4. A model that only sees the granted
        figure cannot tell the platform shortened the grant, and will report
        the wrong expiry to its user."""
        as_principal(CREATOR)
        request = FakeRequest()
        request.requested_duration_hours = 12
        request.approved_duration_hours = 4

        with patch("src.api.mcp_tools.get_grant", return_value=request):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": request.request_id})

        assert result.structured_content["requested_duration_hours"] == 12
        assert result.structured_content["approved_duration_hours"] == 4

    @pytest.mark.anyio
    async def test_absent_durations_are_returned_as_none(self, server, as_principal):
        as_principal(CREATOR)
        request = FakeRequest()

        with patch("src.api.mcp_tools.get_grant", return_value=request):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": request.request_id})

        assert result.structured_content["requested_duration_hours"] is None
        assert result.structured_content["approved_duration_hours"] is None

    @pytest.mark.anyio
    async def test_the_existing_keys_are_unchanged(self, server, as_principal):
        """Additive only. A model or script keying off the shipped shape must
        keep working."""
        as_principal(CREATOR)
        request = FakeRequest()

        with patch("src.api.mcp_tools.get_grant", return_value=request):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": request.request_id})

        assert {
            "request_id",
            "status",
            "provider",
            "account",
            "role",
            "requester",
            "created_at",
            "justification",
        } <= set(result.structured_content)
