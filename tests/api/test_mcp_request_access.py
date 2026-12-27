"""MCP tool tests via the SDK's in-memory Client -- no HTTP layer, identity set
directly on the ContextVar (see the ContextVar Global Constraint).

Deviations from the phase-5 plan's original brief, verified empirically
against the installed mcp SDK before writing these assertions (see
task-10-report.md for the probe scripts and full rationale):

* ``Tool`` schema attribute is ``input_schema`` (snake_case) on this SDK
  version, not ``inputSchema``.
* A bare ``-> dict`` return annotation produces NO ``structured_content``
  (verified: it stays ``None``). Only a typed return (TypedDict/BaseModel)
  populates it, so the tool under test must declare one.
* ``emit()`` (``src.core.audit.emit``) takes ``action``/``actor``/``actor_type``
  POSITIONALLY, not as keyword arguments -- assertions read
  ``call_args.args[:3]``, mirroring how ``write_requests.py`` calls it.
* ``request.created`` is already emitted by ``core.requests.resume_submission``
  (the ONLY site that emits it, for every source). The tool must NOT emit its
  own ``request.created`` -- doing so double-audits the same request under two
  actor_types. The happy-path test therefore asserts ``emit`` was NOT called
  at all (the regression pin for that defect), and separately asserts the
  *identity* was threaded through to ``create_request`` so core's own
  emission carries the right actor/actor_type.

Post-review additions (round 2, see task-10-report.md's "Fix report" section):

* The idempotency token folds in a coarse UTC time bucket
  (``mcp_tools._idempotency_bucket``), not just the request payload -- a
  content-only hash dedupes FOREVER, which would make a legitimate later
  request (e.g. a recurring "quarterly access review") permanently reconcile
  onto a stale/expired/rejected record instead of ever creating a fresh one.
  ``_idempotency_bucket`` is patched directly in these tests so the
  same-bucket/different-bucket assertions never depend on real wall-clock
  timing.
* ``create_request`` can escape with a bare, non-``CoreError`` exception (the
  ``submission_delivery`` module has at least one uncaught ``RuntimeError``
  path). The tool now catches ``Exception`` broadly as a second clause,
  audits ``request.create_failed`` the same way, and raises a fixed generic
  ``ToolError`` message that never echoes the raw exception text back to the
  caller.
"""

from unittest.mock import patch

import pytest

from mcp import Client
from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal

CREATOR = ApiPrincipal(
    "key123", "api_key", "agent@acme.example", frozenset({"requests:create", "requests:read"}), False
)
READER = ApiPrincipal("key456", "api_key", "reader@acme.example", frozenset({"requests:read"}), False)


class FakeRequest:
    request_id = "req-abc"
    status = "pending"
    cloud_provider = "aws"
    account_id = "123456789012"
    permission = "ReadOnlyAccess"
    requester_email = "agent@acme.example"


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    """Set the ContextVar for the duration of a test.

    Deliberately resets with ``current_principal.set(None)`` rather than
    ``current_principal.reset(token)``: the token is minted INSIDE the async
    test body, which anyio's pytest plugin runs in a copied context distinct
    from this (sync) fixture's own context, so ``reset(token)`` raises
    ``ValueError: ... was created in a different Context`` at teardown even
    though the set/read themselves work correctly within the test. Setting
    back to the ContextVar's own default achieves the same isolation without
    depending on same-context token provenance. tests/api/conftest.py's
    autouse ``_reset_current_principal`` provides the actual cross-test
    isolation guarantee; this fixture only needs to not leak within itself.
    """

    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


class TestRequestAccessHappyPath:
    @pytest.mark.anyio
    async def test_creates_a_request_through_core(self, server, as_principal):
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "debugging a prod incident",
                    },
                )
        assert result.is_error is False
        assert result.structured_content["request_id"] == "req-abc"
        assert result.structured_content["status"] == "pending"
        kwargs = mock_create.call_args.kwargs
        assert kwargs["provider"] == "aws"
        assert kwargs["account_id"] == "123456789012"
        assert kwargs["role"] == "ReadOnlyAccess"
        assert kwargs["justification"] == "debugging a prod incident"
        assert kwargs["source"] == "mcp"
        assert kwargs["idempotency_token"]

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "provider,error_text",
        [
            (
                "github",
                "Could not create the request: github_authority_required: GitHub access is issued by the GitHub authority, "
                "not by this path. Use the GitHub request flow in Slack or the web console. (source=mcp)",
            ),
            ("nope", "Could not create the request: Unknown provider 'nope'"),
        ],
    )
    async def test_non_requestable_provider_errors_keep_base_copy_and_audit(
        self, server, as_principal, provider, error_text
    ):
        from src.core.errors import PolicyViolation

        as_principal(CREATOR)
        failure = (
            PolicyViolation(
                "github_authority_required: GitHub access is issued by the GitHub authority, "
                "not by this path. Use the GitHub request flow in Slack or the web console. (source=mcp)"
            )
            if provider == "github"
            else PolicyViolation("Unknown provider 'nope'")
        )
        with (
            patch("src.api.mcp_tools.create_request", side_effect=failure) as create,
            patch("src.api.mcp_tools.emit") as audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {"provider": provider, "account": "x", "role": "r", "justification": "why"},
                )
        assert result.is_error is True
        assert result.content[0].text == f"Error executing tool request_access: {error_text}"
        assert create.call_args.kwargs["provider"] == provider
        assert audit.call_args.args[0] == "request.create_failed"
        assert audit.call_args.kwargs["provider"] == provider

    @pytest.mark.anyio
    async def test_idempotency_token_is_derived_from_the_payload_not_random(self, server, as_principal):
        """Regression pin for the OTHER defect the brief's draft would have
        shipped alongside the double-audit bug: a uuid4-based token differs on
        every call, which defeats idempotency entirely (create_request hashes
        this token into the actual request_id). A retry of the identical
        logical request must reuse the same token; a genuinely different
        request must not.

        The time bucket is frozen (patched to a constant) rather than relying
        on real wall-clock time within the same hour -- see
        test_idempotency_token_changes_across_time_buckets for the
        bucket-rollover half of this contract, which a constant bucket here
        would not exercise."""
        as_principal(CREATOR)
        args = {"provider": "aws", "account": "123456789012", "role": "ReadOnlyAccess", "justification": "same reason"}
        with (
            patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create,
            patch("src.api.mcp_tools._idempotency_bucket", return_value="2026-08-11T00"),
        ):
            async with Client(server) as client:
                await client.call_tool("request_access", args)
                await client.call_tool("request_access", args)
                await client.call_tool("request_access", {**args, "justification": "different reason"})
        first, second, third = (call.kwargs["idempotency_token"] for call in mock_create.call_args_list)
        assert first == second  # a retry within the bucket dedupes
        assert first != third  # a different logical request does not

    @pytest.mark.anyio
    async def test_idempotency_token_changes_across_time_buckets(self, server, as_principal):
        """Regression pin for the review's IMPORTANT finding: a token with no
        time component dedupes FOREVER, so a legitimate later request (e.g. a
        recurring quarterly access review) for the identical
        account/role/justification would permanently reconcile onto the
        original -- possibly long-expired or rejected -- record and never
        create a fresh one. Folding in a coarse UTC bucket means the same
        logical request, made in a different bucket, must mint a different
        token. The bucket is patched directly (no real-time flakiness)."""
        as_principal(CREATOR)
        args = {
            "provider": "aws",
            "account": "123456789012",
            "role": "ReadOnlyAccess",
            "justification": "quarterly access review",
        }
        with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
            async with Client(server) as client:
                with patch("src.api.mcp_tools._idempotency_bucket", return_value="2026-08-11T09"):
                    await client.call_tool("request_access", args)
                with patch("src.api.mcp_tools._idempotency_bucket", return_value="2026-11-11T09"):
                    await client.call_tool("request_access", args)
        first, second = (call.kwargs["idempotency_token"] for call in mock_create.call_args_list)
        assert first != second

    @pytest.mark.anyio
    async def test_requester_is_the_keys_owner_not_a_caller_argument(self, server, as_principal):
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
            async with Client(server) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )
        assert mock_create.call_args.kwargs["requester_email"] == "agent@acme.example"

    @pytest.mark.anyio
    async def test_identity_threaded_to_core_for_its_single_audit_emission(self, server, as_principal):
        """core.requests.resume_submission is the ONLY place request.created is
        emitted (for every source). The tool's job is limited to passing the
        real principal through so THAT emission carries the right actor --
        never to emit a second row of its own."""
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request", return_value=FakeRequest()) as mock_create:
            async with Client(server) as client:
                await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )
        kwargs = mock_create.call_args.kwargs
        assert kwargs["actor"] == "key123"
        assert kwargs["actor_type"] == "api_key"

    @pytest.mark.anyio
    async def test_happy_path_never_emits_its_own_audit_row(self, server, as_principal):
        """Regression pin for the double-audit defect: create_request's own
        resume_submission already emits request.created. If the tool ALSO
        called emit() on success, the same request_id would get two audit
        rows under (potentially) different actor_types."""
        as_principal(CREATOR)
        with (
            patch("src.api.mcp_tools.create_request", return_value=FakeRequest()),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )
        assert result.is_error is False
        mock_audit.assert_not_called()

    @pytest.mark.anyio
    async def test_tool_schema_has_no_requester_or_email_parameter(self, server):
        """A caller-supplied identity would be a privilege-escalation hole."""
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        properties = tools["request_access"].input_schema["properties"]
        # Task 9 (approval-workflows plan) added the optional duration_hours
        # parameter -- widened by exactly this one token, still an exact set
        # so a second caller-supplied identity field would still be caught.
        assert set(properties) == {"provider", "account", "role", "justification", "duration_hours"}

    @pytest.mark.anyio
    async def test_description_documents_every_parameter_with_an_example(self, server):
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        description = tools["request_access"].description
        for token in ("provider", "account", "role", "justification", "Example"):
            assert token in description


class TestRequestAccessDenials:
    @pytest.mark.anyio
    async def test_disabled_aws_gov_is_refused_before_storage(self, server, as_principal, monkeypatch):
        from src.core import provider_registry

        as_principal(CREATOR)
        monkeypatch.setitem(provider_registry._FLAG_READERS, provider_registry.AWS_GOV_FLAG, lambda: False)
        with (
            patch("src.api.mcp_tools.create_request") as mock_create,
            patch("src.api.mcp_tools.emit") as audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws-gov",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )

        assert result.is_error is True
        message = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert message == "Error executing tool request_access: AWS GovCloud is currently unavailable"
        mock_create.assert_not_called()
        audit.assert_called_once()
        assert audit.call_args.args[0] == "request.create_failed"
        assert audit.call_args.kwargs["provider"] == "aws-gov"
        assert audit.call_args.kwargs["details"]["code"] == "provider_disabled"
        assert audit.call_args.kwargs["details"]["source"] == "mcp"

    @pytest.mark.anyio
    async def test_missing_scope_is_a_structured_mcp_error(self, server, as_principal):
        as_principal(READER)  # has requests:read, NOT requests:create
        with patch("src.api.mcp_tools.create_request") as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "requests:create" in text
        mock_create.assert_not_called()

    @pytest.mark.anyio
    async def test_no_principal_is_denied(self, server):
        with patch("src.api.mcp_tools.create_request") as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )
        assert result.is_error is True
        mock_create.assert_not_called()

    @pytest.mark.anyio
    async def test_core_policy_violation_becomes_a_tool_error_and_is_audited(self, server, as_principal):
        as_principal(CREATOR)
        from src.core.errors import PolicyViolation

        with (
            patch("src.api.mcp_tools.create_request", side_effect=PolicyViolation("role not offered for this account")),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "NotARole",
                        "justification": "why",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "role not offered" in text
        # A failed mutation still audits the attempt (spec section 7).
        # emit() is positional: action, actor, actor_type.
        assert mock_audit.call_args.args[0] == "request.create_failed"
        assert mock_audit.call_args.args[1] == "key123"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_non_core_error_becomes_a_generic_tool_error_and_is_audited(self, server, as_principal):
        """Regression pin for the review's IMPORTANT finding, half (b):
        create_request can escape with a bare (non-CoreError) exception --
        e.g. submission_delivery.py's `raise RuntimeError("submission outbox
        is not ready")` when a previously-rejected record is reconciled onto.
        That is not caught by `except CoreError`, so without a broader clause
        it would propagate past this tool as an unhandled, unaudited
        500-equivalent instead of the structured ToolError every other
        failure path produces. The caller-facing message must also be
        generic -- unlike a CoreError's str(), an arbitrary exception's text
        is not vetted as safe to echo back."""
        as_principal(CREATOR)
        with (
            patch("src.api.mcp_tools.create_request", side_effect=RuntimeError("submission outbox is not ready")),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "why",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "submission outbox is not ready" not in text  # no internals leaked
        assert "internal error" in text.lower()
        assert mock_audit.call_args.args[0] == "request.create_failed"
        assert mock_audit.call_args.args[1] == "key123"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_blank_justification_is_rejected_before_core(self, server, as_principal):
        as_principal(CREATOR)
        with patch("src.api.mcp_tools.create_request") as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "role": "ReadOnlyAccess",
                        "justification": "   ",
                    },
                )
        assert result.is_error is True
        mock_create.assert_not_called()
