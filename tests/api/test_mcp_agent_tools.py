"""MCP agent tool tests: list_agent_scopes, request_agent_access,
get_agent_session_credentials, plus the get_request_status logical-expiry
extension. Same conventions as test_mcp_request_access.py -- the SDK's
in-memory Client, identity set directly on the ContextVar, no HTTP layer.

* agent_context is a pure RESTRICTOR, never a grant: every tool here checks
  BOTH the normal scope AND principal.agent_context, so a non-agent
  principal calling an agent tool is refused with the structured code
  "agent_tools_require_agent_connector" -- never silently treated as
  eligible just because it happens to hold the scope.
* request_agent_access resolves slack_user_id via
  src.core.slack_identity.resolve_slack_user_id BEFORE calling
  create_agent_request (mirrors create_request's own internal resolution;
  an unresolvable owner must cost no durable write).
* PolicyViolation text from core (catalog caps, size guard, rule denials,
  DM-slot) surfaces verbatim in the tool error -- it is TEACHING text.
* deduped=True iff the row create_agent_request returns is already
  "approved" right after the call -- a fresh create always starts
  "pending_owner_confirmation"; only _find_dedupe_candidate's exact-match
  reuse ever returns an "approved" row from create_agent_request.
* get_agent_session_credentials (Task 18) invokes the private
  cloud-access-bot-agent-vend worker synchronously via boto3 lambda.invoke,
  relays its error_code verbatim as a structured result (never a raised
  ToolError), and NEVER logs the response body. It ALSO checks
  src.services.tombstones.is_token_family_tombstoned(principal.session_id)
  BEFORE invoking the worker whenever session_id is non-empty -- the worker
  has no notion of an OAuth session family, only this API layer does.
* get_request_status (existing tool, extended) self-heals a stale
  pending_owner_confirmation agent row via
  agent_grants.timeout_owner_confirmation before answering, but ONLY after
  the ownership check -- a non-owner id must trigger no side effect at all,
  staying indistinguishable from a nonexistent one.
"""

import json
from unittest.mock import MagicMock, Mock, patch

import pytest
from mcp import Client

from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal
from src.core.errors import NotFound, PolicyViolation

AGENT = ApiPrincipal(
    "agent-key-1",
    "api_key",
    "agent-owner@acme.example",
    frozenset({"requests:create", "requests:read"}),
    False,
    agent_context=True,
)
HUMAN = ApiPrincipal(
    "key123",
    "api_key",
    "human@acme.example",
    frozenset({"requests:create", "requests:read"}),
    False,
    agent_context=False,
)
READER_AGENT = ApiPrincipal(
    "agent-key-2",
    "api_key",
    "agent-owner@acme.example",
    frozenset({"requests:read"}),
    False,
    agent_context=True,
)


class FakeAgentRequest:
    request_id = "agent-abc"
    status = "pending_owner_confirmation"
    cloud_provider = "aws"
    account_id = "123456789012"
    expires_at = "2026-08-26T18:00:00+00:00"
    grant_kind = "agent_session"


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    """Set the ContextVar for the duration of a test. See
    test_mcp_request_access.py's identical fixture for why teardown resets
    to the ContextVar default rather than using reset(token)."""

    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


# ---------------------------------------------------------------------------
# list_agent_scopes
# ---------------------------------------------------------------------------


class TestListAgentScopes:
    @pytest.mark.anyio
    @pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
    async def test_aws_gov_returns_aws_family_scopes(self, server, as_principal, aws_gov_flag_state):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws-gov"})
        assert [row["scope_id"] for row in result.structured_content["scopes"]] == [
            "cloudwatch-read",
            "dynamodb-item-read",
            "ec2-inventory-core",
            "s3-read",
            "s3-object-write",
        ]
        assert result.structured_content["note"] is None

    @pytest.mark.anyio
    @pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
    async def test_aws_gov_is_unavailable_when_flag_off(self, server, as_principal, aws_gov_flag_state):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws-gov"})
        assert result.structured_content["scopes"] == []
        assert result.structured_content["note"] == "No agent scope catalog exists for provider 'aws-gov' yet."

    @pytest.mark.anyio
    async def test_orders_read_scopes_before_write_and_alphabetically_within_class(self, server, as_principal):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws"})
        assert result.is_error is False
        rows = result.structured_content["scopes"]
        scope_ids = [row["scope_id"] for row in rows]
        # Catalog: s3-read/ec2-inventory-core/cloudwatch-read/dynamodb-item-read
        # are all ttl_class="read"; s3-object-write is the only "write".
        assert scope_ids == [
            "cloudwatch-read",
            "dynamodb-item-read",
            "ec2-inventory-core",
            "s3-read",
            "s3-object-write",
        ]
        assert result.structured_content["max_scopes_per_request"] == 5

    @pytest.mark.anyio
    async def test_rows_carry_the_honest_catalog_text_and_shape(self, server, as_principal):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws"})
        rows = {row["scope_id"]: row for row in result.structured_content["scopes"]}

        write_row = rows["s3-object-write"]
        assert write_row["description"] == "Write objects into a selected S3 bucket/prefix."
        assert write_row["selector"] == "required"
        assert write_row["destructive"] is True
        assert write_row["max_duration_hours"] == 2
        assert write_row["ttl_class"] == "write"

        read_row = rows["s3-read"]
        assert read_row["selector"] == "optional"
        assert read_row["destructive"] is False

        none_row = rows["ec2-inventory-core"]
        assert none_row["selector"] == "none"

    @pytest.mark.anyio
    async def test_unsupported_provider_returns_empty_with_a_note(self, server, as_principal):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "gcp"})
        assert result.is_error is False
        assert result.structured_content["scopes"] == []
        assert result.structured_content["note"]

    @pytest.mark.anyio
    async def test_tencent_provider_returns_only_tencent_scopes(self, server, as_principal):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "tencent"})
        assert result.is_error is False
        assert result.structured_content["note"] is None
        scope_ids = [row["scope_id"] for row in result.structured_content["scopes"]]
        assert scope_ids == ["cos-read", "cvm-read"]

    @pytest.mark.anyio
    async def test_alicloud_provider_returns_only_alicloud_scopes(self, server, as_principal):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "alicloud"})
        assert result.is_error is False
        assert result.structured_content["note"] is None
        scope_ids = [row["scope_id"] for row in result.structured_content["scopes"]]
        assert scope_ids == ["ecs-read", "oss-read"]

    @pytest.mark.anyio
    async def test_aws_provider_never_leaks_other_providers_scopes(self, server, as_principal):
        as_principal(AGENT)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws"})
        scope_ids = {row["scope_id"] for row in result.structured_content["scopes"]}
        assert scope_ids == {
            "cloudwatch-read",
            "dynamodb-item-read",
            "ec2-inventory-core",
            "s3-read",
            "s3-object-write",
        }

    @pytest.mark.anyio
    async def test_non_agent_principal_is_refused_with_the_structured_code(self, server, as_principal):
        as_principal(HUMAN)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "agent_tools_require_agent_connector" in text

    @pytest.mark.anyio
    async def test_missing_scope_is_a_structured_mcp_error(self, server, as_principal):
        no_scope = ApiPrincipal(
            "agent-key-3",
            "api_key",
            "agent-owner@acme.example",
            frozenset(),
            False,
            agent_context=True,
        )
        as_principal(no_scope)
        async with Client(server) as client:
            result = await client.call_tool("list_agent_scopes", {"provider": "aws"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "requests:read" in text


# ---------------------------------------------------------------------------
# request_agent_access
# ---------------------------------------------------------------------------


class TestRequestAgentAccess:
    @pytest.mark.anyio
    async def test_happy_path_creates_pending_request_and_sends_owner_dm(self, server, as_principal):
        as_principal(AGENT)
        with (
            patch("src.api.mcp_agent_tools.resolve_slack_user_id", return_value="U_OWNER") as mock_resolve,
            patch("src.api.mcp_agent_tools.create_agent_request", return_value=FakeAgentRequest()) as mock_create,
            patch("src.api.mcp_agent_tools.send_owner_confirmation_dm") as mock_dm,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-read"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is False
        assert result.structured_content["request_id"] == "agent-abc"
        assert result.structured_content["status"] == "pending_owner_confirmation"
        assert result.structured_content["deduped"] is False
        assert result.structured_content["expires_at"] == "2026-08-26T18:00:00+00:00"

        mock_resolve.assert_called_once()
        assert mock_resolve.call_args.kwargs["require_profile_address"] is True
        assert (
            mock_resolve.call_args.args[0] == "agent-owner@acme.example"
            or mock_resolve.call_args.kwargs.get("email") == "agent-owner@acme.example"
        )

        create_kwargs = mock_create.call_args.kwargs
        assert create_kwargs["user_email"] == "agent-owner@acme.example"
        assert create_kwargs["slack_user_id"] == "U_OWNER"
        assert create_kwargs["provider"] == "aws"
        assert create_kwargs["account_id"] == "123456789012"
        assert create_kwargs["scopes"] == ["s3-read"]

        mock_dm.assert_called_once()

    @pytest.mark.anyio
    async def test_dedupe_hit_sets_deduped_true_and_skips_the_dm(self, server, as_principal):
        as_principal(AGENT)

        class ApprovedDedupeHit(FakeAgentRequest):
            status = "approved"

        with (
            patch("src.api.mcp_agent_tools.resolve_slack_user_id", return_value="U_OWNER"),
            patch("src.api.mcp_agent_tools.create_agent_request", return_value=ApprovedDedupeHit()),
            patch("src.api.mcp_agent_tools.send_owner_confirmation_dm") as mock_dm,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-read"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is False
        assert result.structured_content["deduped"] is True
        assert result.structured_content["status"] == "approved"
        mock_dm.assert_not_called()

    @pytest.mark.anyio
    async def test_dm_send_failure_does_not_lose_the_request(self, server, as_principal):
        as_principal(AGENT)
        with (
            patch("src.api.mcp_agent_tools.resolve_slack_user_id", return_value="U_OWNER"),
            patch("src.api.mcp_agent_tools.create_agent_request", return_value=FakeAgentRequest()),
            patch("src.api.mcp_agent_tools.send_owner_confirmation_dm", side_effect=RuntimeError("slack down")),
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-read"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is False
        assert result.structured_content["request_id"] == "agent-abc"
        assert result.structured_content["status"] == "pending_owner_confirmation"
        assert result.structured_content["note"] == "confirmation_dm_failed"

    @pytest.mark.anyio
    async def test_policy_violation_teaching_text_surfaces_verbatim(self, server, as_principal):
        as_principal(AGENT)
        with (
            patch("src.api.mcp_agent_tools.resolve_slack_user_id", return_value="U_OWNER"),
            patch(
                "src.api.mcp_agent_tools.create_agent_request",
                side_effect=PolicyViolation("scope 's3-object-write' is denied by policy (rule=r1)"),
            ),
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-object-write"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "scope 's3-object-write' is denied by policy (rule=r1)" in text

    @pytest.mark.anyio
    async def test_policy_violation_still_audits_the_failed_attempt(self, server, as_principal):
        """A failed mutation still audits the attempt (spec section 7),
        mirroring request_access's identical failure-audit clause --
        create_agent_request has no failure-path emission of its own."""
        as_principal(AGENT)
        with (
            patch("src.api.mcp_agent_tools.resolve_slack_user_id", return_value="U_OWNER"),
            patch(
                "src.api.mcp_agent_tools.create_agent_request",
                side_effect=PolicyViolation("scope denied"),
            ),
            patch("src.api.mcp_agent_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-object-write"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert mock_audit.call_args.args[0] == "agent.request.create_failed"
        assert mock_audit.call_args.args[1] == "agent-key-1"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_unresolvable_owner_is_a_policy_violation_before_any_create_call(self, server, as_principal):
        as_principal(AGENT)
        with (
            patch(
                "src.api.mcp_agent_tools.resolve_slack_user_id",
                side_effect=PolicyViolation("requester has no Slack account"),
            ),
            patch("src.api.mcp_agent_tools.create_agent_request") as mock_create,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-read"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "no Slack account" in text
        mock_create.assert_not_called()

    @pytest.mark.anyio
    async def test_non_agent_principal_is_refused_with_the_structured_code(self, server, as_principal):
        as_principal(HUMAN)
        with patch("src.api.mcp_agent_tools.create_agent_request") as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-read"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "agent_tools_require_agent_connector" in text
        mock_create.assert_not_called()

    @pytest.mark.anyio
    async def test_missing_scope_is_refused_before_the_agent_context_check(self, server, as_principal):
        as_principal(READER_AGENT)  # agent_context=True but no requests:create
        with patch("src.api.mcp_agent_tools.create_agent_request") as mock_create:
            async with Client(server) as client:
                result = await client.call_tool(
                    "request_agent_access",
                    {
                        "provider": "aws",
                        "account": "123456789012",
                        "scopes": ["s3-read"],
                        "reason": "investigating a customer-reported latency spike",
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "requests:create" in text
        mock_create.assert_not_called()


# ---------------------------------------------------------------------------
# get_agent_session_credentials
# ---------------------------------------------------------------------------


def _fake_invoke_response(body: dict, *, function_error: bool = False) -> dict:
    """A minimal stand-in for boto3 lambda.invoke's return shape: a
    "Payload" object with a .read() returning JSON bytes, mirroring the real
    StreamingBody contract get_agent_session_credentials actually reads."""
    payload = MagicMock()
    payload.read.return_value = json.dumps(body).encode("utf-8")
    response = {"Payload": payload}
    if function_error:
        response["FunctionError"] = "Unhandled"
    return response


AGENT_WITH_SESSION = ApiPrincipal(
    "agent-key-4",
    "api_key",
    "agent-owner@acme.example",
    frozenset({"requests:create", "requests:read"}),
    False,
    session_id="sess-abc123",
    agent_context=True,
)


class TestGetAgentSessionCredentials:
    @pytest.mark.anyio
    async def test_non_agent_principal_is_refused_with_the_structured_code(self, server, as_principal):
        as_principal(HUMAN)
        async with Client(server) as client:
            result = await client.call_tool(
                "get_agent_session_credentials",
                {"request_id": "agent-abc"},
            )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "agent_tools_require_agent_connector" in text

    @pytest.mark.anyio
    async def test_success_relays_credentials_and_env_export(self, server, as_principal):
        as_principal(AGENT)
        body = {
            "access_key_id": "AKIAFAKE",
            "secret_access_key": "fake-secret",
            "session_token": "fake-token",
            "expiration": "2026-08-26T19:00:00+00:00",
            "env_export": "export AWS_ACCESS_KEY_ID=AKIAFAKE\n...",
            "region": "us-gov-west-1",
            "partition": "aws-us-gov",
        }
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response(body)
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        assert result.is_error is False
        content = result.structured_content
        assert content["error_code"] is None
        assert content["message"] is None
        assert content["access_key_id"] == "AKIAFAKE"
        assert content["secret_access_key"] == "fake-secret"
        assert content["session_token"] == "fake-token"
        assert content["expiration"] == "2026-08-26T19:00:00+00:00"
        assert content["env_export"] == body["env_export"]
        assert content["region"] == "us-gov-west-1"
        assert content["partition"] == "aws-us-gov"

    @pytest.mark.anyio
    async def test_invokes_the_worker_by_env_configured_name_with_the_two_fields(
        self,
        server,
        as_principal,
        monkeypatch,
    ):
        as_principal(AGENT)
        monkeypatch.setenv("AGENT_VEND_FUNCTION_NAME", "custom-vend-name")
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response({"error_code": "not_approved"})
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                await client.call_tool("get_agent_session_credentials", {"request_id": "agent-abc"})
        kwargs = client_mock.invoke.call_args.kwargs
        assert kwargs["FunctionName"] == "custom-vend-name:live"
        assert kwargs["InvocationType"] == "RequestResponse"
        payload = json.loads(kwargs["Payload"])
        assert payload == {"request_id": "agent-abc", "caller_email": "agent-owner@acme.example"}

    @pytest.mark.anyio
    async def test_the_lambda_client_is_built_with_no_retries_and_a_35s_read_timeout(
        self,
        server,
        as_principal,
    ):
        """Review follow-up 2: a botocore-retried invoke of a synchronous
        RequestResponse call can execute src.app_vend.lambda_handler TWICE
        for one tool call -- each run mints a real STS credential and writes
        a real ledger row, so a retry is not just wasted work, it can
        double-mint live credentials. The client must be constructed with
        retries explicitly disabled and a read_timeout past the worker's own
        30s Lambda ceiling (agent_vending.tf)."""
        as_principal(AGENT)
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response({"error_code": "not_approved"})
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock) as mock_boto_client:
            async with Client(server) as client:
                await client.call_tool("get_agent_session_credentials", {"request_id": "agent-abc"})
        mock_boto_client.assert_called_once()
        call_args, call_kwargs = mock_boto_client.call_args
        assert call_args[0] == "lambda"
        config = call_kwargs["config"]
        assert config.read_timeout == 35
        assert config.retries == {"max_attempts": 0}

    @pytest.mark.anyio
    async def test_default_function_name_matches_the_terraform_literal(self, server, as_principal):
        """No AGENT_VEND_FUNCTION_NAME env var set -- must still name the
        real terraform-provisioned function (agent_vending.tf's
        aws_lambda_function.agent_vend), not an empty/placeholder string."""
        as_principal(AGENT)
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response({"error_code": "not_approved"})
        with (
            patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock),
            patch.dict("os.environ", {}, clear=False),
        ):
            import os as _os

            _os.environ.pop("AGENT_VEND_FUNCTION_NAME", None)
            async with Client(server) as client:
                await client.call_tool("get_agent_session_credentials", {"request_id": "agent-abc"})
        assert client_mock.invoke.call_args.kwargs["FunctionName"] == "cloud-access-bot-agent-vend:live"

    @pytest.mark.anyio
    async def test_the_invoke_always_names_the_live_alias_never_latest(self, server, as_principal, monkeypatch):
        """Spec 4.2 / Plan 3 Task 5: the worker gained a `live` alias that
        CodeDeploy owns; invoking the bare function name would reach
        $LATEST -- whatever the last apply published, un-canaried and
        un-gated by the readiness hook. Both the env-var override and the
        terraform-literal default must be suffixed the same way, since the
        suffix is appended once in one place rather than split between the
        two code paths (see the invoker's own comment)."""
        as_principal(AGENT)
        monkeypatch.delenv("AGENT_VEND_FUNCTION_NAME", raising=False)
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response({"error_code": "not_approved"})
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                await client.call_tool("get_agent_session_credentials", {"request_id": "agent-abc"})
        name = client_mock.invoke.call_args.kwargs["FunctionName"]
        assert name.endswith(":live"), f"invoked {name!r}, which is $LATEST, not the CodeDeploy-owned alias"

    @pytest.mark.parametrize(
        "code",
        [
            "not_found_or_not_owner",
            "wrong_grant_kind",
            "provider_not_vendable",
            "provider_disabled",
            "partition_mismatch",
            "not_vendable_generation",
            "not_approved",
            "facts_digest_mismatch",
            "grant_expired",
            "grant_nearly_expired",
            "tombstoned",
            "malformed_facts",
            "external_id_unavailable",
            "policy_missing_or_empty",
            "packed_policy_too_large",
            "sts_failure",
            "provider_sts_failure",
            "bad_request",
            "internal_error",
        ],
    )
    @pytest.mark.anyio
    async def test_relays_every_vend_refused_and_worker_own_error_code_with_a_message(
        self,
        server,
        as_principal,
        code,
    ):
        """Every code the worker can ever return (VendRefused's 17 codes,
        Tasks 22/23's provider_sts_failure among them, plus the worker's own
        bad_request/internal_error) must come back as a structured refusal
        with error_code set verbatim and a non-empty teaching message --
        never a bare/unexplained code."""
        as_principal(AGENT)
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response({"error_code": code})
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        assert result.is_error is False
        content = result.structured_content
        from src.api import mcp_agent_tools

        assert content["error_code"] == code
        assert content["message"]
        if code == "provider_disabled":
            assert content["message"] == mcp_agent_tools._REFUSAL_MESSAGES["provider_disabled"]
        if code == "partition_mismatch":
            assert content["message"] == mcp_agent_tools._REFUSAL_MESSAGES["partition_mismatch"]
        assert content["access_key_id"] is None
        assert content["secret_access_key"] is None
        assert content["session_token"] is None
        assert content["env_export"] is None

    def test_every_refusal_code_this_tool_can_ever_surface_has_a_message(self):
        """Coverage test (not exercised through the MCP client): asserts
        _REFUSAL_MESSAGES carries a non-empty entry for all 17 VendRefused
        codes (src.core.vending's documented vocabulary, including Tasks
        22/23's provider_sts_failure raised by the Tencent/Alicloud dispatch
        targets) plus this tool's own three (bad_request, internal_error,
        token_family_tombstoned) -- 20 total. A code added to vending.py's
        vocabulary without a matching entry here would otherwise surface to
        a caller as an unexplained error_code with no guidance."""
        from src.api import mcp_agent_tools

        vend_refused_codes = {
            "not_found_or_not_owner",
            "wrong_grant_kind",
            "provider_not_vendable",
            "provider_disabled",
            "partition_mismatch",
            "not_vendable_generation",
            "not_approved",
            "facts_digest_mismatch",
            "grant_expired",
            "grant_nearly_expired",
            "tombstoned",
            "malformed_facts",
            "external_id_unavailable",
            "policy_missing_or_empty",
            "packed_policy_too_large",
            "sts_failure",
            "provider_sts_failure",
        }
        tool_own_codes = {"bad_request", "internal_error", "token_family_tombstoned"}
        expected = vend_refused_codes | tool_own_codes
        assert expected <= set(mcp_agent_tools._REFUSAL_MESSAGES)
        for code in expected:
            assert mcp_agent_tools._REFUSAL_MESSAGES[code].strip(), f"{code} has an empty message"

    @pytest.mark.anyio
    async def test_token_family_tombstoned_refuses_before_invoking_the_worker(self, server, as_principal):
        as_principal(AGENT_WITH_SESSION)
        with (
            patch("src.api.mcp_agent_tools.is_token_family_tombstoned", return_value=True) as mock_tombstoned,
            patch("src.api.mcp_agent_tools.boto3.client") as mock_boto_client,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        mock_tombstoned.assert_called_once_with("sess-abc123")
        mock_boto_client.assert_not_called()
        assert result.is_error is False
        content = result.structured_content
        assert content["error_code"] == "token_family_tombstoned"
        assert content["message"]
        assert content["access_key_id"] is None

    @pytest.mark.anyio
    async def test_blank_session_id_skips_the_tombstone_check(self, server, as_principal):
        """AGENT has session_id="" (an API key, not an OAuth session) -- there
        is no family to check, so the guard must not even call the tombstone
        lookup, let alone refuse on it."""
        as_principal(AGENT)
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response({"error_code": "not_approved"})
        with (
            patch("src.api.mcp_agent_tools.is_token_family_tombstoned") as mock_tombstoned,
            patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock),
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        mock_tombstoned.assert_not_called()
        assert result.structured_content["error_code"] == "not_approved"

    @pytest.mark.anyio
    async def test_worker_function_error_refuses_internal_error_without_reading_the_payload(
        self,
        server,
        as_principal,
    ):
        as_principal(AGENT)
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response(
            {"errorMessage": "some raw traceback text DoNotLeakThisMarker"},
            function_error=True,
        )
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        content = result.structured_content
        assert content["error_code"] == "internal_error"
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "DoNotLeakThisMarker" not in text

    @pytest.mark.anyio
    async def test_invoke_itself_raising_refuses_internal_error_without_leaking_the_exception(
        self,
        server,
        as_principal,
    ):
        as_principal(AGENT)
        client_mock = Mock()
        client_mock.invoke.side_effect = RuntimeError("raw AWS detail DoNotLeakThisMarkerEither")
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        assert result.structured_content["error_code"] == "internal_error"
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "DoNotLeakThisMarkerEither" not in text

    @pytest.mark.anyio
    async def test_unparseable_payload_refuses_internal_error(self, server, as_principal):
        as_principal(AGENT)
        client_mock = Mock()
        bad_payload = MagicMock()
        bad_payload.read.return_value = b"not json"
        client_mock.invoke.return_value = {"Payload": bad_payload}
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": "agent-abc"},
                )
        assert result.structured_content["error_code"] == "internal_error"

    @pytest.mark.anyio
    async def test_never_logs_the_response_body_on_success_or_failure(self, server, as_principal, caplog):
        """Extends this module's logging-discipline rule (module docstring:
        'NEVER logs the response body') to get_agent_session_credentials --
        neither a successful credential payload nor a refusal payload may
        ever appear in a log line."""
        as_principal(AGENT)
        secret_marker = "s3cr3tDoNotLogThisAnywhereMarker"
        body = {
            "access_key_id": "AKIAFAKE",
            "secret_access_key": secret_marker,
            "session_token": "fake-token",
            "expiration": "2026-08-26T19:00:00+00:00",
            "env_export": f"export AWS_SECRET_ACCESS_KEY={secret_marker}",
        }
        client_mock = Mock()
        client_mock.invoke.return_value = _fake_invoke_response(body)
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=client_mock):
            async with Client(server) as client:
                await client.call_tool("get_agent_session_credentials", {"request_id": "agent-abc"})
        for record in caplog.records:
            assert secret_marker not in record.getMessage()


# ---------------------------------------------------------------------------
# get_request_status (existing tool, extended): logical expiry on read
# ---------------------------------------------------------------------------


class TestGetRequestStatusAgentExtension:
    @pytest.mark.anyio
    async def test_stale_pending_agent_row_is_timed_out_before_answering(self, server, as_principal):
        as_principal(AGENT)

        class StaleThenTimedOut:
            def __init__(self, status):
                self.request_id = "agent-abc"
                self.status = status
                self.cloud_provider = "aws"
                self.account_id = "123456789012"
                self.permission = "s3-read"
                self.user_email = "agent-owner@acme.example"
                self.created_at = "2026-08-26T00:00:00+00:00"
                self.justification = "why"
                self.requested_duration_hours = None
                self.approved_duration_hours = None
                self.grant_kind = "agent_session"

        pending = StaleThenTimedOut("pending_owner_confirmation")
        timed_out = StaleThenTimedOut("owner_confirmation_timeout")

        with (
            patch("src.api.mcp_tools.get_grant", side_effect=[pending, timed_out]),
            patch("src.api.mcp_tools.is_owner_confirmation_expired", return_value=True),
            patch("src.api.mcp_tools.timeout_owner_confirmation") as mock_timeout,
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "agent-abc"})

        assert result.is_error is False
        assert result.structured_content["status"] == "owner_confirmation_timeout"
        mock_timeout.assert_called_once_with("agent-abc")

    @pytest.mark.anyio
    async def test_repair_failure_never_fails_the_read_and_leaks_no_raw_text(self, server, as_principal):
        """The logical-expiry repair is a courtesy on top of an already-
        successful, already-ownership-checked read -- a raw AWS error (e.g.
        botocore's ClientError) escaping timeout_owner_confirmation must
        never fail the tool call or echo unvetted exception text back to the
        caller. The un-repaired row's own status is still returned."""
        as_principal(AGENT)

        class StillPending:
            request_id = "agent-abc"
            status = "pending_owner_confirmation"
            cloud_provider = "aws"
            account_id = "123456789012"
            permission = "s3-read"
            user_email = "agent-owner@acme.example"
            created_at = "2026-08-26T00:00:00+00:00"
            justification = "why"
            requested_duration_hours = None
            approved_duration_hours = None
            grant_kind = "agent_session"

        class FakeClientError(Exception):
            def __init__(self):
                super().__init__(
                    "An error occurred (ConditionalCheckFailedException) when "
                    "calling the UpdateItem operation: internal AWS detail"
                )

        with (
            patch("src.api.mcp_tools.get_grant", return_value=StillPending()),
            patch("src.api.mcp_tools.is_owner_confirmation_expired", return_value=True),
            patch("src.api.mcp_tools.timeout_owner_confirmation", side_effect=FakeClientError()),
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "agent-abc"})

        assert result.is_error is False
        assert result.structured_content["status"] == "pending_owner_confirmation"
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "ConditionalCheckFailedException" not in text
        assert "internal AWS detail" not in text

    @pytest.mark.anyio
    async def test_post_repair_reread_notfound_surfaces_the_standard_not_found_error(self, server, as_principal):
        """The write half of the repair succeeds (timeout_owner_confirmation
        returns True), but the RE-READ that follows raises NotFound -- the
        row is genuinely gone. This must surface as the tool's standard
        not-found error, never as a silently-returned STALE pre-repair row
        (which would misreport "pending_owner_confirmation" for a row that
        was just transitioned out of that status and is no longer readable)."""
        as_principal(AGENT)

        class StillPending:
            request_id = "agent-abc"
            status = "pending_owner_confirmation"
            cloud_provider = "aws"
            account_id = "123456789012"
            permission = "s3-read"
            user_email = "agent-owner@acme.example"
            created_at = "2026-08-26T00:00:00+00:00"
            justification = "why"
            requested_duration_hours = None
            approved_duration_hours = None
            grant_kind = "agent_session"

        with (
            patch("src.api.mcp_tools.get_grant", side_effect=[StillPending(), NotFound("gone")]),
            patch("src.api.mcp_tools.is_owner_confirmation_expired", return_value=True),
            patch("src.api.mcp_tools.timeout_owner_confirmation", return_value=True),
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "agent-abc"})

        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "not found" in text.lower()
        # Never the stale pre-repair status leaking through as a "successful" answer.
        assert (
            result.structured_content is None or result.structured_content.get("status") != "pending_owner_confirmation"
        )

    @pytest.mark.anyio
    async def test_post_repair_reread_other_failure_falls_back_to_the_pre_repair_row(self, server, as_principal):
        """A NON-NotFound failure on the post-repair re-read (a transient AWS
        blip, unlike a genuine NotFound) must still preserve read
        availability -- fall back to the pre-repair row rather than failing
        the whole tool call."""
        as_principal(AGENT)

        class StillPending:
            request_id = "agent-abc"
            status = "pending_owner_confirmation"
            cloud_provider = "aws"
            account_id = "123456789012"
            permission = "s3-read"
            user_email = "agent-owner@acme.example"
            created_at = "2026-08-26T00:00:00+00:00"
            justification = "why"
            requested_duration_hours = None
            approved_duration_hours = None
            grant_kind = "agent_session"

        class FakeTransientError(Exception):
            pass

        with (
            patch("src.api.mcp_tools.get_grant", side_effect=[StillPending(), FakeTransientError("blip")]),
            patch("src.api.mcp_tools.is_owner_confirmation_expired", return_value=True),
            patch("src.api.mcp_tools.timeout_owner_confirmation", return_value=True),
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "agent-abc"})

        assert result.is_error is False
        assert result.structured_content["status"] == "pending_owner_confirmation"

    @pytest.mark.anyio
    async def test_non_owner_agent_row_is_nonexistent_and_triggers_no_timeout_side_effect(self, server, as_principal):
        """The ownership gate must run BEFORE any self-heal repair -- a
        non-owner must never be able to trigger a state transition on
        someone else's request by guessing its id (a write oracle on top of
        the existing enumeration-oracle guard)."""
        as_principal(HUMAN)  # human@acme.example -- not the row's owner

        class OtherOwnersRow:
            request_id = "agent-abc"
            status = "pending_owner_confirmation"
            cloud_provider = "aws"
            account_id = "123456789012"
            permission = "s3-read"
            user_email = "agent-owner@acme.example"
            created_at = "2020-01-01T00:00:00+00:00"  # long past any timeout window
            justification = "why"
            requested_duration_hours = None
            approved_duration_hours = None
            grant_kind = "agent_session"

        with (
            patch("src.api.mcp_tools.get_grant", return_value=OtherOwnersRow()),
            patch("src.api.mcp_tools.timeout_owner_confirmation") as mock_timeout,
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "agent-abc"})

        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "not found" in text.lower()
        mock_timeout.assert_not_called()

    @pytest.mark.anyio
    async def test_already_timed_out_row_is_passed_on_so_its_slot_is_released(self, server, as_principal):
        as_principal(HUMAN)

        class TimedOutRow:
            request_id = "agent-abc"
            status = "owner_confirmation_timeout"
            cloud_provider = "aws"
            account_id = "123456789012"
            permission = "s3-read"
            user_email = "human@acme.example"
            created_at = "2020-01-01T00:00:00+00:00"
            justification = "why"
            requested_duration_hours = None
            approved_duration_hours = None
            grant_kind = "agent_session"

        with (
            patch("src.api.mcp_tools.get_grant", return_value=TimedOutRow()),
            patch("src.api.mcp_tools.timeout_owner_confirmation", return_value=False) as mock_timeout,
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "agent-abc"})

        assert result.structured_content["status"] == "owner_confirmation_timeout"
        mock_timeout.assert_called_once_with("agent-abc")

    @pytest.mark.anyio
    async def test_non_agent_row_status_untouched_by_the_expiry_check(self, server, as_principal):
        """A normal (non-agent_session) request must never be routed through
        the agent-only expiry repair."""
        as_principal(HUMAN)

        class OrdinaryRow:
            request_id = "req-xyz"
            status = "pending"
            cloud_provider = "aws"
            account_id = "123456789012"
            permission = "ReadOnlyAccess"
            user_email = "human@acme.example"
            created_at = "2020-01-01T00:00:00+00:00"
            justification = "why"
            requested_duration_hours = None
            approved_duration_hours = None
            grant_kind = None

        with (
            patch("src.api.mcp_tools.get_grant", return_value=OrdinaryRow()),
            patch("src.api.mcp_tools.timeout_owner_confirmation") as mock_timeout,
        ):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "req-xyz"})

        assert result.is_error is False
        assert result.structured_content["status"] == "pending"
        mock_timeout.assert_not_called()
