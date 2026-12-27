"""MCP admin-tool tests: approve_request, deny_request. Same conventions as
test_mcp_request_access.py (Task 10) / test_mcp_read_tools.py (Task 11) -- the
SDK's in-memory Client, identity set directly on the ContextVar, no HTTP layer.

Seam notes (see task-12-report.md for the full narrative):

* The plan's original spec named ``core.approvals.approve``/``deny``. Those
  are Slack-shaped: they return ``None`` unconditionally and report
  request-not-found / wrong-status through a ``presenter``. Off Slack the
  presenter messages nobody (``StoredCopiesPresenter``, issue #44, only
  redraws the stored approval copies), so those failures would go completely
  silent: a nonexistent or already-resolved request_id would answer as if it succeeded.
  ``approve_for_actor``/``deny_for_actor`` are the RAISING wrappers
  ``src/api/routers/admin_actions.py`` (the Phase 4 precedent) already uses
  for exactly this reason -- they raise ``NotFound``/``InvalidState`` instead.
  This module mirrors that router: same seam, same keyword args
  (``approver_id``, not ``approver``; explicit ``client``), ``source="mcp"``,
  ``actor_type="api_key"``.
* Core owns the SUCCESS audit emissions. ``approve_for_actor`` -> ``approve``
  emits ``request.approved`` and ``deny_for_actor`` -> ``deny`` emits
  ``request.denied`` from inside ``core.approvals`` itself (see
  ``admin_actions.py``'s module docstring: "Core owns the SUCCESS
  emissions... emitting a success row here would duplicate the audit trail").
  This tool must NOT emit its own success row -- mirrored here the same way
  Task 10 pinned it for ``request_access``: a happy-path test asserts
  ``emit`` was never called.
* The FAILURE audits (``request.approve_failed`` / ``request.deny_failed``)
  ARE this module's responsibility -- core's ``*_for_actor`` wrappers raise
  but do not audit the failure themselves. Mirrors
  ``admin_actions.py::_audit_failure`` and Task 10's ``request.create_failed``
  failure-audit pattern: ``actor=principal.actor`` (the key_id),
  ``actor_type="api_key"``.
* ``deny_for_actor``'s blank/oversize-reason guard is INSIDE the wrapped
  ``deny`` engine and raises a bare ``ValueError`` there, which is
  deliberately NOT a ``CoreError`` core promises to raise for this wrapper
  (see its own docstring: "ValueError from the engine's own blank/oversize
  reason guard is deliberately NOT caught -- the caller validates the reason
  before reaching core"). So this tool validates non-blank ``reason`` itself,
  before ever calling core, exactly like ``request_access`` validates
  ``justification`` before calling ``create_request``.
* Both tools require ``approvals:write`` -- the SAME scope
  ``POST /v1/requests/{id}/approve`` and ``/deny`` require, per
  ``admin_actions.py``'s router dependencies.
"""

from unittest.mock import patch

import pytest

from mcp import Client
from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal
from src.core.approvals import DENIAL_REASON_MAX_LENGTH
from src.core.errors import InvalidState, NotFound, ProviderDisabled

ADMIN_KEY = ApiPrincipal(
    "keyadmin", "api_key", "admin-agent@acme.example", frozenset({"requests:read", "approvals:write"}), True
)
NON_ADMIN_KEY = ApiPrincipal(
    "keyuser", "api_key", "agent@acme.example", frozenset({"requests:create", "requests:read"}), False
)
NO_SCOPE_KEY = ApiPrincipal("keynoscope", "api_key", "noscope@acme.example", frozenset(), False)
# A key whose owner_email is BLANK. Not hypothetical: src/api/scim/auth.py's
# principal_from_scim_token_record builds ApiPrincipal(email="") deliberately,
# and src/api/principal.py::principal_from_key_record takes
# record["owner_email"] unvalidated -- so a key row with a missing/empty
# owner_email produces exactly this principal. It MUST hold approvals:write:
# without that scope the scope gate refuses first and a test using it would
# pass for the wrong reason (see test_the_scope_gate_still_runs_first).
BLANK_EMAIL_KEY = ApiPrincipal("keyblank", "api_key", "", frozenset({"requests:read", "approvals:write"}), True)

ALL_ADMIN_TOOLS = ("approve_request", "deny_request")

_TOOL_ARGS = {
    "approve_request": {"request_id": "req-abc"},
    "deny_request": {"request_id": "req-abc", "reason": "policy violation"},
}


class FakeApproved:
    request_id = "req-abc"
    status = "approved"


class FakeDenied:
    request_id = "req-abc"
    status = "denied"


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    """See test_mcp_request_access.py's identical fixture for why this resets
    via ``current_principal.set(None)`` rather than ``reset(token)``."""

    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


class TestApproveRequest:
    @pytest.mark.anyio
    async def test_provider_disabled_is_tool_error_with_govcloud_copy(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with patch(
            "src.api.mcp_tools.approve_for_actor",
            side_effect=ProviderDisabled("aws-gov", "approve", "AWS GovCloud"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        message = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "AWS GovCloud is currently unavailable" in message

    @pytest.mark.anyio
    async def test_approve_requires_approvals_write(self, server, as_principal):
        as_principal(NON_ADMIN_KEY)
        with patch("src.api.mcp_tools.approve_for_actor") as mock_approve:
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "approvals:write" in text
        mock_approve.assert_not_called()

    @pytest.mark.anyio
    async def test_approve_calls_core_with_key_owner_as_approver(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        assert result.structured_content["request_id"] == "req-abc"
        assert result.structured_content["status"] == "approved"
        assert result.structured_content["approver"] == "admin-agent@acme.example"
        kwargs = mock_approve.call_args.kwargs
        assert kwargs["request_id"] == "req-abc"
        assert kwargs["approver_id"] == "admin-agent@acme.example"
        assert kwargs["client"] == "fake-client"
        assert kwargs["source"] == "mcp"
        assert kwargs["actor_type"] == "api_key"

    @pytest.mark.anyio
    async def test_approve_actor_is_the_key_id_not_the_owner_email(self, server, as_principal):
        """Task 5: ``actor=principal.actor`` (the key_id, "keyadmin" for
        ADMIN_KEY) must reach core separately from ``approver_id``, which
        stays the owner email -- mirrors admin_actions.py's identical
        guarantee for the HTTP route."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                await client.call_tool("approve_request", {"request_id": "req-abc"})
        kwargs = mock_approve.call_args.kwargs
        assert kwargs["actor"] == "keyadmin"
        assert kwargs["actor"] != "admin-agent@acme.example"
        assert kwargs["approver_id"] == "admin-agent@acme.example"

    @pytest.mark.anyio
    async def test_approve_is_audited_with_key_identity_on_failure(self, server, as_principal):
        """Failure audits carry the key's identity (actor=key_id,
        actor_type="api_key") -- mirrors request_access's request.create_failed
        pattern, since core's *_for_actor wrappers raise but do not audit."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.approve_for_actor", side_effect=NotFound("no such request")),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-ghost"})
        assert result.is_error is True
        assert mock_audit.call_args.args[0] == "request.approve_failed"
        assert mock_audit.call_args.args[1] == "keyadmin"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_invalid_state_becomes_tool_error_and_audits_failure(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch(
                "src.api.mcp_tools.approve_for_actor",
                side_effect=InvalidState("already approved", current_status="approved"),
            ),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "already approved" in text
        assert mock_audit.call_args.args[0] == "request.approve_failed"
        assert mock_audit.call_args.args[1] == "keyadmin"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_approve_non_core_error_becomes_a_generic_tool_error_and_is_audited(self, server, as_principal):
        """approve_for_actor's underlying approve() drives real Slack calls
        and cloud provisioning; a non-CoreError (SlackApiError, a botocore
        ClientError, etc.) can escape from deep inside that machinery. Same
        shape as request_access's identical regression pin: it must become a
        structured, generically-worded ToolError and still be audited, not
        propagate as an unhandled 500-equivalent."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.approve_for_actor", side_effect=RuntimeError("slack rate limited")),
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "slack rate limited" not in text  # no internals leaked
        assert "internal error" in text.lower()
        assert mock_audit.call_args.args[0] == "request.approve_failed"
        assert mock_audit.call_args.args[1] == "keyadmin"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_approve_happy_path_never_emits_its_own_audit_row(self, server, as_principal):
        """Regression pin for the double-audit trap: core's approve_for_actor
        -> approve already emits request.approved from inside core.approvals.
        If this tool ALSO called emit() on success, the same request_id would
        get two audit rows."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()),
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        mock_audit.assert_not_called()

    @pytest.mark.anyio
    async def test_no_principal_is_denied(self, server):
        with patch("src.api.mcp_tools.approve_for_actor") as mock_approve:
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        mock_approve.assert_not_called()


class TestDenyRequest:
    @pytest.mark.anyio
    async def test_deny_requires_approvals_write(self, server, as_principal):
        as_principal(NON_ADMIN_KEY)
        with patch("src.api.mcp_tools.deny_for_actor") as mock_deny:
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "no longer needed"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "approvals:write" in text
        mock_deny.assert_not_called()

    @pytest.mark.anyio
    async def test_deny_requires_a_reason(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with patch("src.api.mcp_tools.deny_for_actor") as mock_deny:
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "   "})
        assert result.is_error is True
        mock_deny.assert_not_called()

    @pytest.mark.anyio
    async def test_deny_rejects_a_reason_over_the_core_length_bound(self, server, as_principal):
        """Mirrors core.approvals.deny's own DENIAL_REASON_MAX_LENGTH guard
        (imported here, same as src/api/routers/admin_actions.py's DenyBody
        validator) -- deny_for_actor does not catch that guard's bare
        ValueError, so an oversize reason must be rejected before core."""
        as_principal(ADMIN_KEY)
        oversize_reason = "x" * (DENIAL_REASON_MAX_LENGTH + 1)
        with patch("src.api.mcp_tools.deny_for_actor") as mock_deny:
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": oversize_reason})
        assert result.is_error is True
        mock_deny.assert_not_called()

    @pytest.mark.anyio
    async def test_deny_passes_reason_to_core_and_audit(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.deny_for_actor", return_value=FakeDenied()) as mock_deny,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})
        assert result.is_error is False
        assert result.structured_content["request_id"] == "req-abc"
        assert result.structured_content["status"] == "denied"
        assert result.structured_content["approver"] == "admin-agent@acme.example"
        assert result.structured_content["reason"] == "policy violation"
        kwargs = mock_deny.call_args.kwargs
        assert kwargs["request_id"] == "req-abc"
        assert kwargs["approver_id"] == "admin-agent@acme.example"
        assert kwargs["reason"] == "policy violation"
        assert kwargs["client"] == "fake-client"
        assert kwargs["source"] == "mcp"
        assert kwargs["actor_type"] == "api_key"

    @pytest.mark.anyio
    async def test_deny_actor_is_the_key_id_not_the_owner_email(self, server, as_principal):
        """Task 5: mirrors test_approve_actor_is_the_key_id_not_the_owner_email
        for deny_request."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.deny_for_actor", return_value=FakeDenied()) as mock_deny,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})
        kwargs = mock_deny.call_args.kwargs
        assert kwargs["actor"] == "keyadmin"
        assert kwargs["actor"] != "admin-agent@acme.example"
        assert kwargs["approver_id"] == "admin-agent@acme.example"

    @pytest.mark.anyio
    async def test_deny_failure_is_audited_with_key_identity_and_reason(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.deny_for_actor", side_effect=NotFound("no such request")),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "deny_request", {"request_id": "req-ghost", "reason": "policy violation"}
                )
        assert result.is_error is True
        assert mock_audit.call_args.args[0] == "request.deny_failed"
        assert mock_audit.call_args.args[1] == "keyadmin"
        assert mock_audit.call_args.args[2] == "api_key"
        assert mock_audit.call_args.kwargs["details"]["reason"] == "policy violation"

    @pytest.mark.anyio
    async def test_deny_invalid_state_becomes_tool_error_and_audits_failure(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch(
                "src.api.mcp_tools.deny_for_actor", side_effect=InvalidState("already denied", current_status="denied")
            ),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "already denied" in text
        assert mock_audit.call_args.args[0] == "request.deny_failed"

    @pytest.mark.anyio
    async def test_deny_non_core_error_becomes_a_generic_tool_error_and_is_audited(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.deny_for_actor", side_effect=RuntimeError("slack rate limited")),
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "slack rate limited" not in text
        assert "internal error" in text.lower()
        assert mock_audit.call_args.args[0] == "request.deny_failed"
        assert mock_audit.call_args.args[1] == "keyadmin"
        assert mock_audit.call_args.args[2] == "api_key"

    @pytest.mark.anyio
    async def test_deny_happy_path_never_emits_its_own_audit_row(self, server, as_principal):
        """Regression pin for the double-audit trap on the deny side: core's
        deny_for_actor -> deny already emits request.denied from inside
        core.approvals."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.deny_for_actor", return_value=FakeDenied()),
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})
        assert result.is_error is False
        mock_audit.assert_not_called()

    @pytest.mark.anyio
    async def test_no_principal_is_denied(self, server):
        with patch("src.api.mcp_tools.deny_for_actor") as mock_deny:
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "policy violation"})
        assert result.is_error is True
        mock_deny.assert_not_called()


class _FakeRequest:
    """The shape ``_refuse_self_decision`` reads off ``core.grants.get_grant``:
    only ``user_email``."""

    def __init__(self, user_email):
        self.user_email = user_email


class TestSelfApprovalGuard:
    """A principal may not decide its OWN request.

    ``approve_request``/``deny_request`` record ``approver_id=principal.email``.
    The two scopes are separable (``requests:create`` vs ``approvals:write``)
    and no live key holds both today, so this is not currently exploitable --
    but a key granted both could file a request and approve it on the next
    call, which would make the MCP manual-approval floor in
    ``services.submission_delivery`` (pinned in
    ``tests/services/test_submission_ladder.py``) purely decorative.

    ADMIN_KEY is is_admin=True on purpose: there is deliberately NO admin
    exemption. An admin self-approving over MCP is exactly what the floor
    exists to stop.
    """

    @pytest.mark.anyio
    async def test_requester_cannot_approve_own_request(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("admin-agent@acme.example")),
            patch("src.api.mcp_tools.approve_for_actor") as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "own request" in text.lower()
        # Refused BEFORE core -- no grant is provisioned, not merely reported.
        mock_approve.assert_not_called()

    @pytest.mark.anyio
    async def test_requester_cannot_deny_own_request(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("admin-agent@acme.example")),
            patch("src.api.mcp_tools.deny_for_actor") as mock_deny,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "changed my mind"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "own request" in text.lower()
        mock_deny.assert_not_called()

    @pytest.mark.anyio
    async def test_another_principal_can_still_approve(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("dana@acme.example")),
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        assert result.structured_content["status"] == "approved"
        mock_approve.assert_called_once()

    @pytest.mark.anyio
    async def test_another_principal_can_still_deny(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("dana@acme.example")),
            patch("src.api.mcp_tools.deny_for_actor", return_value=FakeDenied()) as mock_deny,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "deny_request", {"request_id": "req-abc", "reason": "role not approved here"}
                )
        assert result.is_error is False
        assert result.structured_content["status"] == "denied"
        mock_deny.assert_called_once()

    @pytest.mark.anyio
    async def test_comparison_is_case_and_whitespace_insensitive(self, server, as_principal):
        """``_normalize_email`` is ``.strip().casefold()``. The guard is about
        IDENTITY, not spelling -- a stored address that differs only in case or
        surrounding whitespace is still the same person."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("  Admin-Agent@Acme.Example ")),
            patch("src.api.mcp_tools.approve_for_actor") as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "own request" in text.lower()
        mock_approve.assert_not_called()

    @pytest.mark.anyio
    async def test_blank_requester_email_does_not_refuse_approval(self, server, as_principal):
        """THE OUTAGE TEST. ``core.requests.build_provisional`` hardcodes
        ``user_email=""`` for EVERY source, and ``_normalize_email`` maps blank
        to ``""``. Two blanks compare EQUAL, so an unguarded equality would
        refuse every approval of a request whose email has not resolved yet --
        a total outage of the MCP approval path. Both sides must be non-blank
        before the guard bites."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("")),
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        mock_approve.assert_called_once()

    @pytest.mark.anyio
    async def test_a_blank_approver_and_a_blank_requester_still_approves(self, server, as_principal):
        """THE DISCRIMINATING CELL: blank approver x blank requester.

        The guard carries two blank-side protections -- ``if not approver:
        return`` and the ``requester and`` conjunct -- and they are MUTUALLY
        REDUNDANT: each alone rules out the single dangerous cell, so removing
        either ONE is a semantically equivalent transformation that no test can
        detect (with the early return in place ``approver`` is non-blank, so
        ``approver == requester`` is already False against a blank requester;
        with the conjunct in place a blank approver short-circuits anyway).

        Removing BOTH -- collapsing the guard to a naive ``approver ==
        requester`` -- is the refactor that bites, and this cell is the ONLY
        input on which it diverges: ``"" == ""`` is True, so every approval of
        a request whose email has not resolved yet would be refused. A total
        outage of the MCP approval path. Both shapes are live: SCIM builds
        ApiPrincipal(email="") on purpose, principal_from_key_record passes
        record["owner_email"] through unvalidated, and build_provisional
        hardcodes user_email="" for every source until
        initialize_submission_request resolves it.
        """
        as_principal(BLANK_EMAIL_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("")),
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        mock_approve.assert_called_once()

    @pytest.mark.anyio
    async def test_a_blank_approver_and_a_blank_requester_still_denies(self, server, as_principal):
        """The guard is called from BOTH tools, so the outage cell is pinned at
        both call sites -- deny_request could regress independently."""
        as_principal(BLANK_EMAIL_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("")),
            patch("src.api.mcp_tools.deny_for_actor", return_value=FakeDenied()) as mock_deny,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "deny_request", {"request_id": "req-abc", "reason": "duplicate request"}
                )
        assert result.is_error is False
        mock_deny.assert_called_once()

    @pytest.mark.anyio
    async def test_a_non_string_requester_email_does_not_refuse_approval(self, server, as_principal):
        """``_normalize_email`` maps a non-string to ``""`` too -- same
        fail-open direction, not a TypeError out of the guard."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest(None)),
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        mock_approve.assert_called_once()

    @pytest.mark.anyio
    async def test_a_failed_load_leaves_the_guard_inert(self, server, as_principal):
        """The load FAILS OPEN, deliberately. This guard stops one specific
        self-approval; it is NOT the access boundary (the ``approvals:write``
        check is). A DynamoDB blip must not turn into a refused approval, and
        a nonexistent request_id must keep answering the way it does today --
        core's NotFound, audited by this module's own failure path -- not a
        new, differently-worded refusal from here."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", side_effect=RuntimeError("dynamo unavailable")),
            patch("src.api.mcp_tools.approve_for_actor", return_value=FakeApproved()) as mock_approve,
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is False
        mock_approve.assert_called_once()

    @pytest.mark.anyio
    async def test_a_not_found_request_still_answers_through_core(self, server, as_principal):
        """Companion to the above, on the shape that actually happens: an
        unknown request_id. The guard must not intercept it -- core raises
        NotFound and this module audits request.approve_failed, exactly as
        pinned by test_approve_is_audited_with_key_identity_on_failure."""
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", side_effect=NotFound("no such request")),
            patch("src.api.mcp_tools.approve_for_actor", side_effect=NotFound("no such request")),
            patch("src.api.mcp_tools.get_slack_client", return_value="fake-client"),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-ghost"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "own request" not in text.lower()
        assert mock_audit.call_args.args[0] == "request.approve_failed"

    @pytest.mark.anyio
    async def test_the_scope_gate_still_runs_first(self, server, as_principal):
        """Ordering: a key WITHOUT approvals:write is refused on the scope, and
        the guard never even loads the request. The scope check is the access
        boundary; this guard is not."""
        as_principal(NON_ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant") as mock_get,
            patch("src.api.mcp_tools.approve_for_actor") as mock_approve,
        ):
            async with Client(server) as client:
                result = await client.call_tool("approve_request", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "approvals:write" in text
        mock_get.assert_not_called()
        mock_approve.assert_not_called()

    @pytest.mark.anyio
    async def test_a_blank_reason_is_still_rejected(self, server, as_principal):
        """A blank reason from a NON-self denier still answers on the reason.

        The guard now runs first (immediately after the scope check, matching
        approve_request), so ``get_grant`` IS consulted -- but ``mock_get``
        returns a MagicMock whose ``user_email`` cannot equal the principal's,
        so the guard is inert and the pre-existing reason message surfaces
        unchanged. Previously this test also asserted ``get_grant`` was never
        called; that assertion pinned the OLD ordering, not this behaviour, and
        was dropped when the guard moved. Both outcome assertions are intact.
        """
        as_principal(ADMIN_KEY)
        with patch("src.api.mcp_tools.get_grant"), patch("src.api.mcp_tools.deny_for_actor") as mock_deny:
            async with Client(server) as client:
                result = await client.call_tool("deny_request", {"request_id": "req-abc", "reason": "   "})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "reason is required" in text
        mock_deny.assert_not_called()

    @pytest.mark.anyio
    async def test_a_self_denier_hears_about_the_self_denial_not_the_reason(self, server, as_principal):
        """The reordering's whole point: an over-long reason no longer masks the
        fact that this is the caller's OWN request.

        Both errors apply -- the guard is checked first (as in approve_request),
        so the caller learns the thing they cannot fix by editing the reason.
        """
        as_principal(ADMIN_KEY)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=_FakeRequest("admin-agent@acme.example")),
            patch("src.api.mcp_tools.deny_for_actor") as mock_deny,
        ):
            async with Client(server) as client:
                result = await client.call_tool(
                    "deny_request",
                    {
                        "request_id": "req-abc",
                        "reason": "x" * (DENIAL_REASON_MAX_LENGTH + 1),
                    },
                )
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "own request" in text.lower()
        assert "at most" not in text
        mock_deny.assert_not_called()


class TestAdminToolsAreListedForEveryClient:
    """The SDK's tool list is static -- both admin tools are always registered
    regardless of the caller's scopes; enforcement is per-call via the scope
    gate, not by hiding the tool from list_tools(). This pins the enforcement
    point: a non-admin key sees both tools in the list but still gets
    is_error=True when it actually calls them."""

    @pytest.mark.anyio
    async def test_admin_tools_are_listed_for_every_client(self, server, as_principal):
        as_principal(NON_ADMIN_KEY)
        async with Client(server) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            for tool_name in ALL_ADMIN_TOOLS:
                assert tool_name in tools

            for tool_name in ALL_ADMIN_TOOLS:
                with (
                    patch("src.api.mcp_tools.approve_for_actor") as mock_approve,
                    patch("src.api.mcp_tools.deny_for_actor") as mock_deny,
                ):
                    result = await client.call_tool(tool_name, _TOOL_ARGS[tool_name])
                assert result.is_error is True
                mock_approve.assert_not_called()
                mock_deny.assert_not_called()


class TestEveryToolDocumentsItself:
    """Extends Task 11's coverage (deriving parametrization from list_tools())
    to automatically include the two new admin tools -- no hand-maintained
    tuple to fall out of sync."""

    @pytest.mark.anyio
    async def test_admin_tools_document_their_parameters_and_have_an_example(self, server):
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        for tool_name in ALL_ADMIN_TOOLS:
            tool = tools[tool_name]
            properties = tool.input_schema.get("properties", {})
            for parameter_name in properties:
                assert parameter_name in tool.description, (
                    f"{tool_name}'s description never mentions its own parameter {parameter_name!r}"
                )
            assert "Example" in tool.description

    @pytest.mark.anyio
    @pytest.mark.parametrize("tool_name", ALL_ADMIN_TOOLS)
    async def test_admin_tool_docstrings_warn_about_real_production_access_and_self_approval(self, server, tool_name):
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        description = tools[tool_name].description.lower()
        assert "production" in description or "real" in description
        assert "self-approv" in description or "self approv" in description
