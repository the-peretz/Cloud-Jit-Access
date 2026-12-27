"""Phase-1 end-to-end integration test (Task 13): one continuous scenario
threading the in-memory MCP Client through the REAL core state machine
(``src.core.agent_grants``), the REAL DM-rendering module
(``src.services.agent_confirmation_delivery``), and Task 7's REAL Slack
click handler (``src.handlers.agent_confirmation.handle_agent_owner_action``)
-- backed by a small in-memory fake standing in for
``src.services.dynamo``/Slack/scheduler/policy at the same seams
``tests/api/test_mcp_agent_tools.py`` and
``tests/handlers/test_agent_confirmation.py`` already patch individually.

Unlike ``test_mcp_agent_tools.py`` (which mocks ``create_agent_request``
itself to test one tool call in isolation), this file must NOT mock
``create_agent_request``/``owner_decision``: the point of an end-to-end test
is proving the real facts-freeze -> real digest -> real DM-render ->
real Task 7 click -> real state transition -> real dedupe walk chain holds
together. So the fake lives one layer down, at the boundary
``src.core.agent_grants`` and ``src.services.agent_confirmation_delivery``
already reach through today:

* ``src.services.dynamo`` (``save_access_request``, ``get_access_request``,
  ``query_requests_by_status``, ``count_agent_requests_since``,
  ``claim_agent_dm_slot``/``get_agent_dm_slot``/``release_agent_dm_slot``,
  ``transition_agent_owner_decision``, ``update_approval_message_coordinates``)
  -- an in-memory dict standing in for the access_requests table, with real
  conditional-claim/conditional-transition semantics (a losing claim/transition
  really does return False against the stored row, exactly like DynamoDB's
  ConditionExpression).
* ``src.core.agent_grants.get_account`` / ``evaluate_request`` /
  ``create_one_shot_schedule`` -- account lookup, policy evaluation, and the
  Task 8 scheduler call, none of which this test exercises.
* ``src.core.audit.emit`` -- a no-op capture (list of calls), matching every
  other test file's treatment of the audit trail as a side channel, not the
  thing under test.
* Slack sending -- ``src.services.agent_confirmation_delivery.get_slack_client``
  and ``src.handlers.agent_confirmation.get_slack_client`` both point at one
  shared ``_FakeSlackClient`` (mirrors ``tests/handlers/test_agent_confirmation.
  py``'s ``_FakeClient``) that records every ``chat_postMessage``/``chat_update``
  call -- this is how the DM's rendered blocks are captured for the breadth-
  warning/unverified-reason assertions.
* ``src.api.mcp_agent_tools.resolve_slack_user_id`` -- stays mocked (identity
  lookup, not state) per the existing suite's own convention.

The MCP tool layer itself (``request_agent_access``, ``get_request_status``,
``get_agent_session_credentials``) is exercised UNMODIFIED through
``mcp.Client`` + ``build_mcp_server()``, same as every other MCP tool test in
this directory.
"""

from __future__ import annotations

import contextlib
import copy
import json
from datetime import UTC, datetime
from unittest.mock import Mock, patch

import pytest
from mcp import Client

from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal
from src.core.policies import RuleDecision

AGENT = ApiPrincipal(
    "agent-key-1",
    "api_key",
    "agent-owner@acme.example",
    frozenset({"requests:create", "requests:read"}),
    False,
    agent_context=True,
)

_ACCOUNT_ID = "123456789012"
_ACCOUNT = {"account_id": _ACCOUNT_ID, "cloud_provider": "aws"}


# ---------------------------------------------------------------------------
# In-memory fake standing in for the access_requests table + Slack sends.
# ---------------------------------------------------------------------------


class _FakeSlackClient:
    """Captures chat_postMessage / chat_update calls; no network. Mirrors
    tests/handlers/test_agent_confirmation.py's _FakeClient shape exactly
    (same {"ok", "ts", "channel"} response) so
    agent_confirmation_delivery.send_owner_confirmation_dm's coordinate-persist
    branch (reads response["channel"]/["ts"]) behaves the same as it does
    against a real Slack response.
    """

    def __init__(self):
        self.posted: list[dict] = []
        self.updated: list[dict] = []
        self._ts_counter = 0

    def chat_postMessage(self, *, channel, **kwargs):
        call = {"channel": channel, **kwargs}
        self.posted.append(call)
        self._ts_counter += 1
        return {"ok": True, "ts": f"{self._ts_counter}.000", "channel": channel or "D_OWNER"}

    def chat_update(self, *, channel, ts, **kwargs):
        self.updated.append({"channel": channel, "ts": ts, **kwargs})
        return {"ok": True}

    def chat_postEphemeral(self, *, channel, user, **kwargs):
        return {"ok": True}


class _FakeRequestsTable:
    """In-memory stand-in for the access_requests DynamoDB table, covering
    exactly the operations src.core.agent_grants and
    src.services.agent_confirmation_delivery perform through dynamo_service.
    Conditional writes really do check the stored row's current status, the
    same way DynamoDB's ConditionExpression would -- a losing claim/transition
    returns False rather than silently overwriting, which is what makes the
    "second identical request dedupes" and "different-scopes-while-pending is
    refused" assertions below meaningful rather than trivially true.
    """

    def __init__(self):
        self._rows: dict[str, object] = {}
        self._slots: dict[str, dict] = {}

    # -- request rows ------------------------------------------------------

    def save(self, request) -> None:
        self._rows[request.request_id] = copy.deepcopy(request)

    def get(self, request_id: str):
        return copy.deepcopy(self._rows.get(request_id))

    def query_by_status(self, status: str, *, limit: int = 25, start_key=None):
        matches = [copy.deepcopy(r) for r in self._rows.values() if r.status == status]
        matches.sort(key=lambda r: r.created_at, reverse=True)
        return matches[:limit], None

    def count_since(self, email: str, since_iso: str) -> tuple[int, bool]:
        email_cf = email.strip().casefold()
        count = sum(
            1
            for r in self._rows.values()
            if getattr(r, "grant_kind", None) == "agent_session"
            and (r.user_email or "").strip().casefold() == email_cf
            and r.created_at > since_iso
        )
        return count, False

    def transition_owner_decision(
        self,
        request_id,
        *,
        expected_status,
        next_status,
        owner_confirmed_by,
        owner_confirmed_at,
        resolved,
        denial_reason=None,
    ) -> bool:
        row = self._rows.get(request_id)
        if row is None or row.status != expected_status:
            return False
        row.status = next_status
        row.owner_confirmed_by = owner_confirmed_by
        row.owner_confirmed_at = owner_confirmed_at
        if denial_reason is not None:
            row.denial_reason = denial_reason
        return True

    def transition_status(self, request_id, *, expected_statuses, status, resolved=False, **_kwargs) -> bool:
        row = self._rows.get(request_id)
        if row is None or row.status not in expected_statuses:
            return False
        row.status = status
        return True

    def update_message_coordinates(self, request_id, *, channel_id, message_ts) -> None:
        row = self._rows.get(request_id)
        if row is not None:
            row.approval_message_channel = channel_id
            row.approval_message_ts = message_ts

    # -- DM slot -------------------------------------------------------

    def claim_slot(self, email: str, request_id: str) -> bool:
        if email in self._slots:
            return False
        self._slots[email] = {"held_by": request_id, "claimed_at": datetime.now(UTC).isoformat()}
        return True

    def get_slot(self, email: str):
        return self._slots.get(email)

    def release_slot(self, email: str, request_id: str) -> None:
        current = self._slots.get(email)
        if current is not None and current.get("held_by") == request_id:
            del self._slots[email]


@pytest.fixture
def table():
    return _FakeRequestsTable()


@pytest.fixture
def slack():
    return _FakeSlackClient()


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


@pytest.fixture(autouse=True)
def _patched_seams(table, slack):
    """Every core/services seam this scenario touches, wired to the shared
    fake table + fake Slack client. Applied to every test in this module via
    autouse -- there is only one scenario here, split into ordered steps.

    Uses ``contextlib.ExitStack`` rather than one big parenthesized ``with``
    (its previous shape): CPython's compiler caps how many context managers
    a single ``with`` statement's parenthesized form may nest, and the Task
    18 tombstone patch below pushed this fixture's count over that limit
    (``SyntaxError: too many statically nested blocks``). ExitStack has no
    such cap and behaves identically -- every patch is entered in order and
    unwound in reverse on fixture teardown, same as the ``with`` form did.
    """
    allow_decision = RuleDecision(action="allow", rule_id=None)

    with contextlib.ExitStack() as stack:
        # -- src.core.agent_grants' own module-level imports --
        stack.enter_context(patch("src.core.agent_grants.get_account", return_value=_ACCOUNT))
        stack.enter_context(patch("src.core.agent_grants.evaluate_request", return_value=allow_decision))
        stack.enter_context(patch("src.core.agent_grants.create_one_shot_schedule", return_value=None))
        # Task 18: _find_dedupe_candidate now also checks
        # tombstones_service.is_grant_tombstoned on every dedupe candidate --
        # tombstones.py talks to real boto3 (it is not backed by the fake
        # table above), so step 6's dedupe-hit walk would otherwise hit
        # NoCredentialsError. Nothing in this scenario ever tombstones a row,
        # so "never tombstoned" is the correct stand-in here.
        stack.enter_context(patch("src.core.agent_grants.tombstones_service.is_grant_tombstoned", return_value=False))
        stack.enter_context(patch("src.core.audit.emit", return_value=None))
        # src.api.mcp_agent_tools does `from src.core.audit import emit` --
        # a SEPARATE binding in its own module namespace, untouched by
        # patching src.core.audit.emit above. Its failure-audit branch
        # (request_agent_access's `except CoreError`) is exactly what step 7
        # below exercises (the DM-slot PolicyViolation). NOTE: this call was
        # never actually reaching real boto3 even without this patch --
        # tests/conftest.py's autouse `_stub_audit_put` fixture already
        # patches `src.core.audit.put_audit_event` (the actual DynamoDB call
        # INSIDE core.audit.emit) for every test in the suite, and emit()'s
        # own try/except swallows any failure regardless. This patch is kept
        # anyway for symmetry with the get_access_request patch below and to
        # make audit calls observable/no-op at the exact binding this module
        # uses, not because it closes a live-credentials gap.
        stack.enter_context(patch("src.api.mcp_agent_tools.emit", return_value=None))
        # -- dynamo_service, reached via `from src.services import dynamo as
        # dynamo_service` in agent_grants.py and imported directly (`from
        # src.services.dynamo import get_account`) elsewhere; patching the
        # module attributes covers both call styles since agent_grants always
        # calls through the dynamo_service alias except for get_account. --
        stack.enter_context(patch("src.services.dynamo.save_access_request", side_effect=table.save))
        stack.enter_context(
            patch("src.services.dynamo.get_access_request", side_effect=lambda rid, **_: table.get(rid))
        )
        # src.core.grants imports get_access_request via `from
        # src.services.dynamo import get_access_request` -- that binds a
        # SEPARATE name in grants' own module namespace at import time, which
        # patching src.services.dynamo.get_access_request above does not
        # touch. get_request_status (src/api/mcp_tools.py) calls
        # src.core.grants.get_grant, which reads THIS bound name -- so it
        # must be patched here too, or get_grant falls through to the real
        # dynamo_service.get_access_request and hits real boto3.
        stack.enter_context(patch("src.core.grants.get_access_request", side_effect=lambda rid, **_: table.get(rid)))
        stack.enter_context(patch("src.services.dynamo.query_requests_by_status", side_effect=table.query_by_status))
        stack.enter_context(patch("src.services.dynamo.count_agent_requests_since", side_effect=table.count_since))
        stack.enter_context(patch("src.services.dynamo.claim_agent_dm_slot", side_effect=table.claim_slot))
        stack.enter_context(patch("src.services.dynamo.get_agent_dm_slot", side_effect=table.get_slot))
        stack.enter_context(patch("src.services.dynamo.release_agent_dm_slot", side_effect=table.release_slot))
        stack.enter_context(
            patch(
                "src.services.dynamo.transition_agent_owner_decision",
                side_effect=table.transition_owner_decision,
            )
        )
        stack.enter_context(patch("src.services.dynamo.transition_request_status", side_effect=table.transition_status))
        stack.enter_context(
            patch(
                "src.services.dynamo.update_approval_message_coordinates",
                side_effect=table.update_message_coordinates,
            )
        )
        # -- Slack sends, both send-sites --
        stack.enter_context(patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=slack))
        stack.enter_context(patch("src.handlers.agent_confirmation.get_slack_client", return_value=slack))
        # -- identity resolution (not state; stays mocked like the rest of
        # the suite) --
        stack.enter_context(patch("src.api.mcp_agent_tools.resolve_slack_user_id", return_value="U_OWNER"))
        stack.enter_context(patch("src.api.mcp_agent_tools.get_slack_client", return_value=slack))
        yield


def _dm_text(slack: _FakeSlackClient) -> str:
    """All text across every posted DM's blocks, concatenated."""
    chunks = []
    for call in slack.posted:
        for block in call.get("blocks") or []:
            text = block.get("text", {}).get("text") if isinstance(block.get("text"), dict) else None
            if text:
                chunks.append(text)
    return "\n".join(chunks)


def _click_body(action_id: str, request_id: str, *, user_id: str = "U_OWNER") -> dict:
    return {
        "user": {"id": user_id},
        "actions": [{"action_id": action_id, "value": request_id}],
        "channel": {"id": "D_OWNER"},
        "message": {"ts": "1.000"},
    }


@pytest.mark.anyio
class TestPhase1EndToEnd:
    async def test_full_scenario(self, server, as_principal, table, slack):
        as_principal(AGENT)

        # -- Step 1: request_agent_access, scope s3-read, NO resource
        # selector -- an unnarrowed, non-destructive, selector-optional scope
        # so the request clears compile_session_policy and reaches a DM. --
        async with Client(server) as client:
            result = await client.call_tool(
                "request_agent_access",
                {
                    "provider": "aws",
                    "account": _ACCOUNT_ID,
                    "scopes": ["s3-read"],
                    "reason": "Listing objects in the nightly backup bucket to verify job completion",
                },
            )
        assert result.is_error is False
        request_id = result.structured_content["request_id"]
        assert result.structured_content["status"] == "pending_owner_confirmation"
        assert result.structured_content["deduped"] is False
        assert result.structured_content["note"] is None

        # -- Step 2: DM captured -- breadth warning for the unnarrowed scope
        # + the unverified-reason prefix, both present verbatim. --
        assert len(slack.posted) == 1
        dm_text = _dm_text(slack)
        assert "NO resource narrowing: applies to ALL buckets in the account" in dm_text
        assert "Agent's stated reason (unverified):" in dm_text
        assert "Listing objects in the nightly backup bucket to verify job completion" in dm_text

        # -- Step 3: owner clicks Approve via the REAL Task 7 handler, with a
        # fake Slack click body. --
        from src.handlers.agent_confirmation import handle_agent_owner_action

        handle_agent_owner_action(_click_body("agent_owner_approve", request_id), slack)
        stored = table.get(request_id)
        assert stored.status == "approved"
        # The click re-renders the owner's own DM to its terminal state.
        assert len(slack.updated) == 1
        assert "approved" in slack.updated[-1]["blocks"][0]["text"]["text"].lower()

        # -- Step 4: get_request_status shows approved. --
        async with Client(server) as client:
            status_result = await client.call_tool("get_request_status", {"request_id": request_id})
        assert status_result.is_error is False
        assert status_result.structured_content["status"] == "approved"

        # -- Step 5: get_agent_session_credentials (Task 18: vending is real
        # now) invokes the private vend worker via boto3 lambda.invoke -- the
        # worker itself is out of scope for this in-memory scenario (its own
        # guard chain is tests/core/test_vending.py's job), so this step only
        # mocks the boto3 client boundary and proves the tool correctly
        # relays a successful worker response through to the MCP caller. --
        vend_response_payload = Mock()
        vend_response_payload.read.return_value = json.dumps(
            {
                "access_key_id": "AKIAFAKE",
                "secret_access_key": "fake-secret",
                "session_token": "fake-token",
                "expiration": "2026-08-26T20:00:00+00:00",
                "env_export": "export AWS_ACCESS_KEY_ID=AKIAFAKE\n...",
            }
        ).encode("utf-8")
        vend_lambda_client = Mock()
        vend_lambda_client.invoke.return_value = {"Payload": vend_response_payload}
        with patch("src.api.mcp_agent_tools.boto3.client", return_value=vend_lambda_client):
            async with Client(server) as client:
                creds_result = await client.call_tool(
                    "get_agent_session_credentials",
                    {"request_id": request_id},
                )
        assert creds_result.is_error is False
        assert creds_result.structured_content["error_code"] is None
        assert creds_result.structured_content["access_key_id"] == "AKIAFAKE"
        assert creds_result.structured_content["env_export"]
        invoke_payload = json.loads(vend_lambda_client.invoke.call_args.kwargs["Payload"])
        assert invoke_payload == {"request_id": request_id, "caller_email": "agent-owner@acme.example"}

        # -- Step 6: a second IDENTICAL request (same provider/account/scopes/
        # selector) dedupes against the now-approved row -- deduped=True, and
        # crucially NO second DM is sent. --
        async with Client(server) as client:
            dedupe_result = await client.call_tool(
                "request_agent_access",
                {
                    "provider": "aws",
                    "account": _ACCOUNT_ID,
                    "scopes": ["s3-read"],
                    "reason": "Listing objects in the nightly backup bucket to verify job completion",
                },
            )
        assert dedupe_result.is_error is False
        assert dedupe_result.structured_content["deduped"] is True
        assert dedupe_result.structured_content["request_id"] == request_id
        assert dedupe_result.structured_content["status"] == "approved"
        assert len(slack.posted) == 1  # still just the one DM from step 1

        # -- Step 7: a DIFFERENT-scopes request while another is pending is
        # refused (DM slot). First open a genuinely NEW pending request
        # (different scopes -- s3-read alone already resolved to "approved"
        # and holds no slot, so a fresh pending row is needed to hold one). --
        async with Client(server) as client:
            second_pending = await client.call_tool(
                "request_agent_access",
                {
                    "provider": "aws",
                    "account": _ACCOUNT_ID,
                    "scopes": ["cloudwatch-read"],
                    "reason": "Checking CloudWatch logs for an ongoing incident investigation",
                },
            )
        assert second_pending.is_error is False
        assert second_pending.structured_content["status"] == "pending_owner_confirmation"
        assert len(slack.posted) == 2  # the new pending request DOES get its own DM

        async with Client(server) as client:
            refused = await client.call_tool(
                "request_agent_access",
                {
                    "provider": "aws",
                    "account": _ACCOUNT_ID,
                    "scopes": ["dynamodb-item-read"],
                    "reason": "Reading a DynamoDB item to cross-check the incident timeline",
                },
            )
        assert refused.is_error is True
        refusal_text = "".join(block.text for block in refused.content if hasattr(block, "text"))
        assert "owner already has a pending agent confirmation" in refusal_text
        # No third DM went out for the refused attempt.
        assert len(slack.posted) == 2
