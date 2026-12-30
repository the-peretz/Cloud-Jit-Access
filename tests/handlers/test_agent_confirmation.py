"""Tests for src.handlers.agent_confirmation -- the Slack owner-confirmation
flow for agent-initiated access requests.

Follows tests/test_actions.py's fake-body pattern and
tests/test_notifications.py's block-content assertion style. ``agent_grants``
is imported as a module by the handler (``from src.core import
agent_grants``) specifically so it can be patched as a whole here --
test_owner_buttons_cannot_reach_admin_transition depends on asserting that
``admin_decision`` was never called at all, not just that it returned
something benign.

**Task 11 refactor note.** ``send_owner_confirmation_dm`` / ``send_agent_admin_
message`` and their block-building internals moved to
``src.services.agent_confirmation_delivery`` (see that module's docstring for
why) -- their rendering tests moved with them, to
``tests/services/test_agent_confirmation_delivery.py``. This file keeps the
tests for what still lives here: the two Bolt action handlers (which patch
``agent_confirmation.send_agent_admin_message``, a re-exported module-level
name that still resolves correctly), ``ack_agent_action``, and
``render_owner_confirmation_timeout`` (still handler-owned -- it is driven
only by ``src.app_revoke``'s scheduler event, a Slack surface).
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import InvalidState, NotAuthorized, NotFound, PolicyViolation, Transient
from src.handlers import agent_confirmation
from src.models.request import AccessRequest


def _facts(**overrides) -> dict:
    facts = {
        "schema_version": "1",
        "artifact_type": "agent_session_grant",
        "environment": "prod",
        "request_id": "agent-1",
        "owner_subject": "dev@acme.example",
        "owner_slack_user_id": "U_OWNER",
        "provider": "aws",
        "account_id": "123456789012",
        "scopes": ["s3-object-write", "s3-read"],
        "selectors": {"s3-object-write": ["my-bucket/x/"]},
        "shown_descriptions": [
            "Write objects into a selected S3 bucket/prefix.",
            "Read objects and list contents in a selected S3 bucket/prefix.",
        ],
        "compiled_session_policy": "{}",
        "compiled_session_policy_sha256": "abc",
        "catalog_version": "v1",
        "definition_hashes": {},
        "grant_expiry": "2026-08-26T12:00:00+00:00",
        "credential_ttl_class": "write",
        "vending_generation": "none",
    }
    facts.update(overrides)
    return facts


def _make_request(*, status="pending_owner_confirmation", facts=None, **overrides) -> AccessRequest:
    facts = facts if facts is not None else _facts()
    facts_json = json.dumps(facts)
    kwargs = {
        "request_id": facts.get("request_id", "agent-1"),
        "user_email": "dev@acme.example",
        "slack_user_id": "U_OWNER",
        # Deliberately DIFFERENT from the facts' account_id/provider on some
        # tests -- rendering must come from request_facts_json, never from
        # these row fields.
        "account_id": "999999999999",
        "cloud_provider": "tencent",
        "permission": "s3-object-write,s3-read",
        "justification": "Agent wants to sync backups",
        "status": status,
        "created_at": "2026-08-26T10:00:00+00:00",
        "grant_kind": "agent_session",
        "requested_scopes": ["s3-object-write", "s3-read"],
        "resource_selector": {"s3-object-write": ["my-bucket/x/"]},
        "request_facts_json": facts_json,
        "request_facts_sha256": "irrelevant-in-these-tests",
        "credential_ttl_class": "write",
        "admin_decision_status": None,
    }
    kwargs.update(overrides)
    return AccessRequest(**kwargs)


def _body(action_id: str, request_id: str, *, user_id: str = "U_OWNER"):
    return {
        "user": {"id": user_id},
        "actions": [{"action_id": action_id, "value": request_id}],
        "channel": {"id": "C_DM"},
        "message": {"ts": "111.222"},
    }


class _FakeClient:
    """Captures chat_postMessage / chat_update calls; no network."""

    def __init__(self):
        self.posted = []
        self.updated = []
        self.ephemeral = []

    def chat_postMessage(self, *, channel, **kwargs):
        call = {"channel": channel, **kwargs}
        self.posted.append(call)
        return {"ok": True, "ts": "999.888", "channel": channel}

    def chat_update(self, *, channel, ts, **kwargs):
        self.updated.append({"channel": channel, "ts": ts, **kwargs})
        return {"ok": True}

    def chat_postEphemeral(self, *, channel, user, **kwargs):
        call = {"channel": channel, "user": user, **kwargs}
        self.ephemeral.append(call)
        return {"ok": True}


def _all_text(blocks) -> str:
    chunks = []
    for block in blocks:
        text = block.get("text")
        if isinstance(text, dict):
            chunks.append(text.get("text", ""))
        for field in block.get("fields", []):
            chunks.append(field.get("text", ""))
        for element in block.get("elements", []):
            if isinstance(element, dict) and isinstance(element.get("text"), dict):
                chunks.append(element["text"].get("text", ""))
    return "\n".join(chunks)


def _action_ids(blocks):
    return {
        element.get("action_id")
        for block in blocks
        if block.get("type") == "actions"
        for element in block.get("elements", [])
    }


# ---------------------------------------------------------------------------
# handle_agent_owner_action
# ---------------------------------------------------------------------------


def test_owner_approve_no_admin_needed_renders_terminal_with_no_duplicate_dm():
    """The owner is always the requester on this path (owner_decision itself
    enforces actor == slack_user_id), so the terminal re-render of their own
    clicked message IS their outcome notification -- no separate DM."""
    approved = _make_request(status="approved")
    client = _FakeClient()
    body = _body("agent_owner_approve", approved.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.return_value = approved
        with patch.object(agent_confirmation, "send_agent_admin_message") as mock_admin_msg:
            agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    mock_grants.owner_decision.assert_called_once_with(approved.request_id, "U_OWNER", True)
    mock_admin_msg.assert_not_called()

    # Terminal re-render: chat_update, no action buttons.
    assert len(client.updated) == 1
    updated_call = client.updated[0]
    assert updated_call["channel"] == "C_DM"
    assert updated_call["ts"] == "111.222"
    assert _action_ids(updated_call["blocks"]) == set()

    # No separate DM -- the re-render is the owner's only notification.
    assert client.posted == []


def test_owner_approve_pending_admin_sends_admin_message_before_promising_it():
    pending = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    body = _body("agent_owner_approve", pending.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.return_value = pending
        with patch.object(agent_confirmation, "send_agent_admin_message", return_value=True) as mock_admin_msg:
            agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    mock_admin_msg.assert_called_once_with(pending)
    assert len(client.updated) == 1
    text = _all_text(client.updated[0]["blocks"]).lower()
    assert "awaiting administrator" in text


def test_owner_approve_pending_admin_send_failure_renders_honest_failure_state():
    """send_agent_admin_message returning False (channel missing, or the
    Slack call itself failed) must NOT render the false "awaiting
    administrator approval" promise."""
    pending = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    body = _body("agent_owner_approve", pending.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.return_value = pending
        with patch.object(agent_confirmation, "send_agent_admin_message", return_value=False):
            agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    text = _all_text(client.updated[0]["blocks"]).lower()
    assert "awaiting administrator" not in text
    assert "failed" in text
    assert "contact an administrator" in text
    assert _action_ids(client.updated[0]["blocks"]) == set()


def test_owner_deny_renders_terminal_with_no_duplicate_dm():
    denied = _make_request(status="denied")
    client = _FakeClient()
    body = _body("agent_owner_deny", denied.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.return_value = denied
        with patch.object(agent_confirmation, "send_agent_admin_message") as mock_admin_msg:
            agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    mock_grants.owner_decision.assert_called_once_with(denied.request_id, "U_OWNER", False)
    mock_admin_msg.assert_not_called()
    assert len(client.updated) == 1
    assert _action_ids(client.updated[0]["blocks"]) == set()
    assert client.posted == []


def test_owner_buttons_cannot_reach_admin_transition():
    """A body clicking agent_owner_approve on a pending_admin_approval request
    must call owner_decision, never admin_decision -- routing is strictly by
    action_id, never derived from the row's current status."""
    pending = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    body = _body("agent_owner_approve", pending.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.return_value = pending
        agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    mock_grants.owner_decision.assert_called_once()
    mock_grants.admin_decision.assert_not_called()


def test_non_owner_click_gets_ephemeral_denial():
    request = _make_request()
    client = _FakeClient()
    body = _body("agent_owner_approve", request.request_id, user_id="U_INTRUDER")
    respond = MagicMock()

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.side_effect = NotAuthorized(
            "only the request owner may confirm or deny this request"
        )
        agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=respond)

    # Ephemeral denial sent via respond (SlackMessagePresenter's channel).
    respond.assert_called_once()
    kwargs = respond.call_args.kwargs
    assert kwargs.get("response_type") == "ephemeral"
    assert "only the requester" in kwargs.get("text", "").lower()

    # No terminal re-render or requester DM on a non-owner click.
    assert client.updated == []
    assert client.posted == []


def test_terminal_rerender_removes_buttons():
    approved = _make_request(status="approved")
    client = _FakeClient()
    body = _body("agent_owner_approve", approved.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.return_value = approved
        agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    blocks = client.updated[0]["blocks"]
    assert _action_ids(blocks) == set()
    # Some human-readable terminal status text, not raw button scaffolding.
    text = _all_text(blocks).lower()
    assert "approved" in text


def test_invalid_state_click_rerenders_to_current_terminal_status():
    """A click after the owner-confirmation window has already timed out
    (InvalidState) must re-render the message to ITS terminal state rather
    than leaving stale buttons in place -- this repo's dead-button incident
    class."""
    request = _make_request()
    client = _FakeClient()
    body = _body("agent_owner_approve", request.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.side_effect = InvalidState(
            "request is owner_confirmation_timeout, not an owner-decidable state",
            current_status="owner_confirmation_timeout",
        )
        agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    blocks = client.updated[0]["blocks"]
    assert _action_ids(blocks) == set()
    text = _all_text(blocks).lower()
    assert "timeout" in text or "expired" in text or "no longer" in text

    # No requester DM or admin message on an out-of-state click -- there is
    # no fresh outcome to report.
    assert client.posted == []


def test_policy_violation_click_rerenders_generic_terminal_state_without_claiming_an_outcome():
    """PolicyViolation that ESCAPES owner_decision (digest mismatch / opposite-
    outcome conflict) is not a click-time rule deny -- the core already
    handles that internally and returns a `denied` row. This branch must
    never claim a specific outcome it cannot verify."""
    request = _make_request()
    client = _FakeClient()
    body = _body("agent_owner_approve", request.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.side_effect = PolicyViolation(
            "request facts digest mismatch -- refusing to act on a tampered request"
        )
        agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    blocks = client.updated[0]["blocks"]
    assert _action_ids(blocks) == set()
    text = _all_text(blocks).lower()
    assert "denied" not in text
    assert "approved" not in text
    assert client.posted == []


def test_owner_notfound_click_rerenders_terminal_instead_of_dead_button():
    """An uncaught NotFound would both leave a dead button AND (worse) fail
    the lazy-listener invocation, triggering an AWS redrive loop on the same
    click. It must be caught alongside the other CoreErrors and rendered as
    a terminal, non-actionable state."""
    request = _make_request()
    client = _FakeClient()
    body = _body("agent_owner_approve", request.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.side_effect = NotFound("no agent_session request found")
        agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    assert _action_ids(client.updated[0]["blocks"]) == set()
    assert client.posted == []


def test_admin_notfound_click_rerenders_terminal_instead_of_dead_button():
    request = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    body = _body("agent_admin_approve", request.request_id, user_id="U_ADMIN")

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.side_effect = NotFound("no agent_session request found")
        agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    assert _action_ids(client.updated[0]["blocks"]) == set()
    assert client.posted == []


def test_owner_action_lets_an_unnamed_exception_propagate_for_aws_redrive():
    """Only named CoreError subclasses are caught -- a genuinely unexpected
    exception must propagate so this repo's lazy-listener contract can fail
    the Lambda invocation and let AWS redrive it, rather than being silently
    swallowed by a blanket except Exception."""
    request = _make_request()
    client = _FakeClient()
    body = _body("agent_owner_approve", request.request_id)

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.owner_decision.side_effect = RuntimeError("boom")
        with pytest.raises(RuntimeError):
            agent_confirmation.handle_agent_owner_action(body=body, client=client, respond=None)


# ---------------------------------------------------------------------------
# handle_agent_admin_action
# ---------------------------------------------------------------------------


def test_admin_approve_renders_terminal_and_dms_requester():
    approved = _make_request(status="approved")
    client = _FakeClient()
    body = _body("agent_admin_approve", approved.request_id, user_id="U_ADMIN")

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.return_value = approved
        agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=None)

    mock_grants.admin_decision.assert_called_once_with(approved.request_id, "U_ADMIN", True)
    mock_grants.owner_decision.assert_not_called()
    assert len(client.updated) == 1
    assert _action_ids(client.updated[0]["blocks"]) == set()
    assert len(client.posted) == 1
    assert client.posted[0]["channel"] == "U_OWNER"


def test_admin_deny_renders_terminal_and_dms_requester():
    denied = _make_request(status="denied")
    client = _FakeClient()
    body = _body("agent_admin_deny", denied.request_id, user_id="U_ADMIN")

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.return_value = denied
        agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=None)

    mock_grants.admin_decision.assert_called_once_with(denied.request_id, "U_ADMIN", False)
    assert len(client.updated) == 1
    assert len(client.posted) == 1


def test_admin_non_admin_click_gets_ephemeral_denial():
    request = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    body = _body("agent_admin_approve", request.request_id, user_id="U_NOT_ADMIN")
    respond = MagicMock()

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.side_effect = NotAuthorized("only an administrator may decide this request")
        agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=respond)

    respond.assert_called_once()
    assert respond.call_args.kwargs.get("response_type") == "ephemeral"
    assert client.updated == []
    assert client.posted == []


def test_admin_deny_surfaces_denial_reason_in_terminal_render():
    denied = _make_request(status="denied", denial_reason="rule changed since request")
    client = _FakeClient()
    body = _body("agent_admin_deny", denied.request_id, user_id="U_ADMIN")

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.return_value = denied
        agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=None)

    text = _all_text(client.updated[0]["blocks"])
    assert "rule changed since request" in text


def test_admin_invalid_state_rerenders_terminal():
    request = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    body = _body("agent_admin_approve", request.request_id, user_id="U_ADMIN")

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.side_effect = InvalidState(
            "already decided",
            current_status="denied",
        )
        agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=None)

    assert len(client.updated) == 1
    assert _action_ids(client.updated[0]["blocks"]) == set()


# ---------------------------------------------------------------------------
# Task 8: timeout re-render
# ---------------------------------------------------------------------------


def test_render_owner_confirmation_timeout_chat_updates_stored_coordinates_to_buttonless():
    request = _make_request(
        status="owner_confirmation_timeout",
        approval_message_channel="D_STORED",
        approval_message_ts="111.222",
    )
    client = _FakeClient()

    with patch("src.handlers.agent_confirmation.get_slack_client", return_value=client):
        agent_confirmation.render_owner_confirmation_timeout(request)

    assert len(client.updated) == 1
    call = client.updated[0]
    assert call["channel"] == "D_STORED"
    assert call["ts"] == "111.222"
    blocks = call["blocks"]
    assert _action_ids(blocks) == set()
    text = _all_text(blocks).lower()
    assert "timeout" in text or "expired" in text or "no longer" in text


def test_render_owner_confirmation_timeout_tolerates_missing_coordinates():
    """A row that was never sent a DM (or predates coordinate persistence)
    has no channel/ts to update -- this must log and skip, not raise."""
    request = _make_request(
        status="owner_confirmation_timeout",
        approval_message_channel=None,
        approval_message_ts=None,
    )
    client = _FakeClient()

    with patch("src.handlers.agent_confirmation.get_slack_client", return_value=client):
        agent_confirmation.render_owner_confirmation_timeout(request)  # must not raise

    assert client.updated == []


# ---------------------------------------------------------------------------
# ack
# ---------------------------------------------------------------------------


def test_ack_agent_action_acks_immediately():
    ack = MagicMock()
    agent_confirmation.ack_agent_action(ack)
    ack.assert_called_once_with()


def test_admin_approve_with_unreadable_rules_tells_the_admin_and_keeps_the_buttons():
    client = _FakeClient()
    body = _body("agent_admin_approve", "agent-abc", user_id="UADMIN")

    with patch.object(agent_confirmation, "agent_grants") as mock_grants:
        mock_grants.admin_decision.side_effect = Transient("The access rules could not be read.", reason_code="x")
        with patch.object(agent_confirmation, "SlackMessagePresenter") as presenter:
            agent_confirmation.handle_agent_admin_action(body=body, client=client, respond=None)

    presenter.return_value.notify_actor.assert_called_once_with("UADMIN", "The access rules could not be read.")
    assert client.updated == []
