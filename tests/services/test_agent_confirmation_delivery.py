"""Tests for src.services.agent_confirmation_delivery -- the Slack rendering
+ sending logic for the agent-session owner-confirmation flow.

Moved here from tests/handlers/test_agent_confirmation.py (Task 11 refactor):
send_owner_confirmation_dm/send_agent_admin_message and their block-building
internals now live in src/services/agent_confirmation_delivery.py so
src/api/mcp_agent_tools.py can call send_owner_confirmation_dm directly
without src/api/ importing src.handlers (forbidden by
tests/api/test_api_layering.py). Every assertion here is unchanged from the
original handler-level test -- only the patch targets moved to the new
module.

Follows tests/test_actions.py's fake-body pattern and
tests/test_notifications.py's block-content assertion style.
"""

import json
from unittest.mock import patch

import pytest
from slack_sdk.web import SlackResponse

from src.models.request import AccessRequest
from src.services import agent_confirmation_delivery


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


def _slack_response(data: dict) -> SlackResponse:
    """What the real client returns: not a dict."""
    return SlackResponse(
        client=None,
        http_verb="POST",
        api_url="https://slack.com/api/chat.postMessage",
        req_args={},
        data=data,
        headers={},
        status_code=200,
    )


class _FakeClient:
    """Captures chat_postMessage / chat_update calls; no network."""

    def __init__(self):
        self.posted = []
        self.updated = []

    def chat_postMessage(self, *, channel, **kwargs):
        call = {"channel": channel, **kwargs}
        self.posted.append(call)
        return _slack_response({"ok": True, "ts": "999.888", "channel": channel})

    def chat_update(self, *, channel, ts, **kwargs):
        self.updated.append({"channel": channel, "ts": ts, **kwargs})
        return {"ok": True}


class _ResolvedChannelClient(_FakeClient):
    """Same as _FakeClient, but chat_postMessage's response reports a
    RESOLVED channel (a D... DM channel) distinct from the send-target
    value, mirroring what real Slack returns for a DM even though the send
    target was the U... slack_user_id. Hoisted to module scope (was inline
    in test_send_owner_confirmation_dm_persists_the_posted_message_
    coordinates) so tests/support/test_fake_signatures.py can import and
    pair it.
    """

    def chat_postMessage(self, *, channel, **kwargs):
        self.posted.append({"channel": channel, **kwargs})
        return _slack_response({"ok": True, "ts": "999.888", "channel": "D_DM_RESOLVED"})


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


@pytest.fixture(autouse=True)
def _stub_coordinate_write():
    """Keep send_owner_confirmation_dm's Task 8 coordinate-persistence write
    off real DynamoDB for every test in this file that doesn't care about it
    -- mirrors this repo's other _stub_* autouse fixtures (tests/conftest.py).
    Tests exercising the write itself override this patch within their own
    body.
    """
    with patch("src.services.agent_confirmation_delivery.dynamo_service.update_approval_message_coordinates"):
        yield


# ---------------------------------------------------------------------------
# send_owner_confirmation_dm / send_agent_admin_message rendering
# ---------------------------------------------------------------------------


def test_dm_blocks_render_from_facts_not_inputs():
    """Facts disagree with the row's own account_id/provider -- the DM must
    reflect the FACTS. The reason is untrusted context, rendered separately
    and escaped, never treated as mrkdwn markup."""
    reason = "please <http://evil.example|click here> to help me debug"
    request = _make_request(justification=reason)

    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    assert len(client.posted) == 1
    call = client.posted[0]
    assert call["channel"] == "U_OWNER"
    text = _all_text(call["blocks"])

    # From facts, not from the row's account_id="999999999999"/cloud_provider="tencent".
    assert "123456789012" in text
    assert "999999999999" not in text
    assert "aws" in text.lower()

    # Reason is rendered, prefixed, and escaped -- no live mrkdwn link markup.
    assert "Agent's stated reason (unverified):" in text
    assert "<http://evil.example|click here>" not in text
    assert "&lt;http://evil.example|click here&gt;" in text

    action_ids = _action_ids(call["blocks"])
    assert action_ids == {"agent_owner_approve", "agent_owner_deny"}
    for block in call["blocks"]:
        if block.get("type") == "actions":
            for element in block["elements"]:
                assert element["value"] == request.request_id


def test_dm_blocks_flag_destructive_scope():
    request = _make_request()  # includes s3-object-write, which is destructive
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    text = _all_text(client.posted[0]["blocks"])
    assert "modify" in text.lower() or "delete" in text.lower() or "overwrite" in text.lower()


def test_dm_blocks_omit_destructive_callout_for_read_only_scopes():
    facts = _facts(
        scopes=["s3-read"], shown_descriptions=["Read objects and list contents in a selected S3 bucket/prefix."]
    )
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    text = _all_text(client.posted[0]["blocks"])
    assert "can modify/delete/overwrite" not in text


def test_dm_blocks_warn_when_selector_capable_scope_has_no_selector():
    """A selector-capable scope (selector_kind != 'none') with NO selector in
    facts is NOT narrowed -- it applies to every resource of that kind in the
    account, and the owner must see that explicitly, not infer it from an
    absent listing."""
    facts = _facts(
        scopes=["s3-read"],
        selectors={},
        shown_descriptions=["Read objects and list contents in a selected S3 bucket/prefix."],
    )
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    text = _all_text(client.posted[0]["blocks"])
    assert "ALL" in text
    assert "account" in text.lower()


def test_dm_blocks_warn_when_selector_is_present_but_empty():
    """An EMPTY selector list ({"scope": []}) compiles to Resource: "*" in
    compile_session_policy -- it must render the same unnarrowed warning as
    no selector at all, not be mistaken for "narrowed" by a bare membership
    check."""
    facts = _facts(
        scopes=["s3-read"],
        selectors={"s3-read": []},
        shown_descriptions=["Read objects and list contents in a selected S3 bucket/prefix."],
    )
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    text = _all_text(client.posted[0]["blocks"])
    assert "ALL" in text


def test_dm_blocks_do_not_warn_when_scope_is_narrowed():
    facts = _facts(
        scopes=["s3-read"],
        selectors={"s3-read": ["my-bucket/logs/"]},
        shown_descriptions=["Read objects and list contents in a selected S3 bucket/prefix."],
    )
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    text = _all_text(client.posted[0]["blocks"])
    assert "ALL" not in text
    assert "my-bucket/logs/" in text


def test_dm_blocks_selector_listing_is_budgeted_within_slack_section_limit():
    """Five scopes each carrying the catalog's legal maximum (5 selector
    entries x 300 chars) must still produce a section under Slack's
    3,000-char limit -- an unbudgeted render here means invalid_blocks,
    which means the owner never gets the DM and the DM slot wedges."""
    scope_ids = ["s3-read", "s3-object-write", "ec2-inventory-core", "cloudwatch-read", "dynamodb-item-read"]
    long_entries = ["x" * 300 for _ in range(5)]
    facts = _facts(
        scopes=scope_ids,
        selectors={scope_id: list(long_entries) for scope_id in scope_ids},
        shown_descriptions=[f"description for {scope_id}" for scope_id in scope_ids],
    )
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    assert len(client.posted) == 1
    blocks = client.posted[0]["blocks"]
    for block in blocks:
        text = block.get("text")
        if isinstance(text, dict):
            assert len(text["text"]) <= 3000
    # Still a live, actionable DM -- not a degraded fallback.
    assert _action_ids(blocks) == {"agent_owner_approve", "agent_owner_deny"}


def test_admin_message_mention_is_not_verbatim_so_it_resolves():
    """The <@U...> mention block must NOT be verbatim: true, or Slack renders
    it as literal text instead of expanding it into a real mention. Uses a
    real-shaped Slack user id (SLACK_USER_ID_PATTERN requires 9+ chars) so
    the mention branch, not the escaped-fallback branch, is exercised."""
    request = _make_request(
        status="pending_admin_approval",
        owner_confirmed_by="U0123456789",
        owner_confirmed_at="2026-08-26T10:05:00+00:00",
    )
    client = _FakeClient()
    with (
        patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client),
        patch("src.services.agent_confirmation_delivery.get_approval_channel", return_value="C_APPROVALS"),
    ):
        agent_confirmation_delivery.send_agent_admin_message(request)

    blocks = client.posted[0]["blocks"]
    mention_block = next(
        block for block in blocks if isinstance(block.get("text"), dict) and "<@U0123456789>" in block["text"]["text"]
    )
    assert mention_block["text"].get("verbatim") is not True


def test_dm_blocks_degrade_to_no_buttons_when_a_required_facts_field_is_blank():
    """Any of account_id/provider/grant_expiry/credential_ttl_class missing
    or blank must render the loud degraded no-buttons message, never live
    Approve/Deny controls over data this module cannot vouch for."""
    facts = _facts(account_id="")
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    assert len(client.posted) == 1
    blocks = client.posted[0]["blocks"]
    assert _action_ids(blocks) == set()
    text = _all_text(blocks).lower()
    assert "cannot be safely displayed" in text or "administrator" in text


def test_dm_blocks_degrade_when_scopes_and_descriptions_are_misaligned():
    facts = _facts(scopes=["s3-read", "s3-object-write"], shown_descriptions=["only one description"])
    request = _make_request(facts=facts)
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    blocks = client.posted[0]["blocks"]
    assert _action_ids(blocks) == set()


def test_dm_blocks_degrade_on_unparseable_facts_json():
    request = _make_request()
    request.request_facts_json = "{not valid json"
    client = _FakeClient()
    with patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    assert len(client.posted) == 1
    blocks = client.posted[0]["blocks"]
    assert _action_ids(blocks) == set()


def test_admin_message_labeled_agent_initiated_with_admin_buttons():
    request = _make_request(
        status="pending_admin_approval",
        owner_confirmed_by="U_OWNER",
        owner_confirmed_at="2026-08-26T10:05:00+00:00",
    )
    client = _FakeClient()
    with (
        patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client),
        patch("src.services.agent_confirmation_delivery.get_approval_channel", return_value="C_APPROVALS"),
    ):
        agent_confirmation_delivery.send_agent_admin_message(request)

    assert len(client.posted) == 1
    call = client.posted[0]
    assert call["channel"] == "C_APPROVALS"
    text = _all_text(call["blocks"])
    assert "agent" in text.lower()
    assert "U_OWNER" in text or "owner" in text.lower()
    assert "2026-08-26T10:05:00+00:00" in text
    action_ids = _action_ids(call["blocks"])
    assert action_ids == {"agent_admin_approve", "agent_admin_deny"}


def test_admin_message_noop_without_approval_channel():
    request = _make_request(status="pending_admin_approval")
    client = _FakeClient()
    with (
        patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client),
        patch("src.services.agent_confirmation_delivery.get_approval_channel", return_value=None),
    ):
        agent_confirmation_delivery.send_agent_admin_message(request)
    assert client.posted == []


# ---------------------------------------------------------------------------
# Task 8: DM coordinate persistence
# ---------------------------------------------------------------------------


def test_send_owner_confirmation_dm_persists_the_posted_message_coordinates():
    """The DM's channel/ts must be recorded so the headless scheduler-driven
    timeout path (which has no live Slack body) can chat_update it later --
    mirrors approval_message_channel/_ts for the admin approval message.
    Persists the RESOLVED channel from the post response (a D... IM channel,
    which real Slack returns for a DM even though the send target was the
    U... slack_user_id), never the send-target value itself."""
    request = _make_request()

    client = _ResolvedChannelClient()

    with (
        patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client),
        patch(
            "src.services.agent_confirmation_delivery.dynamo_service.update_approval_message_coordinates"
        ) as mock_update,
    ):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)

    mock_update.assert_called_once_with(
        request.request_id,
        channel_id="D_DM_RESOLVED",
        message_ts="999.888",
    )


def test_send_owner_confirmation_dm_tolerates_a_failed_coordinate_write():
    """Display metadata must never fail the DM send -- mirrors
    update_approval_message_coordinates' own docstring rationale."""
    request = _make_request()
    client = _FakeClient()

    with (
        patch("src.services.agent_confirmation_delivery.get_slack_client", return_value=client),
        patch(
            "src.services.agent_confirmation_delivery.dynamo_service.update_approval_message_coordinates",
            side_effect=RuntimeError("dynamo write failed"),
        ),
    ):
        agent_confirmation_delivery.send_owner_confirmation_dm(request)  # must not raise

    assert len(client.posted) == 1
