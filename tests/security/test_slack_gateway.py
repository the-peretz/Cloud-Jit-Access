"""The trusted Slack gateway: the only holder of the bot token (Task 6).

WHY THE BOT TOKEN MOVES TOO, not just the signing secret. The signing secret
lets a compromised handler forge the EVIDENCE of an approval. The bot token
lets it forge the DISPLAY of one: ``chat.update`` on the approval message
rewrites what the approver reads -- "grant Read on repo-a" becomes "grant
Admin on repo-b" -- while the underlying intent digest is untouched. The
approver then clicks approve on a message that lies about what they are
approving. So both credentials sit behind the boundary, and general code
reaches Slack only through a constrained adapter.

WHAT THE ADAPTER IS NOT. It is not a fake token handed to production Bolt.
Bolt receives a client object whose ``api_call`` is this gateway; its
``.token`` is a marker string that is not a credential and deliberately does
not look like one (no ``xoxb-`` prefix). Every Slack call Bolt or a handler
makes -- including Bolt's own ``auth.test`` -- funnels through ``api_call``.
"""

from __future__ import annotations

import json
from datetime import UTC
from datetime import datetime as _dt
from datetime import timedelta as _td

import inspect

import pytest
from slack_sdk.web.base_client import BaseClient
from src.security import slack_gateway, slack_rendering

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _RecordingSlack:
    """Stands in for the real WebClient inside the gateway."""

    def __init__(self, response=None):
        self.calls = []
        self._response = response or {"ok": True, "ts": "111.222", "channel": "C1"}

    def api_call(self, api_method, **kwargs):
        # SIGNATURE-FAITHFUL, and that is the point. This fake used to accept
        # ANY kwarg, so it happily recorded ``api_call("users.info", user=...)``
        # -- the exact call the real SDK rejects with TypeError. The gateway
        # shipped broken and these tests passed. Rejecting what the SDK
        # rejects is what makes them evidence.
        allowed = set(inspect.signature(BaseClient.api_call).parameters) - {"self", "api_method"}
        unexpected = set(kwargs) - allowed
        if unexpected:
            raise TypeError(f"api_call() got an unexpected keyword argument {sorted(unexpected)[0]!r}")
        self.calls.append((api_method, kwargs))
        return dict(self._response)


class _MemoryProtectedStore:
    """In-memory stand-in for the boundary-owned protected-message table."""

    def __init__(self, coordinates=()):
        self._coordinates = set(coordinates)
        self._rows = {}

    def is_protected(self, channel, ts):
        return (channel, ts) in self._coordinates or (channel, ts) in self._rows

    def lookup(self, channel, ts):
        return self._rows.get((channel, ts))

    def record(self, channel, ts, intent_id, *, kind):
        self._rows[(channel, ts)] = (intent_id, kind)


def _gateway(slack=None, protected=()):
    return slack_gateway.SlackGateway(
        slack_client=slack or _RecordingSlack(),
        protected_store=_MemoryProtectedStore(protected),
    )


def _intent(intent_id="INT-1"):
    """A stored intent, built from the authority's real model."""
    from datetime import datetime

    from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

    identity = VerifiedGitHubIdentity(
        actor_id="U_REQUESTER",
        github_user_id="999",
        github_login="alexm-acme",
        evidence_ref="SAML#1",
    )
    return GrantIntent(
        intent_id=intent_id,
        identity=identity,
        actor_id="U_REQUESTER",
        organization_id="ORG-1",
        repository_id="REPO-12345",
        role="admin",
        requested_duration_hours=4,
        justification="incident response",
        requested_at=datetime(2026, 9, 5, 12, 0, tzinfo=UTC),
    )


def _context():
    """This module tests the gateway's plumbing, not rendering (that lives in
    test_slack_rendering.py), so an empty context is the right double here."""
    return slack_rendering.RenderContext(repository_name=None, approved_duration_hours=None)


# ---------------------------------------------------------------------------
# 1. Ordinary calls pass through
# ---------------------------------------------------------------------------


def test_an_ordinary_message_is_forwarded_to_slack():
    slack = _RecordingSlack()

    _gateway(slack).call("chat.postMessage", {"channel": "C1", "text": "hello"})

    assert slack.calls == [("chat.postMessage", {"json": {"channel": "C1", "text": "hello"}})]


def test_auth_test_is_proxied_faithfully_rather_than_stubbed():
    """Bolt's IgnoringSelfEvents middleware reads bot_id out of auth.test to
    decide whether an event is the bot's own. A stubbed answer would make the
    bot respond to its own messages."""
    slack = _RecordingSlack({"ok": True, "bot_id": "B123", "user_id": "U_BOT", "team_id": "T1"})

    result = _gateway(slack).call("auth.test", {})

    assert result["bot_id"] == "B123"
    assert slack.calls == [("auth.test", {"http_verb": "GET", "params": {}})]


def test_a_message_on_an_unprotected_coordinate_may_be_edited():
    slack = _RecordingSlack()

    _gateway(slack, protected={("C1", "111.222")}).call("chat.update", {"channel": "C1", "ts": "999.999", "text": "x"})

    assert len(slack.calls) == 1


# ---------------------------------------------------------------------------
# 2. Protected approval messages cannot be edited, deleted or impersonated
# ---------------------------------------------------------------------------


def test_editing_a_protected_approval_message_is_denied():
    """THE DISPLAY-FORGERY ATTACK. Rewriting the approval message changes what
    the approver reads without touching the intent digest they are approving."""
    slack = _RecordingSlack()
    gateway = _gateway(slack, protected={("C1", "111.222")})

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.update", {"channel": "C1", "ts": "111.222", "text": "grant Admin on repo-b"})

    assert excinfo.value.reason == "protected_message_edit"
    assert slack.calls == [], "the denied call must never reach Slack"


def test_deleting_a_protected_approval_message_is_denied():
    """Deletion is not a lesser act than editing: removing the record of what
    was approved defeats the same audit the message exists to provide."""
    slack = _RecordingSlack()
    gateway = _gateway(slack, protected={("C1", "111.222")})

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.delete", {"channel": "C1", "ts": "111.222"})

    assert excinfo.value.reason == "protected_message_edit"
    assert slack.calls == []


def test_posting_a_lookalike_message_carrying_authority_buttons_is_denied():
    """Only the gateway's own rendering may emit github_jit_* buttons. A
    handler that could post them would be manufacturing an approval prompt
    for an intent the authority never created."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    blocks = [
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve"},
                    "action_id": "github_jit_approve",
                    "value": json.dumps({"action": "approve", "intent_id": "INT-FAKE", "intent_digest": "0" * 64}),
                }
            ],
        }
    ]

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.postMessage", {"channel": "C1", "text": "Approve?", "blocks": blocks})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_an_authority_button_nested_deep_inside_blocks_is_still_denied():
    """The scan must be recursive. A shallow check over the top level is
    trivially evaded by nesting the button one level further down."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    blocks = [
        {
            "type": "section",
            "accessory": {
                "type": "overflow",
                "options": [{"value": "v", "action_id": "github_jit_deny"}],
            },
        }
    ]

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.postMessage", {"channel": "C1", "blocks": blocks})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_a_modal_carrying_authority_buttons_is_denied():
    """views.open and views.publish render interactive surfaces too."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)
    view = {"type": "modal", "blocks": [{"type": "actions", "elements": [{"action_id": "github_jit_submit"}]}]}

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("views.open", {"trigger_id": "TG", "view": view})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_an_ephemeral_lookalike_is_denied_too():
    """An ephemeral message is still a clickable prompt to its recipient."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)
    blocks = [{"type": "actions", "elements": [{"action_id": "github_jit_approve"}]}]

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.postEphemeral", {"channel": "C1", "user": "U1", "blocks": blocks})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_a_message_impersonating_authority_metadata_is_denied():
    """Slack message metadata is another channel a lookalike can claim
    authority provenance through."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call(
            "chat.postMessage",
            {"channel": "C1", "text": "x", "metadata": {"event_type": "github_jit_approval", "event_payload": {}}},
        )

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_an_ordinary_button_that_merely_mentions_github_is_allowed():
    """The rule keys on the authority's action_id namespace, not on the word
    'github' appearing somewhere -- an over-broad rule would break unrelated
    flows and invite someone to weaken it."""
    slack = _RecordingSlack()
    blocks = [{"type": "actions", "elements": [{"action_id": "approve_request", "text": "Approve github access"}]}]

    _gateway(slack).call("chat.postMessage", {"channel": "C1", "blocks": blocks})

    assert len(slack.calls) == 1


# ---------------------------------------------------------------------------
# 3. Only the gateway's own rendering may create protected messages
# ---------------------------------------------------------------------------


def test_the_gateway_can_post_an_approval_and_the_coordinate_becomes_protected_once_recorded():
    """Task 5: posting no longer records on its own -- F records inside the
    claim protocol (spec 4.5), through the thin pass-through `record_protected`
    so F never touches the store directly. Posting alone must NOT protect the
    coordinate; recording is what does."""
    slack = _RecordingSlack({"ok": True, "ts": "222.333", "channel": "C_APPROVALS"})
    store = _MemoryProtectedStore()
    gateway = slack_gateway.SlackGateway(slack_client=slack, protected_store=store)

    response = gateway.post_github_approval(
        channel="C_APPROVALS", intent=_intent(), context=_context(), attempt_started_at="x"
    )
    assert slack.calls[0][0] == "chat.postMessage"
    assert not store.is_protected("C_APPROVALS", "222.333"), "posting alone must not protect the coordinate"

    gateway.record_protected(response["channel"], response["ts"], "INT-1", kind="approval")
    assert store.is_protected("C_APPROVALS", "222.333"), "recording is what protects the coordinate"


def test_the_gateway_may_re_render_its_own_protected_message():
    """The one legitimate writer. Advancing an approval to its terminal state
    is the gateway's own job, from authority data. `render_github_decision`
    (buttoned re-render) is gone; the status re-render replaces it."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)
    gateway.record_protected("C1", "111.222", "INT-1", kind="approval")

    gateway.render_github_status(
        channel="C1",
        ts="111.222",
        intent=_intent(),
        context=_context(),
        status="approved_dispatching",
        reason=None,
        actor_id="U_A",
        until=None,
        expected_kind="approval",
    )

    assert slack.calls[-1][0] == "chat.update"


def test_the_rendered_approval_is_built_from_authority_data_not_caller_text():
    """ "Gateway owns GitHub rendering from immutable authority data": the
    repository and role shown come from the stored intent, so a caller cannot
    substitute misleading text."""
    intent = _intent()
    _text, blocks = slack_rendering.render_github_approval(intent, _context())
    rendered = json.dumps(blocks)

    assert intent.repository_id in rendered
    assert intent.role in rendered
    assert str(intent.requested_duration_hours) in rendered
    assert intent.identity.github_login in rendered


# ---------------------------------------------------------------------------
# 4. Rendered buttons and the Task 5 verifier must agree
# ---------------------------------------------------------------------------


def test_the_rendered_buttons_carry_the_exact_value_shape_the_verifier_requires():
    """Contract pt7."""
    from src.security.evidence import intent_digest

    intent = _intent()
    _text, blocks = slack_rendering.render_github_approval(intent, _context())
    buttons = [
        element
        for block in blocks
        if block.get("type") == "actions"
        for element in block["elements"]
        if element.get("action_id", "").startswith("github_jit_")
    ]

    assert {button["action_id"] for button in buttons} == {"github_jit_approve", "github_jit_deny"}
    for button in buttons:
        value = json.loads(button["value"])
        assert set(value) == {"action", "intent_id", "intent_digest"}
        assert value["intent_id"] == intent.intent_id
        assert value["intent_digest"] == intent_digest(intent)
        # The inner action must AGREE with the action_id: two signed
        # statements of the same fact that disagree means one is being used
        # to mislead a reader of the other.
        assert button["action_id"] == f"github_jit_{value['action']}"


def test_a_rendered_button_round_trips_through_the_real_task_5_verifier():
    """THE DISCRIMINATING TEST. Renders a button, builds the Slack payload a
    real click would produce, signs it, and runs the ACTUAL verifier over it.
    A schema drift on either side -- renderer or verifier -- fails here,
    which no assertion about the renderer alone can catch."""
    import hashlib
    import hmac
    import time
    from datetime import datetime
    from urllib.parse import urlencode

    from src.security.evidence import Action, intent_digest, verify_slack_request

    secret = "round-trip-secret"
    intent = _intent()
    _text, blocks = slack_rendering.render_github_approval(intent, _context())
    approve = next(
        element
        for block in blocks
        if block.get("type") == "actions"
        for element in block["elements"]
        if element.get("action_id") == "github_jit_approve"
    )

    payload = {
        "type": "block_actions",
        "team": {"id": "T1"},
        "user": {"id": "U_APPROVER", "team_id": "T1"},
        "trigger_id": "TRIGGER-1",
        "actions": [{"action_id": approve["action_id"], "value": approve["value"]}],
    }
    body = urlencode({"payload": json.dumps(payload)}).encode()
    timestamp = str(int(time.time()))
    signature = "v0=" + hmac.new(secret.encode(), b"v0:" + timestamp.encode() + b":" + body, hashlib.sha256).hexdigest()

    evidence = verify_slack_request(
        body,
        {"x-slack-signature": signature, "x-slack-request-timestamp": timestamp},
        signing_secret=secret,
        expected_workspace_id="T1",
        now=datetime.now(UTC),
    )

    assert evidence.action is Action.APPROVE
    assert evidence.intent_id == intent.intent_id
    assert evidence.claimed_intent_digest == intent_digest(intent)


# ---------------------------------------------------------------------------
# 5. The adapter Bolt and the handlers actually get
# ---------------------------------------------------------------------------


def test_the_adapter_is_a_webclient_so_bolt_accepts_it():
    """Bolt raises BoltError unless `client` is a WebClient instance."""
    import slack_sdk

    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(invoke=lambda method, args: {"ok": True})

    assert isinstance(adapter, slack_sdk.WebClient)


def test_the_adapter_holds_a_marker_that_is_not_a_credential():
    """Bolt's _init_context builds a fresh WebClient(token=self._token) per
    request, so the token attribute must be non-None for Bolt's own wiring --
    but it is a marker, never a credential, and deliberately does not look
    like one (a xoxb- prefix would set context.bot_token and trip secret
    scanners)."""
    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(invoke=lambda method, args: {"ok": True})

    assert adapter.token
    assert not adapter.token.startswith("xoxb-")
    assert "xox" not in adapter.token


def test_every_adapter_method_funnels_through_the_gateway_invoke():
    """Not just chat_postMessage: overriding api_call means every generated
    WebClient method routes through one seam, so a handler cannot reach Slack
    by calling a method nobody thought to wrap."""
    seen = []

    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(invoke=lambda method, args: seen.append(method) or {"ok": True, "ts": "1.2"})

    adapter.chat_postMessage(channel="C1", text="hi")
    adapter.chat_update(channel="C1", ts="1.2", text="hi")
    adapter.views_open(trigger_id="TG", view={})
    adapter.users_info(user="U1")
    adapter.auth_test()

    assert seen == ["chat.postMessage", "chat.update", "views.open", "users.info", "auth.test"]


def test_the_adapter_makes_no_network_call_of_its_own():
    """If the adapter ever fell through to WebClient's real transport it
    would be trying to use its marker as a token -- which fails, but only at
    runtime and only in production."""
    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(invoke=lambda method, args: {"ok": True})

    def explode(*args, **kwargs):
        raise AssertionError("the adapter must never open a socket")

    adapter._urllib_api_call = explode
    adapter._perform_urllib_http_request = explode

    assert adapter.auth_test()["ok"] is True


def test_the_adapter_returns_a_real_slack_response_object():
    """submission_delivery.py and modals.py both branch on `.data` being a
    dict; a bare dict would silently take the other branch."""
    from slack_sdk.web import SlackResponse

    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(invoke=lambda method, args: {"ok": True, "ts": "1.2", "user": {"id": "U1"}})

    response = adapter.users_info(user="U1")

    assert isinstance(response, SlackResponse)
    assert isinstance(response.data, dict)
    assert response["ts"] == "1.2"


def test_a_slack_side_failure_raises_slack_api_error_exactly_like_the_real_client():
    """Handlers already catch SlackApiError. If the adapter returned ok:false
    quietly instead, every one of those error paths would stop running."""
    from slack_sdk.errors import SlackApiError

    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(invoke=lambda method, args: {"ok": False, "error": "channel_not_found"})

    with pytest.raises(SlackApiError):
        adapter.chat_postMessage(channel="C_MISSING", text="hi")


def test_a_gateway_denial_reaches_the_caller_as_a_slack_api_error_naming_the_reason():
    """A denial must be loud and attributable, not a silent no-op: the
    presenter's swallow-and-continue paths would otherwise hide an attempted
    impersonation entirely."""
    from slack_sdk.errors import SlackApiError

    from src.services.slack_client import GatewayWebClient

    adapter = GatewayWebClient(
        invoke=lambda method, args: {"ok": False, "error": "gateway_denied:protected_message_edit"}
    )

    with pytest.raises(SlackApiError) as excinfo:
        adapter.chat_update(channel="C1", ts="111.222", text="x")

    assert "protected_message_edit" in str(excinfo.value)


# ---------------------------------------------------------------------------
# 6. Fail-closed: in Lambda there is no route to Slack except the gateway
# ---------------------------------------------------------------------------
#
# THESE EXIST BECAUSE SABOTAGE FOUND THE RULE UNGUARDED. Adding a fallback --
# "if the gateway function name is missing, build a real client from the bot
# token" -- left the entire suite green. That fallback IS the bypass this
# boundary removes, and it is exactly the shape a future fix under deploy
# pressure would take, so it needs a test that names it.


def test_in_lambda_the_factory_returns_the_gateway_adapter():
    from unittest import mock

    from src.services.slack_client import GatewayWebClient, get_slack_client

    with mock.patch.dict(
        "os.environ",
        {"AWS_LAMBDA_FUNCTION_NAME": "cloud-access-bot", "SLACK_GATEWAY_FUNCTION_NAME": "boundary"},
    ):
        client = get_slack_client()

    assert isinstance(client, GatewayWebClient)


def test_in_lambda_a_present_bot_token_does_not_win_over_the_gateway():
    """Preferring a token whenever one is readable would mean the boundary is
    bypassed on exactly the deployments where the old env var was left
    behind -- i.e. silently, and in production."""
    from unittest import mock

    from src.services.slack_client import GatewayWebClient, get_slack_client

    with mock.patch.dict(
        "os.environ",
        {
            "AWS_LAMBDA_FUNCTION_NAME": "cloud-access-bot",
            "SLACK_GATEWAY_FUNCTION_NAME": "boundary",
            "SLACK_BOT_TOKEN": "xoxb-a-real-looking-token",
        },
    ):
        client = get_slack_client()

    assert isinstance(client, GatewayWebClient)
    assert not client.token.startswith("xoxb-")


def test_in_lambda_an_unconfigured_gateway_fails_loudly_instead_of_using_a_token():
    """THE MUTATION THAT PASSED. A missing gateway name must raise, not fall
    back: a fallback turns a misconfiguration into a silent loss of the whole
    boundary."""
    from unittest import mock

    import pytest as _pytest

    from src.services.slack_client import get_slack_client

    environment = {"AWS_LAMBDA_FUNCTION_NAME": "cloud-access-bot", "SLACK_BOT_TOKEN": "xoxb-a-real-looking-token"}
    with mock.patch.dict("os.environ", environment, clear=False):
        import os

        os.environ.pop("SLACK_GATEWAY_FUNCTION_NAME", None)
        with _pytest.raises(KeyError):
            get_slack_client()


def test_outside_lambda_a_direct_client_is_still_built_for_local_development():
    """The gate is bound to the RUNTIME. Locally there is no boundary Lambda
    to call, so a developer still gets a working client -- which is why the
    production rule must key on the runtime and never on secret presence."""
    from unittest import mock

    import slack_sdk

    from src.services.slack_client import GatewayWebClient, get_slack_client

    with mock.patch.dict("os.environ", {"SLACK_BOT_TOKEN": "xoxb-local-dev"}, clear=False):
        import os

        os.environ.pop("AWS_LAMBDA_FUNCTION_NAME", None)
        client = get_slack_client()

    assert isinstance(client, slack_sdk.WebClient)
    assert not isinstance(client, GatewayWebClient)


# ---------------------------------------------------------------------------
# 7. Bypass shapes the first cut of the rules did not scan (fix round 1)
# ---------------------------------------------------------------------------
#
# THE RULES WERE REAL BUT NARROW. _claims_authority_action walked only
# args["blocks"] and args["view"], and _walk yields nothing for a str. Five
# ORDINARY slack_sdk call shapes therefore sailed straight past:
#
#   * attachments=[{"blocks": [...]}]  -- not scanned at all, and attachments
#     carry fully interactive blocks
#   * blocks / view / metadata passed as a JSON STRING -- slack_sdk's own
#     signature is Optional[Union[str, Sequence[...]]], so a string is a
#     documented, supported argument form, and the adapter->boundary wire is
#     json.dumps, so a string survives as a string
#   * ts as a float -- is_protected built "C1#9.9" and the lookup missed
#
# Impact is exactly the threat this milestone exists to stop: a general
# handler posts a lookalike approval prompt carrying a REAL intent_id and
# digest, so the click is a genuine github_jit_approve against a real intent
# and the human reads attacker-authored text while the authority binds the
# real intent. The float-ts case is the direct "edit a displayed approval
# into a misleading one" mutation.
#
# Each shape gets its own test: a single combined one would go green as soon
# as any one of them was fixed.


#: A REALISTIC Slack timestamp: six decimal places, with trailing zeros.
#:
#: The fixture choice is load-bearing, and an earlier cut got it wrong. Slack
#: ts values always carry six decimals, and ``f"{float('1725600000.000100')}"``
#: is ``'1725600000.0001'`` -- DIFFERENT from the recorded string. The first
#: version of these tests used ``111.222``, whose float repr happens to be
#: exactly ``'111.222'``, so the f-string in ``_key`` normalised it by
#: accident and the test passed with the normalisation deleted. Same
#: vacuous-fixture trap as the canonical-body one.
_REAL_TS = "1725600000.000100"
_REAL_TS_FLOAT = 1725600000.000100


def test_a_float_timestamp_and_its_recorded_string_are_not_trivially_equal():
    """Guards the guard: if this ever became true, every float-normalisation
    test below would silently stop discriminating."""
    assert f"{_REAL_TS_FLOAT}" != _REAL_TS, "fixture is normalisation-invariant; the tests below cannot fail"


def _jit_button(intent_id="INT-REAL"):
    return {
        "type": "button",
        "text": {"type": "plain_text", "text": "Approve"},
        "action_id": "github_jit_approve",
        "value": json.dumps({"action": "approve", "intent_id": intent_id, "intent_digest": "d" * 64}),
    }


def _jit_blocks(intent_id="INT-REAL"):
    return [{"type": "actions", "elements": [_jit_button(intent_id)]}]


def test_authority_buttons_hidden_in_attachments_are_denied():
    """attachments carry fully interactive blocks and were not scanned."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call(
            "chat.postMessage",
            {"channel": "C1", "text": "Approve?", "attachments": [{"blocks": _jit_blocks()}]},
        )

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_authority_buttons_in_a_json_string_blocks_argument_are_denied():
    """slack_sdk accepts `blocks` as a JSON string, and the adapter->boundary
    wire is json.dumps, so the string survives as a string."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.postMessage", {"channel": "C1", "blocks": json.dumps(_jit_blocks())})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_authority_buttons_in_a_json_string_attachments_argument_are_denied():
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call(
            "chat.postMessage",
            {"channel": "C1", "attachments": json.dumps([{"blocks": _jit_blocks()}])},
        )

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_authority_buttons_in_a_json_string_view_argument_are_denied():
    slack = _RecordingSlack()
    gateway = _gateway(slack)
    view = {"type": "modal", "blocks": _jit_blocks()}

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("views.open", {"trigger_id": "TG", "view": json.dumps(view)})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_authority_metadata_passed_as_a_json_string_is_denied():
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call(
            "chat.postMessage",
            {
                "channel": "C1",
                "text": "x",
                "metadata": json.dumps({"event_type": "github_jit_approval", "event_payload": {}}),
            },
        )

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_an_unparseable_blocks_string_is_denied_rather_than_forwarded():
    """FAIL CLOSED. An authority payload is never malformed, so an
    unparseable one is either a bug or an attempt to smuggle content past a
    scanner that gives up on parse failure."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.postMessage", {"channel": "C1", "blocks": "{not valid json"})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []


def test_editing_a_protected_message_with_a_float_timestamp_is_denied():
    """Slack timestamps are strings, but a caller can pass a float, and
    str(float) drops the trailing zeros Slack always sends -- so the key
    misses and the edit is forwarded. The direct display-forgery mutation,
    reachable with one ordinary argument type."""
    slack = _RecordingSlack()
    gateway = _gateway(slack, protected={("C1", _REAL_TS)})

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.update", {"channel": "C1", "ts": _REAL_TS_FLOAT, "text": "grant Admin on repo-b"})

    assert excinfo.value.reason == "protected_message_edit"
    assert slack.calls == []


def test_deleting_a_protected_message_with_a_float_timestamp_is_denied():
    slack = _RecordingSlack()
    gateway = _gateway(slack, protected={("C1", _REAL_TS)})

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.delete", {"channel": "C1", "ts": _REAL_TS_FLOAT})

    assert excinfo.value.reason == "protected_message_edit"
    assert slack.calls == []


def test_ordinary_attachments_without_authority_buttons_still_pass():
    """The widened scan must not become an over-broad rule that breaks
    unrelated flows and invites someone to weaken it."""
    slack = _RecordingSlack()

    _gateway(slack).call(
        "chat.postMessage",
        {"channel": "C1", "attachments": [{"text": "a normal attachment", "color": "#36a64f"}]},
    )

    assert len(slack.calls) == 1


# --- the same shapes driven through the REAL adapter surface --------------
#
# The gateway tests above call gateway.call directly. These go through
# GatewayWebClient, which is what general code actually holds, so they also
# prove the adapter does not reshape arguments in a way that skips the scan.


def _adapter_over(gateway):
    from src.services.slack_client import GatewayWebClient

    return GatewayWebClient(invoke=slack_gateway.build_invoker(gateway))


def test_the_adapter_cannot_smuggle_authority_buttons_through_attachments():
    from slack_sdk.errors import SlackApiError

    slack = _RecordingSlack()
    adapter = _adapter_over(_gateway(slack))

    with pytest.raises(SlackApiError) as excinfo:
        adapter.chat_postMessage(channel="C1", text="Approve?", attachments=[{"blocks": _jit_blocks()}])

    assert "protected_action_impersonation" in str(excinfo.value)
    assert slack.calls == []


def test_the_adapter_cannot_smuggle_authority_buttons_through_a_blocks_string():
    from slack_sdk.errors import SlackApiError

    slack = _RecordingSlack()
    adapter = _adapter_over(_gateway(slack))

    with pytest.raises(SlackApiError) as excinfo:
        adapter.chat_postMessage(channel="C1", text="x", blocks=json.dumps(_jit_blocks()))

    assert "protected_action_impersonation" in str(excinfo.value)
    assert slack.calls == []


def test_the_adapter_cannot_edit_a_protected_message_with_a_float_timestamp():
    from slack_sdk.errors import SlackApiError

    slack = _RecordingSlack()
    adapter = _adapter_over(_gateway(slack, protected={("C1", _REAL_TS)}))

    with pytest.raises(SlackApiError) as excinfo:
        adapter.chat_update(channel="C1", ts=_REAL_TS_FLOAT, text="grant Admin on repo-b")

    assert "protected_message_edit" in str(excinfo.value)
    assert slack.calls == []


# ---------------------------------------------------------------------------
# 8. Binding a click to the coordinate that was recorded for that intent
# ---------------------------------------------------------------------------
#
# WHY THIS IS NEEDED EVEN THOUGH SECTION 7 CLOSED THE SMUGGLING SHAPES. The
# gateway can only refuse calls that GO THROUGH IT. Three paths post into an
# approval channel without it:
#
#   * response_url -- a general handler holding one from a legacy click can
#     post a message with NO token at all
#   * a second, ungoverned WebClient (e.g. the removed debug-agent's
#     separate OPS_BOT_TOKEN client)
#   * any future direct client someone adds
#
# A lookalike posted by any of those can carry a REAL intent_id and digest,
# so the click is a genuine github_jit_approve against a real intent: the
# authority binds correctly while the human read attacker-authored text.
#
# ONE CHECK CLOSES ALL THREE. On a github_jit_* click, require that the
# clicked message's (channel.id, container.message_ts) is a coordinate this
# gateway recorded FOR THAT SAME intent_id. A lookalike sits at a coordinate
# the gateway never recorded, so it fails regardless of who posted it.
#
# ProtectedMessageStore previously exposed only is_protected and record, so
# Task 8 COULD NOT write this check. lookup() is a read over data record()
# already stores -- no new data, only access to it.


def test_the_store_returns_the_intent_a_coordinate_was_recorded_for():
    store = _MemoryProtectedStore()
    store.record("C1", "111.222", "INT-REAL", kind="approval")

    assert store.lookup("C1", "111.222") == ("INT-REAL", "approval")


def test_the_store_returns_none_for_a_coordinate_it_never_recorded():
    assert _MemoryProtectedStore().lookup("C1", "999.999") is None


def test_a_click_on_the_recorded_coordinate_for_that_intent_is_accepted():
    store = _MemoryProtectedStore()
    store.record("C_APPROVALS", "222.333", "INT-REAL", kind="approval")
    gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

    gateway.verify_click_coordinate(
        channel="C_APPROVALS", message_ts="222.333", intent_id="INT-REAL", expected_kind="approval"
    )


def test_a_click_on_a_lookalike_message_is_refused():
    """The response_url / OPS_BOT_TOKEN / direct-client path. The lookalike
    sits at a coordinate the gateway never recorded."""
    store = _MemoryProtectedStore()
    store.record("C_APPROVALS", "222.333", "INT-REAL", kind="approval")
    gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.verify_click_coordinate(
            channel="C_APPROVALS", message_ts="999.999", intent_id="INT-REAL", expected_kind="approval"
        )

    assert excinfo.value.reason == "unrecognised_approval_message"


def test_a_click_carrying_another_intents_id_is_refused():
    """A real gateway-posted approval for intent A, clicked with a payload
    naming intent B: both halves are individually genuine, and only the
    PAIRING is wrong."""
    store = _MemoryProtectedStore()
    store.record("C_APPROVALS", "222.333", "INT-A", kind="approval")
    gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.verify_click_coordinate(
            channel="C_APPROVALS", message_ts="222.333", intent_id="INT-B", expected_kind="approval"
        )

    assert excinfo.value.reason == "intent_coordinate_mismatch"


def test_a_click_with_no_coordinate_at_all_is_refused():
    """A payload with no container/channel cannot be checked, and unknown
    must not mean allowed."""
    gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=_MemoryProtectedStore())

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.verify_click_coordinate(channel=None, message_ts=None, intent_id="INT-REAL", expected_kind="approval")

    assert excinfo.value.reason == "unrecognised_approval_message"


def test_the_click_coordinate_check_normalises_a_float_timestamp():
    """Same normalisation trap as the edit rule."""
    store = _MemoryProtectedStore()
    store.record("C1", _REAL_TS, "INT-REAL", kind="approval")
    gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

    gateway.verify_click_coordinate(
        channel="C1", message_ts=_REAL_TS_FLOAT, intent_id="INT-REAL", expected_kind="approval"
    )


# ---------------------------------------------------------------------------
# 9. The REAL store, and a nested string payload
# ---------------------------------------------------------------------------
#
# TWO MORE MUTATIONS SURVIVED. Sections 7-8 exercise ProtectedMessageStore
# through an in-memory double, so breaking the REAL store's lookup left the
# suite green -- the double is a restatement of my assumptions, not evidence
# about the code that ships. And nothing covered a JSON string nested INSIDE
# a dict, so deleting that branch of _walk changed nothing.


def _moto_store():
    import boto3

    dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
    dynamodb.create_table(
        TableName="CloudAccess-ProtectedMessages",
        KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    from src.security.protected_messages import ProtectedMessageStore

    return ProtectedMessageStore(table=dynamodb.Table("CloudAccess-ProtectedMessages"))


def test_the_real_store_round_trips_the_intent_it_recorded():
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C1", "111.222", "INT-REAL", kind="approval")

        assert store.lookup("C1", "111.222") == ("INT-REAL", "approval")
        assert store.is_protected("C1", "111.222") is True


def test_the_real_store_distinguishes_two_intents_at_two_coordinates():
    """The mutation that survived returned a truthy constant, so a test that
    only checked "something came back" passed. Assert the VALUE."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C1", "111.111", "INT-A", kind="approval")
        store.record("C1", "222.222", "INT-B", kind="approval")

        assert store.lookup("C1", "111.111") == ("INT-A", "approval")
        assert store.lookup("C1", "222.222") == ("INT-B", "approval")


def test_the_real_store_returns_none_for_an_unrecorded_coordinate():
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C1", "111.222", "INT-REAL", kind="approval")

        assert store.lookup("C1", "999.999") is None
        assert store.is_protected("C1", "999.999") is False


def test_the_real_store_normalises_a_float_timestamp_on_both_reads():
    """Recorded as a string, read back with a float -- the shape that made
    the edit rule bypassable."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C1", _REAL_TS, "INT-REAL", kind="approval")

        assert store.is_protected("C1", _REAL_TS_FLOAT) is True
        assert store.lookup("C1", _REAL_TS_FLOAT) == ("INT-REAL", "approval")


def test_the_gateway_denies_a_float_timestamp_edit_against_the_real_store():
    """End to end over the real store, with a realistic timestamp."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C1", _REAL_TS, "INT-REAL", kind="approval")
        slack = _RecordingSlack()
        gateway = slack_gateway.SlackGateway(slack_client=slack, protected_store=store)

        with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
            gateway.call("chat.update", {"channel": "C1", "ts": _REAL_TS_FLOAT, "text": "grant Admin on repo-b"})

        assert excinfo.value.reason == "protected_message_edit"
        assert slack.calls == []


def test_the_click_check_normalises_a_realistic_float_timestamp_against_the_real_store():
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C_APPROVALS", _REAL_TS, "INT-REAL", kind="approval")
        gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

        gateway.verify_click_coordinate(
            channel="C_APPROVALS", message_ts=_REAL_TS_FLOAT, intent_id="INT-REAL", expected_kind="approval"
        )


def test_the_real_store_refuses_a_lookalike_end_to_end_through_the_gateway():
    """The full path: a real approval recorded in a real table, then a click
    on a message the gateway never posted."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store.record("C_APPROVALS", "222.333", "INT-REAL", kind="approval")
        gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

        gateway.verify_click_coordinate(
            channel="C_APPROVALS", message_ts="222.333", intent_id="INT-REAL", expected_kind="approval"
        )

        with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
            gateway.verify_click_coordinate(
                channel="C_APPROVALS", message_ts="999.999", intent_id="INT-REAL", expected_kind="approval"
            )
        assert excinfo.value.reason == "unrecognised_approval_message"

        with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
            gateway.verify_click_coordinate(
                channel="C_APPROVALS", message_ts="222.333", intent_id="INT-OTHER", expected_kind="approval"
            )
        assert excinfo.value.reason == "intent_coordinate_mismatch"


def test_an_authority_button_in_a_json_string_nested_inside_a_dict_is_denied():
    """A JSON string one level down is still a hiding place unless _walk
    decodes strings it meets during the traversal, not just at the root."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call(
            "chat.postMessage",
            {"channel": "C1", "attachments": [{"blocks": json.dumps(_jit_blocks())}]},
        )

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []




def test_a_confirm_coordinate_cannot_authorize_an_approval_click():
    """Spec 2 'Coordinate kind': the confirm DM is a real protected message for
    the same intent, so without a kind it satisfied the approval check."""
    gateway = _gateway()
    gateway._protected.record("D1", "1.000100", "INT-1", kind="confirmation")

    with pytest.raises(slack_gateway.GatewayDenied) as denied:
        gateway.verify_click_coordinate(
            channel="D1", message_ts="1.000100", intent_id="INT-1", expected_kind="approval"
        )
    assert denied.value.reason == "wrong_message_kind"


def test_an_approval_coordinate_cannot_authorize_a_submit_click():
    gateway = _gateway()
    gateway._protected.record("C1", "2.000100", "INT-1", kind="approval")

    with pytest.raises(slack_gateway.GatewayDenied) as denied:
        gateway.verify_click_coordinate(
            channel="C1", message_ts="2.000100", intent_id="INT-1", expected_kind="confirmation"
        )
    assert denied.value.reason == "wrong_message_kind"


def test_a_kindless_legacy_row_is_refused_for_every_kind_but_stays_protected():
    """M2: a kindless row must never verify, but must still refuse edits."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store._table.put_item(
            Item={"message_key": "C1#3.000100", "channel": "C1", "ts": "3.000100", "intent_id": "INT-1"}
        )
        gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

        for kind in ("approval", "confirmation"):
            with pytest.raises(slack_gateway.GatewayDenied) as denied:
                gateway.verify_click_coordinate(
                    channel="C1", message_ts="3.000100", intent_id="INT-1", expected_kind=kind
                )
            assert denied.value.reason == "wrong_message_kind"
        assert store.is_protected("C1", "3.000100") is True


def test_record_refuses_an_unknown_kind_and_requires_one():
    import inspect

    from moto import mock_aws
    from src.security.protected_messages import ProtectedMessageStore

    parameter = inspect.signature(ProtectedMessageStore.record).parameters["kind"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty
    with mock_aws():
        with pytest.raises(ValueError):
            _moto_store().record("C1", "4.000100", "INT-1", kind="notice")


def test_the_gateway_records_the_kind_of_what_it_posted():
    gateway = _gateway()
    gateway.post_github_confirmation(channel="U_REQUESTER", intent=_intent(), context=_context())
    assert gateway._protected.lookup("C1", "111.222") == ("INT-1", "confirmation")


def test_the_gateway_records_an_approval_as_kind_approval():
    """Fix round 1, I1: the mirror of the confirmation test above. A mutation
    to kind="confirmation" on record_protected's caller survived the full
    suite without this -- in production it would refuse every genuine
    approve/deny with wrong_message_kind.

    Task 5: post_github_approval no longer records; `record_protected` is the
    thin pass-through F now calls, so this test exercises that call directly."""
    gateway = _gateway()
    gateway.post_github_approval(channel="C_APPROVALS", intent=_intent(), context=_context(), attempt_started_at="x")
    gateway.record_protected("C1", "111.222", "INT-1", kind="approval")
    assert gateway._protected.lookup("C1", "111.222") == ("INT-1", "approval")


def test_record_protected_is_a_thin_pass_through_that_still_validates_kind():
    """`record_protected` must not re-implement the store's own validation and
    silently diverge from it -- it forwards to `ProtectedMessageStore.record`,
    which raises on an unknown kind. The in-memory test double is
    deliberately permissive (it exists to test the gateway's plumbing, not
    the store's validation), so this exercises the real store."""
    from moto import mock_aws

    with mock_aws():
        gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=_moto_store())
        with pytest.raises(ValueError):
            gateway.record_protected("C1", "111.222", "INT-1", kind="notice")


def test_a_posted_approval_verifies_end_to_end_against_the_real_store():
    """Fix round 1, I1: the real store, not the in-memory double -- the
    mutation above survived the FULL suite, which only exercises the real
    store through post_github_approval + verify_click_coordinate together.

    Task 5: recording now happens through `record_protected`, mirroring how F
    calls it inside the claim protocol."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        slack = _RecordingSlack({"ok": True, "ts": "111.222", "channel": "C1"})
        gateway = slack_gateway.SlackGateway(slack_client=slack, protected_store=store)

        gateway.post_github_approval(
            channel="C_APPROVALS", intent=_intent(), context=_context(), attempt_started_at="x"
        )
        gateway.record_protected("C1", "111.222", "INT-1", kind="approval")

        gateway.verify_click_coordinate(channel="C1", message_ts="111.222", intent_id="INT-1", expected_kind="approval")

        with pytest.raises(slack_gateway.GatewayDenied) as denied:
            gateway.verify_click_coordinate(
                channel="C1", message_ts="111.222", intent_id="INT-1", expected_kind="confirmation"
            )
        assert denied.value.reason == "wrong_message_kind"


def test_a_posted_confirmation_verifies_end_to_end_against_the_real_store():
    """The symmetric case, closing the mirror both ways."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        slack = _RecordingSlack({"ok": True, "ts": "111.222", "channel": "C1"})
        gateway = slack_gateway.SlackGateway(slack_client=slack, protected_store=store)

        gateway.post_github_confirmation(channel="U_REQUESTER", intent=_intent(), context=_context())

        gateway.verify_click_coordinate(
            channel="C1", message_ts="111.222", intent_id="INT-1", expected_kind="confirmation"
        )

        with pytest.raises(slack_gateway.GatewayDenied) as denied:
            gateway.verify_click_coordinate(
                channel="C1", message_ts="111.222", intent_id="INT-1", expected_kind="approval"
            )
        assert denied.value.reason == "wrong_message_kind"




def test_an_invalid_expected_kind_is_refused_never_silently_accepted():
    """None must not be treated as "no expectation" -- it must raise, not
    match a kindless row's None and verify. "bogus" must raise for the same
    reason: an unrecognised expected_kind is a caller bug, not a request to
    match nothing."""
    store = _MemoryProtectedStore()
    store.record("C1", "111.222", "INT-1", kind="approval")
    gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

    for bad_kind in (None, "bogus", ""):
        with pytest.raises(slack_gateway.GatewayError) as excinfo:
            gateway.verify_click_coordinate(
                channel="C1", message_ts="111.222", intent_id="INT-1", expected_kind=bad_kind
            )
        # A programmer/configuration fault, not a refused request: it must
        # NOT be a GatewayDenied, which decision_dispatch.py catches and
        # turns into a user-facing "refused" response -- that would silently
        # convert a caller bug into a click outcome instead of crashing loudly.
        assert type(excinfo.value) is slack_gateway.GatewayError


def test_an_invalid_expected_kind_is_refused_even_against_a_kindless_row():
    """THE FAIL-OPEN ITSELF. Against a kindless legacy row, expected_kind=None
    must still raise -- not verify because None == the row's own None."""
    from moto import mock_aws

    with mock_aws():
        store = _moto_store()
        store._table.put_item(
            Item={"message_key": "C1#5.000100", "channel": "C1", "ts": "5.000100", "intent_id": "INT-1"}
        )
        gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=store)

        with pytest.raises(slack_gateway.GatewayError) as excinfo:
            gateway.verify_click_coordinate(channel="C1", message_ts="5.000100", intent_id="INT-1", expected_kind=None)
        assert type(excinfo.value) is slack_gateway.GatewayError


# ---------------------------------------------------------------------------
# Task 5: status re-render, audited approval post, and history recovery
# ---------------------------------------------------------------------------

_CTX = slack_rendering.RenderContext(repository_name="repo", approved_duration_hours=2)
_START = _dt(2026, 9, 24, 12, 0, tzinfo=UTC)


class _PagingSlack(_RecordingSlack):
    """conversations.history over N pages; everything else records and answers ok."""

    def __init__(self, pages, *, bot_id="B_OURS"):
        super().__init__()
        self._pages = list(pages)
        self._bot_id = bot_id

    def api_call(self, api_method, **kwargs):
        super().api_call(api_method, **kwargs)
        if api_method == "auth.test":
            return {"ok": True, "bot_id": self._bot_id, "user_id": "U_BOT"}
        if api_method == "conversations.history":
            cursor = (kwargs.get("params") or {}).get("cursor")
            index = 0 if not cursor else int(cursor)
            page = self._pages[index]
            nxt = str(index + 1) if index + 1 < len(self._pages) else ""
            return {"ok": True, "messages": page, "response_metadata": {"next_cursor": nxt}}
        return {"ok": True, "ts": "111.222", "channel": "C1"}


def _approval_message(intent_id="INT-1", *, bot_id="B_OURS", ts="500.000100"):
    return {
        "ts": ts,
        "bot_id": bot_id,
        "metadata": {"event_type": "github_jit_approval", "event_payload": {"intent_id": intent_id}},
    }


def test_the_approval_post_carries_metadata_naming_the_intent_and_attempt():
    slack = _RecordingSlack()
    gateway = _gateway(slack)
    gateway.post_github_approval(channel="C1", intent=_intent(), context=_CTX, attempt_started_at=_START.isoformat())

    method, kwargs = slack.calls[-1]
    assert method == "chat.postMessage"
    assert kwargs["json"]["metadata"] == {
        "event_type": "github_jit_approval",
        "event_payload": {"intent_id": "INT-1", "attempt_started_at": _START.isoformat()},
    }


def test_the_approval_post_no_longer_records_its_own_coordinate():
    """F records it inside the claim protocol (spec 4.5); a gateway that
    recorded on its own would make 'posted but unrecorded' unobservable."""
    gateway = _gateway()
    gateway.post_github_approval(channel="C1", intent=_intent(), context=_CTX, attempt_started_at=_START.isoformat())
    assert gateway._protected.lookup("C1", "111.222") is None


def test_a_match_on_the_third_page_is_found():
    pages = [[{"ts": "1.0", "bot_id": "B_OURS"}], [_approval_message("INT-OTHER")], [_approval_message()]]
    gateway = _gateway(_PagingSlack(pages))
    assert gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START) == "500.000100"


def test_the_history_window_and_flags_are_the_spec_values():
    slack = _PagingSlack([[]])
    _gateway(slack).find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START)
    params = next(kw["params"] for m, kw in slack.calls if m == "conversations.history")
    assert float(params["oldest"]) == (_START - _td(seconds=5)).timestamp()
    assert float(params["latest"]) == (_START + _td(seconds=125)).timestamp()
    assert params["include_all_metadata"] == "true"  # a Python True form-encodes as "True"
    assert int(params["limit"]) == 200


def test_a_lookalike_from_another_bot_is_not_a_match():
    gateway = _gateway(_PagingSlack([[_approval_message(bot_id="B_ATTACKER")]]))
    assert gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START) is None


def test_status_re_render_refuses_a_coordinate_not_recorded_for_that_intent_and_kind():
    slack = _RecordingSlack()
    gateway = _gateway(slack)
    gateway.record_protected("C1", "9.000100", "INT-OTHER", kind="approval")
    with pytest.raises(slack_gateway.GatewayDenied):
        gateway.render_github_status(
            channel="C1",
            ts="9.000100",
            intent=_intent(),
            context=_CTX,
            status="denied",
            reason=None,
            actor_id="U_APPROVER",
            until=None,
            expected_kind="approval",
        )
    assert not [m for m, _ in slack.calls if m == "chat.update"]


def test_fetch_by_ts_returns_only_our_approval_for_that_intent():
    ours = _gateway(_PagingSlack([[_approval_message(ts="600.000100")]]))
    assert ours.fetch_approval_post_by_ts(channel="C1", ts="600.000100", intent_id="INT-1") == "600.000100"
    other_bot = _gateway(_PagingSlack([[_approval_message(bot_id="B_ATTACKER", ts="600.000100")]]))
    assert other_bot.fetch_approval_post_by_ts(channel="C1", ts="600.000100", intent_id="INT-1") is None
    other_intent = _gateway(_PagingSlack([[_approval_message("INT-OTHER", ts="600.000100")]]))
    assert other_intent.fetch_approval_post_by_ts(channel="C1", ts="600.000100", intent_id="INT-1") is None


def test_fetch_by_ts_asks_for_exactly_that_message():
    slack = _PagingSlack([[]])
    _gateway(slack).fetch_approval_post_by_ts(channel="C1", ts="600.000100", intent_id="INT-1")
    params = next(kw["params"] for m, kw in slack.calls if m == "conversations.history")
    assert (params["oldest"], params["latest"], params["inclusive"], int(params["limit"])) == (
        "600.000100",
        "600.000100",
        "true",
        1,
    )


def test_a_definite_slack_failure_is_reported_as_definite():
    from slack_sdk.errors import SlackApiError
    from slack_sdk.web import SlackResponse

    class _Failing(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise SlackApiError(
                "channel_not_found",
                SlackResponse(
                    client=None,
                    http_verb="POST",
                    api_url="",
                    req_args={},
                    data={"ok": False, "error": "channel_not_found"},
                    headers={},
                    status_code=200,
                ),
            )

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_Failing()).post_github_approval(channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x")
    assert failed.value.definite is True


def test_a_timeout_is_reported_as_ambiguous():
    class _Timeout(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise TimeoutError("read timed out")

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_Timeout()).post_github_approval(channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x")
    assert failed.value.definite is False


def test_a_url_error_is_reported_as_ambiguous():
    """A connection failure (refused/DNS/etc.) raises urllib.error.URLError,
    not a Slack ok:false -- it must never be treated as definite, or a claim
    would be released for a message that may have actually posted."""
    import urllib.error

    class _Unreachable(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise urllib.error.URLError("connection refused")

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_Unreachable()).post_github_approval(
            channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x"
        )
    assert failed.value.definite is False


def test_a_connection_reset_mid_read_is_reported_as_ambiguous():
    """A peer reset while reading the response is exactly the outage shape
    ApprovalPostFailed's docstring promises stays ambiguous: the request may
    have reached Slack and posted even though the response never arrived."""

    class _Reset(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise ConnectionResetError("peer reset")

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_Reset()).post_github_approval(channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x")
    assert failed.value.definite is False


def test_a_slack_error_lacking_an_explicit_ok_false_is_ambiguous_not_definite():
    """SlackApiError.response can carry a body that never set ok:false at all
    (e.g. a 5xx with no parsed JSON) -- `.get("ok") is False` must be the exact
    test, not `not response.get("ok")`, or this shape would be misclassified
    as a confirmed non-post and release a claim that may still be live."""
    from slack_sdk.errors import SlackApiError
    from slack_sdk.web import SlackResponse

    class _ServerError(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise SlackApiError(
                "server_error",
                SlackResponse(
                    client=None, http_verb="POST", api_url="", req_args={}, data={}, headers={}, status_code=500
                ),
            )

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_ServerError()).post_github_approval(
            channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x"
        )
    assert failed.value.definite is False


# ---------------------------------------------------------------------------
# FINAL WAVE GROUP B, M3: an ``ok: false`` response is not automatically a
# CONFIRMED non-post. Slack documents several ``chat.postMessage`` error
# codes that can fire even though the request may have been partially or
# fully applied server-side (a 5xx-shaped failure Slack still wrapped in a
# normal error body) -- those must be AMBIGUOUS, exactly like a transport
# failure, never DEFINITE. A definite failure releases the claim for an
# immediate retry (spec 4.5); doing that for one of these codes risks a
# second post landing next to one that actually did.
# ---------------------------------------------------------------------------


def _ok_false(error_code: str):
    from slack_sdk.errors import SlackApiError
    from slack_sdk.web import SlackResponse

    class _ErrorResponse(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise SlackApiError(
                error_code,
                SlackResponse(
                    client=None,
                    http_verb="POST",
                    api_url="",
                    req_args={},
                    data={"ok": False, "error": error_code},
                    headers={},
                    status_code=200,
                ),
            )

    return _ErrorResponse()


@pytest.mark.parametrize("error_code", ["internal_error", "fatal_error", "request_timeout", "service_unavailable"])
def test_an_ambiguous_slack_error_code_is_reported_as_ambiguous_despite_ok_false(error_code):
    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_ok_false(error_code)).post_github_approval(
            channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x"
        )
    assert failed.value.definite is False


def test_an_ordinary_ok_false_error_code_is_still_reported_as_definite():
    """Control: `channel_not_found` (already covered above via a differently
    shaped SlackApiError construction) must NOT be swept into the ambiguous
    set by an overly broad fix -- e.g. dropping the classification down to
    `definite = response.get("ok") is False` unconditionally being replaced
    by `definite = False` outright would pass every test above and fail only
    this one."""
    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_ok_false("channel_not_found")).post_github_approval(
            channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x"
        )
    assert failed.value.definite is True


# ---------------------------------------------------------------------------
# Fix round 1 (Opus review)
# ---------------------------------------------------------------------------
#
# I1: slack_sdk.WebClient's DEFAULT retry_handlers -- what every construction
# site in this codebase gets, boundary included -- retry a connection error by
# SILENTLY RESENDING the exact same POST (every Slack call, GET verbs
# included, goes out as a real HTTP POST; base_client.py builds one Request
# object and reuses it across attempts). Against post_github_approval's "at
# most ONE automatic attempt" invariant that resend is the exact hazard:
# either a duplicate posted message, or the resend's own outcome
# misclassified as the first attempt's. The fix is a DEDICATED client on the
# gateway with retry_handlers=[], used only for this one call.


def test_the_gateway_builds_a_dedicated_no_retry_client_for_the_approval_post():
    """Every OTHER gateway call keeps the caller's default retry behaviour;
    only the approval-post client has retries disabled."""
    import slack_sdk

    real_client = slack_sdk.WebClient(token="xoxb-test")
    gateway = slack_gateway.SlackGateway(slack_client=real_client, protected_store=_MemoryProtectedStore())

    assert gateway._approval_slack.retry_handlers == []
    assert gateway._slack.retry_handlers  # the ordinary client's default handlers are untouched
    assert gateway._approval_slack is not gateway._slack
    assert gateway._approval_slack.token == real_client.token


def test_a_gateway_constructed_with_no_slack_client_does_not_crash():
    """Regression: several existing harnesses (test_decision_dispatch.py)
    construct a gateway with slack_client=None because nothing in their path
    ever reaches Slack. copy.copy(None) returns None, and setting an
    attribute on it raises -- this must not break gateway construction for
    every caller that never touches post_github_approval."""
    gateway = slack_gateway.SlackGateway(slack_client=None, protected_store=_MemoryProtectedStore())
    assert gateway._approval_slack is None


def test_a_connection_reset_produces_exactly_one_http_request_not_a_silent_resend():
    """Mutation-proving test for I1: stub the REAL WebClient's own urllib
    transport seam (_perform_urllib_http_request_internal, the exact call the
    SDK's retry loop repeats) to raise ConnectionResetError once "sending"
    has been recorded. With retry_handlers=[] on the dedicated client this
    must be attempted exactly ONCE and must raise ApprovalPostFailed(
    definite=False). Restoring the default retry handlers (i.e. calling
    post_github_approval through gateway._slack instead of
    gateway._approval_slack) makes this see TWO sends and fail -- proving the
    test actually exercises retry behaviour rather than passing vacuously."""
    import slack_sdk

    real_client = slack_sdk.WebClient(token="xoxb-test")
    sent = []

    def _explode(url, req):
        sent.append(url)
        raise ConnectionResetError("peer reset")

    # Stubbed on the REAL client BEFORE the gateway copies it, so the
    # dedicated approval client inherits the same bound method (copy.copy is
    # shallow: instance attributes, including a rebound method set directly
    # on the instance, are shared by reference on the copy).
    real_client._perform_urllib_http_request_internal = _explode

    gateway = slack_gateway.SlackGateway(slack_client=real_client, protected_store=_MemoryProtectedStore())

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        gateway.post_github_approval(channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x")

    assert failed.value.definite is False
    assert len(sent) == 1, "retry_handlers=[] must mean at most one HTTP request ever leaves post_github_approval"


def test_http_incomplete_read_is_ambiguous_not_an_escaping_exception():
    """M3: a transport failure this module did not name in advance (e.g.
    http.client.IncompleteRead is NOT an OSError) must still be classified
    ambiguous, not escape as a bare exception a caller's except ApprovalPostFailed
    would miss entirely."""
    from http.client import IncompleteRead

    class _Incomplete(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise IncompleteRead(b"")

    with pytest.raises(slack_gateway.ApprovalPostFailed) as failed:
        _gateway(_Incomplete()).post_github_approval(
            channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x"
        )
    assert failed.value.definite is False


def test_a_slack_request_error_is_a_caller_bug_not_an_ambiguous_outcome():
    """M3's exclusion: SlackRequestError (malformed proxy/URL) is a
    configuration bug, not a transport failure, and must crash loudly rather
    than be reported as an ambiguous Slack outage a caller would silently
    swallow and later retry."""
    from slack_sdk.errors import SlackRequestError

    class _BadConfig(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            raise SlackRequestError("invalid proxy")

    with pytest.raises(SlackRequestError):
        _gateway(_BadConfig()).post_github_approval(
            channel="C1", intent=_intent(), context=_CTX, attempt_started_at="x"
        )


def test_a_repeated_history_cursor_raises_rather_than_looping_or_reporting_not_found():
    """M4: a paginator that repeats a cursor is malfunctioning, not "the
    window is unusually large" -- returning None here would tell a caller
    'searched, not found' about a search that never actually terminated."""

    class _LoopingCursor(_PagingSlack):
        def __init__(self):
            super().__init__([[{"ts": "1.0", "bot_id": "B_OURS"}]])

        def api_call(self, api_method, **kwargs):
            if api_method == "auth.test":
                return _RecordingSlack.api_call(self, api_method, **kwargs) or {
                    "ok": True,
                    "bot_id": self._bot_id,
                    "user_id": "U_BOT",
                }
            if api_method == "conversations.history":
                _RecordingSlack.api_call(self, api_method, **kwargs)
                return {
                    "ok": True,
                    "messages": [{"ts": "1.0", "bot_id": "B_OURS"}],
                    "response_metadata": {"next_cursor": "SAME"},
                }
            return super().api_call(api_method, **kwargs)

    gateway = _gateway(_LoopingCursor())
    with pytest.raises(slack_gateway.GatewayError):
        gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START)


def test_a_page_count_over_the_cap_raises_rather_than_looping_forever():
    """M4's second guard: distinct cursors that never terminate (as opposed
    to a literal repeat) must also be bounded."""

    class _EndlessDistinctCursors(_PagingSlack):
        def __init__(self):
            super().__init__([[]])

        def api_call(self, api_method, **kwargs):
            if api_method == "auth.test":
                return {"ok": True, "bot_id": self._bot_id, "user_id": "U_BOT"}
            if api_method == "conversations.history":
                _RecordingSlack.api_call(self, api_method, **kwargs)
                cursor = (kwargs.get("params") or {}).get("cursor") or "0"
                nxt = str(int(cursor) + 1)
                return {"ok": True, "messages": [], "response_metadata": {"next_cursor": nxt}}
            return super().api_call(api_method, **kwargs)

    gateway = _gateway(_EndlessDistinctCursors())
    with pytest.raises(slack_gateway.GatewayError):
        gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START)


def test_own_bot_id_absent_raises_rather_than_silently_reporting_not_found():
    """Fix round 1, M1: if auth.test could not resolve a bot_id at all, that
    is a broken credential, not an "identity unknown, fail closed on
    matching" case -- _own_identity must raise loudly rather than cache
    (None, None) and make every future search in this Lambda's lifetime
    silently report 'not found' for a search that could never actually run."""

    class _NoOwnBotId(_PagingSlack):
        def api_call(self, api_method, **kwargs):
            if api_method == "auth.test":
                _RecordingSlack.api_call(self, api_method, **kwargs)
                return {"ok": True, "user_id": "U_BOT"}
            return super().api_call(api_method, **kwargs)

    message = {
        "ts": "700.000100",
        "metadata": {"event_type": "github_jit_approval", "event_payload": {"intent_id": "INT-1"}},
    }
    gateway = _gateway(_NoOwnBotId([[message]]))
    with pytest.raises(slack_gateway.GatewayError):
        gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START)


def test_a_bots_info_failure_does_not_block_a_bot_id_match():
    """bot_id alone is sufficient for a match; app_id via bots.info is a
    best-effort secondary lookup only. A scope/network failure fetching it
    must not escape find_approval_post as a raw exception -- it must fall
    through to the bot_id comparison, which already has everything it needs."""
    from slack_sdk.errors import SlackApiError
    from slack_sdk.web import SlackResponse

    class _NoBotsInfoScope(_PagingSlack):
        def api_call(self, api_method, **kwargs):
            if api_method == "bots.info":
                _RecordingSlack.api_call(self, api_method, **kwargs)
                raise SlackApiError(
                    "missing_scope",
                    SlackResponse(
                        client=None,
                        http_verb="GET",
                        api_url="",
                        req_args={},
                        data={"ok": False, "error": "missing_scope"},
                        headers={},
                        status_code=200,
                    ),
                )
            return super().api_call(api_method, **kwargs)

    gateway = _gateway(_NoBotsInfoScope([[_approval_message()]]))
    assert gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START) == "500.000100"


def test_missing_scope_surfaces_distinctly_from_the_paginated_search():
    """Ruling P7: missing_scope must be an operator condition, not a silent
    'not found' -- a caller cannot distinguish 'we looked and it is not there'
    from 'we could not look' unless these come back differently."""
    from slack_sdk.errors import SlackApiError
    from slack_sdk.web import SlackResponse

    class _Scopeless(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            super().api_call(api_method, **kwargs)
            if api_method == "auth.test":
                return {"ok": True, "bot_id": "B_OURS", "user_id": "U_BOT"}
            raise SlackApiError(
                "missing_scope",
                SlackResponse(
                    client=None,
                    http_verb="GET",
                    api_url="",
                    req_args={},
                    data={"ok": False, "error": "missing_scope"},
                    headers={},
                    status_code=200,
                ),
            )

    gateway = _gateway(_Scopeless())
    assert gateway.find_approval_post(channel="C1", intent_id="INT-1", attempt_started_at=_START) == "missing_scope"


def test_missing_scope_surfaces_distinctly_from_fetch_by_ts():
    from slack_sdk.errors import SlackApiError
    from slack_sdk.web import SlackResponse

    class _Scopeless(_RecordingSlack):
        def api_call(self, api_method, **kwargs):
            super().api_call(api_method, **kwargs)
            if api_method == "auth.test":
                return {"ok": True, "bot_id": "B_OURS", "user_id": "U_BOT"}
            raise SlackApiError(
                "not_in_channel",
                SlackResponse(
                    client=None,
                    http_verb="GET",
                    api_url="",
                    req_args={},
                    data={"ok": False, "error": "not_in_channel"},
                    headers={},
                    status_code=200,
                ),
            )

    gateway = _gateway(_Scopeless())
    assert gateway.fetch_approval_post_by_ts(channel="C1", ts="600.000100", intent_id="INT-1") == "missing_scope"


def test_post_github_audit_notice_is_buttonless_and_unprotected():
    slack = _RecordingSlack({"ok": True, "ts": "800.000100", "channel": "C_APPROVALS"})
    store = _MemoryProtectedStore()
    gateway = slack_gateway.SlackGateway(slack_client=slack, protected_store=store)

    gateway.post_github_audit_notice(channel="C_APPROVALS", intent=_intent(), context=_CTX)

    assert slack.calls[0][0] == "chat.postMessage"
    _method, kwargs = slack.calls[0]
    assert "metadata" not in kwargs.get("json", kwargs)
    blocks_json = json.dumps(kwargs.get("json", kwargs).get("blocks"))
    assert "action_id" not in blocks_json
    assert not store.is_protected("C_APPROVALS", "800.000100")


def test_post_github_thread_reply_posts_the_rendered_outcome_text_in_thread():
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    gateway.post_github_thread_reply(channel="C1", thread_ts="111.222", text="Denied")

    method, kwargs = slack.calls[-1]
    assert method == "chat.postMessage"
    payload = kwargs.get("json", kwargs)
    assert payload["thread_ts"] == "111.222"
    assert payload["text"] == "Denied"


def test_post_requester_dm_posts_code_authored_text_to_the_user():
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    gateway.post_requester_dm(user_id="U_REQUESTER", text="Access granted")

    method, kwargs = slack.calls[-1]
    assert method == "chat.postMessage"
    payload = kwargs.get("json", kwargs)
    assert payload["channel"] == "U_REQUESTER"
    assert payload["text"] == "Access granted"


def test_post_requester_dm_and_post_github_thread_reply_never_send_blocks_attachments_or_view():
    """The mutation-provable pin: a future buttoned GitHub DM (say, adding a
    re-request button to a requester DM) has to delete this test, which is a
    visible act in review. Both calls are text-only `chat.postMessage`
    today -- no `blocks`, `attachments` or `view` key at all."""
    slack = _RecordingSlack()
    gateway = _gateway(slack)

    gateway.post_requester_dm(user_id="U_REQUESTER", text="Access granted")
    gateway.post_github_thread_reply(channel="C1", thread_ts="111.222", text="Denied")

    for _method, kwargs in slack.calls:
        payload = kwargs.get("json", kwargs)
        for forbidden in ("blocks", "attachments", "view"):
            assert forbidden not in payload, f"{forbidden} must never appear in a post_requester_dm/thread_reply call"


# ---------------------------------------------------------------------------
# The buttonless receipt (submit-on-create)
# ---------------------------------------------------------------------------


class _RetryAwareSlack(_RecordingSlack):
    """Notes the ``retry_handlers`` of whichever client object served each
    call. The gateway's no-retry client is a shallow copy that shares
    ``.calls``, so the client identity is only observable at call time."""

    retry_handlers = ["default-retry"]

    def __init__(self, response=None, error=None):
        super().__init__(response)
        self.served_by = []
        self._error = error

    def api_call(self, api_method, **kwargs):
        self.served_by.append(list(self.retry_handlers))
        if self._error is not None:
            raise self._error
        return super().api_call(api_method, **kwargs)


class _FailingRecordStore(_MemoryProtectedStore):
    def __init__(self, error):
        super().__init__()
        self._error = error

    def record(self, channel, ts, intent_id, *, kind):
        raise self._error


def _client_error():
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "PutItem")


def test_the_receipt_posts_once_through_the_no_retry_client():
    slack = _RetryAwareSlack()

    _gateway(slack).post_github_receipt(
        channel="U_REQUESTER", intent=_intent(), context=_context(), status="submitted_auto"
    )

    assert [method for method, _ in slack.calls] == ["chat.postMessage"]
    assert slack.served_by == [[]]
    payload = slack.calls[0][1]["json"]
    assert payload["text"] == slack_rendering.ACK_TEXT["submitted_auto"]
    assert not [b for b in payload["blocks"] if b["type"] == "actions"]
    assert "metadata" not in payload


def test_the_receipt_records_a_confirmation_coordinate():
    gateway = _gateway()

    response = gateway.post_github_receipt(
        channel="U_REQUESTER", intent=_intent(), context=_context(), status="submitted_approval"
    )

    assert gateway._protected.lookup("C1", "111.222") == ("INT-1", "confirmation")
    assert response["recorded"] is True
    assert response["ts"] == "111.222"


def test_a_record_failure_after_the_post_returns_recorded_false_and_logs_error(caplog):
    from botocore.exceptions import BotoCoreError

    for error in (_client_error(), BotoCoreError()):
        caplog.clear()
        gateway = slack_gateway.SlackGateway(slack_client=_RecordingSlack(), protected_store=_FailingRecordStore(error))

        with caplog.at_level("ERROR", logger=slack_gateway.logger.name):
            response = gateway.post_github_receipt(
                channel="U_REQUESTER", intent=_intent("INT-9"), context=_context(), status="submitted_auto"
            )

        assert response["recorded"] is False
        assert response["ts"] == "111.222"
        records = [r for r in caplog.records if "github_jit.submission.receipt_record_failed" in r.getMessage()]
        assert len(records) == 1 and records[0].levelname == "ERROR"
        assert "INT-9" in records[0].getMessage()
        assert "111.222" in records[0].getMessage()
        assert "C1" in records[0].getMessage()


def test_a_non_botocore_record_failure_is_not_swallowed():
    gateway = slack_gateway.SlackGateway(
        slack_client=_RecordingSlack(), protected_store=_FailingRecordStore(ValueError("unknown kind"))
    )

    with pytest.raises(ValueError):
        gateway.post_github_receipt(
            channel="U_REQUESTER", intent=_intent(), context=_context(), status="submitted_auto"
        )


def test_a_post_with_no_ts_raises_receipt_not_posted_and_records_nothing():
    gateway = _gateway(_RecordingSlack({"ok": True}))

    with pytest.raises(slack_gateway.GatewayError, match="receipt_not_posted"):
        gateway.post_github_receipt(
            channel="U_REQUESTER", intent=_intent(), context=_context(), status="submitted_auto"
        )

    assert gateway._protected._rows == {}


def test_a_slack_api_error_from_the_post_propagates():
    from slack_sdk.errors import SlackApiError

    error = SlackApiError("channel_not_found", {"ok": False, "error": "channel_not_found"})
    gateway = _gateway(_RetryAwareSlack(error=error))

    with pytest.raises(SlackApiError) as raised:
        gateway.post_github_receipt(
            channel="U_REQUESTER", intent=_intent(), context=_context(), status="submitted_auto"
        )

    assert raised.value is error
    assert gateway._protected._rows == {}


def test_neutralise_receipt_updates_to_the_fixed_text_through_the_no_retry_client():
    slack = _RetryAwareSlack()

    # NOT a protected coordinate: the unprotected message must still be editable here.
    _gateway(slack).neutralise_receipt(channel="D1", ts="111.222")

    assert slack.served_by == [[]]
    method, kwargs = slack.calls[0]
    assert method == "chat.update"
    text = slack_rendering.GITHUB_RECEIPT_NEUTRALISED_TEXT
    assert text == "Submitted. Status updates will arrive as separate messages."
    assert kwargs["json"] == {
        "channel": "D1",
        "ts": "111.222",
        "text": text,
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}],
    }


def test_neutralise_receipt_is_keyword_only():
    parameters = inspect.signature(slack_gateway.SlackGateway.neutralise_receipt).parameters
    assert parameters["channel"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["ts"].kind is inspect.Parameter.KEYWORD_ONLY


def test_the_gateway_marker_token_is_dropped_before_the_invoke():
    """Bolt's init-time auth.test passes the adapter's own token as an argument.
    Forwarded as-is, the boundary would send the marker as a Bearer token and
    Slack would answer invalid_auth."""
    from src.services.slack_client import GATEWAY_MARKER_TOKEN, GatewayWebClient

    seen = []
    adapter = GatewayWebClient(invoke=lambda method, args: seen.append((method, dict(args))) or {"ok": True})

    adapter.auth_test(token=GATEWAY_MARKER_TOKEN)

    assert seen == [("auth.test", {})]


def test_a_real_token_value_is_passed_through_unchanged():
    """Only the marker is dropped. Any other token is the caller's own choice
    and must reach the boundary exactly as given."""
    from src.services.slack_client import GatewayWebClient

    seen = []
    adapter = GatewayWebClient(invoke=lambda method, args: seen.append((method, dict(args))) or {"ok": True})

    adapter.auth_test(token="unit-test-real-token")

    assert seen == [("auth.test", {"token": "unit-test-real-token"})]


# ---------------------------------------------------------------------------
# lookup_user_by_email (result DMs for web/MCP requesters)
# ---------------------------------------------------------------------------


class _LookupSlack(_RecordingSlack):
    def __init__(self, response=None, error=None):
        super().__init__(response)
        self._error = error

    def api_call(self, api_method, **kwargs):
        if self._error is not None:
            from slack_sdk.errors import SlackApiError

            self.calls.append((api_method, kwargs))
            raise SlackApiError(message=self._error, response={"ok": False, "error": self._error})
        return super().api_call(api_method, **kwargs)


def test_lookup_user_by_email_returns_the_user_id():
    slack = _LookupSlack({"ok": True, "user": {"id": "U9"}})

    assert _gateway(slack).lookup_user_by_email(email="alice@example.test") == "U9"

    assert slack.calls == [("users.lookupByEmail", {"http_verb": "GET", "params": {"email": "alice@example.test"}})]


@pytest.mark.parametrize(
    "response,error",
    [
        (None, "users_not_found"),
        (None, "user_not_found"),
        ({"ok": True, "user": {"id": "U9", "deleted": True}}, None),
        ({"ok": True, "user": {"id": "U9", "is_bot": True}}, None),
        ({"ok": True, "user": {"id": "  "}}, None),
        ({"ok": True}, None),
    ],
)
def test_lookup_user_by_email_is_none_for_not_found_deleted_or_bot(response, error):
    assert _gateway(_LookupSlack(response, error)).lookup_user_by_email(email="alice@example.test") is None


@pytest.mark.parametrize("error", ["ratelimited", "internal_error"])
def test_lookup_user_by_email_raises_on_ratelimit_or_other_slack_errors(error):
    from slack_sdk.errors import SlackApiError

    with pytest.raises(SlackApiError):
        _gateway(_LookupSlack(error=error)).lookup_user_by_email(email="alice@example.test")


def test_the_gateway_and_slack_identity_share_one_terminal_code_set():
    from src.core import slack_identity, slack_lookup_errors

    assert slack_identity._TERMINAL_LOOKUP_ERRORS is slack_lookup_errors.TERMINAL_LOOKUP_ERRORS
    assert slack_lookup_errors.TERMINAL_LOOKUP_ERRORS == {"users_not_found", "user_not_found"}
