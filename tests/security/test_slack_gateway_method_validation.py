"""The gateway validates the Slack method NAME before it does anything else.

``slack_sdk`` builds the request URL with ``urljoin(base_url, method.lstrip("/"))``,
so a method that is not a plain dotted identifier is not a method at all:

* ``https://evil.example/x`` makes the SDK send the request -- with
  ``Authorization: Bearer <bot token>`` -- to the attacker's host.
* ``./chat.update``, ``chat.update?x=1`` and ``chat.update#x`` resolve to
  ``chat.update`` at Slack but are not the exact string the gateway's rules
  match, so they dodge ``protected_message_edit`` and
  ``protected_action_impersonation``.

The adversary is a compromised general Lambda that may invoke the boundary's
``slack_api`` action with any ``method`` string.
"""

from __future__ import annotations

import json
from unittest import mock

import pytest
from src.security import slack_gateway
from tests.security.test_slack_gateway import _gateway, _RecordingSlack

_RULE_METHODS = ["views.update", "chat.update", "views.open"]

_APPROVE_BLOCKS = [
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


def _variants(method: str) -> list:
    return [
        f"./{method}",
        f"{method}?x=1",
        f"{method}#x",
        f"{method}%20",
        f"{method} ",
        f"{method}\n",
        f" {method}",
        f"{method}/",
        f"/{method}",
        method.upper(),
        method.capitalize(),
    ]


_FOREIGN = [
    "//evil.example/x",
    "https://evil.example/x",
    "HTTPS://evil.example/x",
    "http://evil.example/x",
    "evil.example/x",
    "",
    None,
    123,
    b"chat.update",
    ["chat.update"],
    "chat",
    ".chat.update",
    "chat.update.",
    "chat..update",
    "chat.updäte",
    "chat.update​",
    "chat.update\x00",
    "chat:update",
    "chat.1update",
    "x" * 5000,
]

_MALICIOUS = [pytest.param(m, id=repr(m)[:40]) for method in _RULE_METHODS for m in _variants(method)] + [
    pytest.param(m, id=repr(m)[:40]) for m in _FOREIGN
]


@pytest.mark.parametrize("method", _MALICIOUS)
def test_a_malformed_method_is_denied_and_never_reaches_the_transport(method):
    slack = _RecordingSlack()

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        _gateway(slack).call(method, {"channel": "C1", "text": "hi", "blocks": _APPROVE_BLOCKS})

    assert excinfo.value.reason == "malformed_method"
    assert slack.calls == []


@pytest.mark.parametrize("method", _MALICIOUS)
def test_a_malformed_method_surfaces_through_the_adapter_entry_point_as_the_standard_denial(method):
    slack = _RecordingSlack()

    result = slack_gateway.gateway_response(_gateway(slack), method, {"channel": "C1"})

    assert result == {"ok": False, "error": "gateway_denied:malformed_method"}
    assert slack.calls == []


def test_the_denial_log_never_carries_the_raw_method(caplog):
    hostile = "https://evil.example/" + "A" * 500 + "\n\x1b[31mSECRET"

    with caplog.at_level("WARNING"):
        slack_gateway.gateway_response(_gateway(_RecordingSlack()), hostile, {})

    text = caplog.text
    assert "malformed_method" in text
    assert "SECRET" not in text
    assert "\n\x1b" not in text
    assert "A" * 100 not in text
    assert "len=" in text


def _legitimate_methods() -> set[str]:
    """Assembled from the repo's own constants plus the methods grep'd out of
    ``src/`` (SDK wrapper calls and literal ``_invoke``/``call`` sites), so a
    legitimate method the validator rejects breaks this test."""
    from_gateway = (
        set(slack_gateway._MESSAGE_MUTATIONS)
        | set(slack_gateway._INTERACTIVE_SURFACES)
        | set(slack_gateway.SlackGateway._JSON_BODY_METHODS)
    )
    used_in_src = {
        "auth.test",
        "bots.info",
        "chat.delete",
        "chat.postEphemeral",
        "chat.postMessage",
        "chat.scheduleMessage",
        "chat.update",
        "conversations.history",
        "users.info",
        "users.list",
        "users.lookupByEmail",
        "views.open",
        "views.publish",
        "views.push",
        "views.update",
    }
    # Slack methods Bolt or future handlers may legitimately reach, including
    # digit-bearing and deeper-nested segments.
    shapes = {
        "oauth.v2.access",
        "admin.users.session.list",
        "files.getUploadURLExternal",
        "conversations.open",
        "apps.event.authorizations.list",
        "users.profile.get",
        "team.info",
        "reactions.add",
    }
    return from_gateway | used_in_src | shapes


@pytest.mark.parametrize("method", sorted(_legitimate_methods()))
def test_every_legitimate_method_passes_the_validator_unchanged(method):
    assert slack_gateway.SLACK_METHOD_PATTERN.fullmatch(method) is not None


@pytest.mark.parametrize("method", ["users.info", "conversations.history", "oauth.v2.access"])
def test_a_legitimate_method_is_forwarded_to_the_transport_verbatim(method):
    slack = _RecordingSlack()

    _gateway(slack).call(method, {"user": "U1"})

    assert [name for name, _ in slack.calls] == [method]


def test_the_cross_lambda_egress_denies_a_url_shaped_method_and_never_reaches_the_transport():
    import src.app_identity_boundary as boundary

    slack = _RecordingSlack()
    gateway = _gateway(slack)
    with mock.patch.object(boundary, "_get_gateway", return_value=gateway):
        result = boundary.lambda_handler(
            {"action": "slack_api", "method": "https://evil.example/x", "args": {"channel": "C1", "text": "t"}},
            mock.Mock(),
        )

    assert result == {"ok": False, "error": "gateway_denied:malformed_method"}
    assert slack.calls == []


@pytest.mark.parametrize("method", ["./chat.update", "chat.update?x=1", "chat.update#x", "HTTPS://evil.example/x"])
def test_the_cross_lambda_egress_denies_variant_methods(method):
    import src.app_identity_boundary as boundary

    slack = _RecordingSlack()
    gateway = _gateway(slack, protected={("C1", "111.222")})
    with mock.patch.object(boundary, "_get_gateway", return_value=gateway):
        result = boundary.handle_slack_api_call(
            {"action": "slack_api", "method": method, "args": {"channel": "C1", "ts": "111.222", "text": "x"}}
        )

    assert result == {"ok": False, "error": "gateway_denied:malformed_method"}
    assert slack.calls == []


def test_an_exact_chat_update_on_a_protected_message_is_still_denied_as_a_protected_edit():
    slack = _RecordingSlack()
    gateway = _gateway(slack, protected={("C1", "111.222")})

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        gateway.call("chat.update", {"channel": "C1", "ts": "111.222", "text": "grant Admin on repo-b"})

    assert excinfo.value.reason == "protected_message_edit"
    assert slack.calls == []


def test_an_exact_views_open_carrying_an_authority_button_is_still_denied_as_impersonation():
    slack = _RecordingSlack()

    with pytest.raises(slack_gateway.GatewayDenied) as excinfo:
        _gateway(slack).call("views.open", {"trigger_id": "T1", "view": {"type": "modal", "blocks": _APPROVE_BLOCKS}})

    assert excinfo.value.reason == "protected_action_impersonation"
    assert slack.calls == []
