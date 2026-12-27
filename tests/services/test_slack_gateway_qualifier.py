"""The Slack gateway invoke names the boundary's `live` alias.

WHY THIS FILE EXISTS. `_invoke_via_lambda` called `client.invoke` with no
Qualifier, so every Slack API call main, api and revoke made landed on
$LATEST -- the newest published version, never canaried, and NOT the version
the `live` alias serves. A rollback moved the alias and left this path still
calling the bad code. Spec 4.5's "every invoker names an alias" bullet, and
the same hole ruling P3-R20 closed on the revoke worker.

The assertions pin the Qualifier's VALUE, not merely its presence: a kwarg
silently set to "$LATEST" is the bug wearing the fix's clothes.
"""

from __future__ import annotations

import json
from unittest.mock import Mock

import pytest

from src.services import slack_client


@pytest.fixture
def invoke_recorder(monkeypatch):
    """A boto3 lambda client whose invoke records its kwargs."""
    client = Mock()
    client.invoke.return_value = {"Payload": Mock(read=lambda: json.dumps({"ok": True}).encode())}

    boto3_module = Mock()
    boto3_module.client.return_value = client
    monkeypatch.setitem(__import__("sys").modules, "boto3", boto3_module)
    return client


def test_the_gateway_invoke_names_the_live_alias(invoke_recorder):
    invoke = slack_client._invoke_via_lambda("cloud-access-bot-slack-boundary")

    invoke("chat.postMessage", {"channel": "C1", "text": "hi"})

    kwargs = invoke_recorder.invoke.call_args.kwargs
    assert kwargs["Qualifier"] == "live", (
        "the Slack gateway invoke must name the boundary's live alias; without it "
        "it reaches $LATEST, which no rollback ever moves"
    )


def test_the_qualifier_comes_from_the_module_constant(invoke_recorder):
    """Pinned to the constant rather than a second literal, so the constant is
    the single place the value lives (ruling P3-R20's shape)."""
    assert slack_client.SLACK_GATEWAY_INVOKE_QUALIFIER == "live"

    invoke = slack_client._invoke_via_lambda("cloud-access-bot-slack-boundary")
    invoke("auth.test", {})

    assert invoke_recorder.invoke.call_args.kwargs["Qualifier"] == slack_client.SLACK_GATEWAY_INVOKE_QUALIFIER


def test_the_function_name_stays_bare_so_the_qualifier_is_not_doubled(invoke_recorder):
    """The env var carries the BARE function name (lambda.tf, api_v1.tf). A
    value that already ended in ":live" plus a Qualifier would be rejected by
    Lambda as a double qualification."""
    invoke = slack_client._invoke_via_lambda("cloud-access-bot-slack-boundary")

    invoke("chat.postMessage", {"channel": "C1"})

    kwargs = invoke_recorder.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "cloud-access-bot-slack-boundary"
    assert ":" not in kwargs["FunctionName"]


def test_the_payload_is_unchanged_by_the_qualification(invoke_recorder):
    """The gateway protocol is not part of this change -- a regression here
    would break every Slack call while the Qualifier assertion still passed."""
    invoke = slack_client._invoke_via_lambda("cloud-access-bot-slack-boundary")

    invoke("chat.postMessage", {"channel": "C1", "text": "hi"})

    payload = json.loads(invoke_recorder.invoke.call_args.kwargs["Payload"])
    assert payload == {"action": "slack_api", "method": "chat.postMessage", "args": {"channel": "C1", "text": "hi"}}
