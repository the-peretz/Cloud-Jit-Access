"""The cross-Lambda egress forces an explicit private_metadata on views.update.

Pre-grant gate: the GitHub details modal's private_metadata carries a boundary-minted
MAC. The general Lambda reaches Slack only through ``handle_slack_api_call``; Slack's
docs do not say whether an OMITTED private_metadata on views.update is kept or cleared,
so the egress makes it explicit and a relabel of a boundary-issued view destroys the MAC.
"""

import json
import logging
from unittest import mock
from urllib.parse import urlencode

import pytest

import src.app_identity_boundary as boundary
from src.security.modal_metadata import MetadataRejected, derive_metadata_key, verify_metadata
from src.security.slack_ingress import assert_slack_request
from tests.security.test_decision_dispatch import SIGNING_SECRET
from tests.security.test_github_submit_on_create import (  # noqa: F401  (harness is a fixture)
    REQUESTER,
    authority_keys,
    build_document,
    claim_key_for,
    harness,
    refusal_text,
    replay_keys,
)
from tests.security.test_slack_boundary import _slack_event

MARKER = boundary.GENERAL_VIEW_METADATA_MARKER
BODY = {
    "type": "modal",
    "callback_id": "details_submit_modal",
    "title": {"type": "plain_text", "text": "Loading"},
    "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "hello"}}],
}


def _egress(method, args):
    """Run the egress against a mock gateway; returns (result, gateway)."""
    gateway = mock.Mock()
    gateway.call.return_value = {"ok": True}
    with mock.patch.object(boundary, "_get_gateway", return_value=gateway):
        result = boundary.handle_slack_api_call({"action": "slack_api", "method": method, "args": args})
    return result, gateway


def _sent(gateway) -> dict:
    gateway.call.assert_called_once()
    return gateway.call.call_args.args[1]


def test_the_marker_parses_as_json_but_is_never_a_boundary_blob():
    parsed = json.loads(MARKER)
    assert isinstance(parsed, dict) and "mac" not in parsed


@pytest.mark.parametrize("metadata", ["__absent__", "", 123, None, {"mac": "x"}, ["a"]])
def test_a_view_dict_without_a_string_metadata_gets_the_marker(metadata, caplog):
    view = dict(BODY)
    if metadata != "__absent__":
        view["private_metadata"] = metadata

    with caplog.at_level(logging.INFO):
        result, gateway = _egress("views.update", {"view_id": "V1", "view": view})

    assert result == {"ok": True}
    sent = _sent(gateway)
    assert sent["view"] == {**BODY, "private_metadata": MARKER}
    assert sent["view_id"] == "V1"
    assert "github_jit.gateway.views_update_metadata_injected method=views.update" in caplog.messages


def test_the_callers_args_are_not_mutated():
    view = dict(BODY)
    args = {"view_id": "V1", "view": view}
    _egress("views.update", args)
    assert "private_metadata" not in view
    assert args["view"] is view


def test_a_json_string_view_without_metadata_is_injected_and_stays_a_string():
    result, gateway = _egress("views.update", {"view_id": "V1", "view": json.dumps(BODY)})

    wire = _sent(gateway)["view"]
    assert isinstance(wire, str)
    assert json.loads(wire) == {**BODY, "private_metadata": MARKER}


def test_a_json_string_view_with_its_own_metadata_is_forwarded_normalised(caplog):
    original = json.dumps({**BODY, "private_metadata": '{"cloud_provider": "aws"}'}, indent=1)

    with caplog.at_level(logging.INFO):
        _egress_result, gateway = _egress("views.update", {"view_id": "V1", "view": original})

    wire = _sent(gateway)["view"]
    assert isinstance(wire, str)
    assert wire == json.dumps(json.loads(original))
    assert json.loads(wire)["private_metadata"] == '{"cloud_provider": "aws"}'
    assert not [m for m in caplog.messages if "views_update" in m]


_DUP = '"private_metadata": "%s"'
_VIEW_TAIL = '"type": "modal", "callback_id": "details_submit_modal", "blocks": []'


@pytest.mark.parametrize(
    "raw_view",
    [
        # private_metadata twice, both orders
        "{" + (_DUP % "") + ", " + (_DUP % "x") + ", " + _VIEW_TAIL + "}",
        "{" + (_DUP % "x") + ", " + (_DUP % "") + ", " + _VIEW_TAIL + "}",
        # duplicate keys elsewhere in the view
        '{"blocks": [], "blocks": [{"type": "divider"}], "type": "modal", "private_metadata": "x"}',
        # a nested object with a duplicate key
        '{"type": "modal", "private_metadata": "x", "title": {"text": "a", "text": "b"}}',
        # an escaped spelling of the key is still the same key once decoded
        '{"private_metadata": "", "private\\u005fmetadata": "x", ' + _VIEW_TAIL + "}",
        # non-finite constants are not JSON
        '{"type": "modal", "private_metadata": "x", "n": NaN}',
        '{"type": "modal", "private_metadata": "x", "n": Infinity}',
        '{"type": "modal", "private_metadata": "x", "n": -Infinity}',
        # nesting deep enough to exhaust the parser
        "[" * 100000,
    ],
    ids=[
        "dup_metadata_blank_first",
        "dup_metadata_value_first",
        "dup_blocks",
        "dup_nested",
        "dup_escaped_key",
        "nan",
        "infinity",
        "neg_infinity",
        "deep_nesting",
    ],
)
def test_a_json_string_view_a_second_parser_could_read_differently_is_denied(raw_view, caplog):
    with caplog.at_level(logging.WARNING):
        result, gateway = _egress("views.update", {"view_id": "V1", "view": raw_view})

    assert result == {"ok": False, "error": "gateway_denied:malformed_view"}
    gateway.call.assert_not_called()
    assert "github_jit.gateway.views_update_malformed_view" in caplog.messages


@pytest.mark.parametrize("blank", ["   ", "\n\t "])
def test_a_whitespace_only_metadata_is_treated_as_empty(blank):
    _result, gateway = _egress("views.update", {"view_id": "V1", "view": {**BODY, "private_metadata": blank}})

    assert _sent(gateway)["view"]["private_metadata"] == MARKER


def test_the_injection_is_logged_at_info_not_warning(caplog):
    with caplog.at_level(logging.INFO):
        _egress("views.update", {"view_id": "V1", "view": dict(BODY)})

    records = [r for r in caplog.records if "views_update_metadata_injected" in r.getMessage()]
    assert [r.levelno for r in records] == [logging.INFO]


def test_a_callers_own_metadata_passes_through_unchanged(caplog):
    own = '{"cloud_provider": "aws", "account": "123"}'
    view = {**BODY, "private_metadata": own}

    with caplog.at_level(logging.WARNING):
        _egress_result, gateway = _egress("views.update", {"view_id": "V1", "view": view})

    assert _sent(gateway)["view"] == view
    assert _sent(gateway)["view"]["private_metadata"] is own
    assert not [m for m in caplog.messages if "views_update" in m]


@pytest.mark.parametrize(
    "view",
    ["not json", "[1, 2]", '"a string"', "123", "", b"{}", 7, None, ["x"], "__absent__"],
)
def test_an_unparseable_view_is_denied_and_nothing_is_sent(view, caplog):
    args = {"view_id": "V1"}
    if view != "__absent__":
        args["view"] = view

    with caplog.at_level(logging.WARNING):
        result, gateway = _egress("views.update", args)

    assert result == {"ok": False, "error": "gateway_denied:malformed_view"}
    gateway.call.assert_not_called()
    assert "github_jit.gateway.views_update_malformed_view" in caplog.messages


@pytest.mark.parametrize("method", ["views.open", "views.push", "views.publish", "chat.postMessage"])
def test_other_methods_are_untouched(method):
    args = {"trigger_id": "T1", "view": dict(BODY), "channel": "C1"}

    _result, gateway = _egress(method, args)

    gateway.call.assert_called_once_with(method, args)
    assert "private_metadata" not in _sent(gateway)["view"]


def _marker_submit_event(injected: str) -> dict:
    body = urlencode({"payload": json.dumps(build_document(metadata=json.loads(injected)))}).encode()
    return _slack_event(body)


def test_a_forged_relabel_of_a_boundary_view_cannot_carry_a_submittable_blob(harness, caplog):  # noqa: F811
    """END TO END: a submit carrying the injected marker is refused, with no claim and no write.

    The marker has no cloud_provider, so parse_submission refuses it as unreadable before the
    MAC check is even reached (the MAC check's own "missing" verdict is pinned just below).
    """
    _result, gateway = _egress("views.update", {"view_id": "V1", "view": dict(BODY)})
    injected = _sent(gateway)["view"]["private_metadata"]
    event = _marker_submit_event(injected)
    assertion = assert_slack_request(event, signing_secret=SIGNING_SECRET, now=boundary._now())
    authority_before = authority_keys(harness)
    replay_before = replay_keys(harness)

    response = boundary.handle_github_jit_submission(event, assertion)

    assert "could not be read" in refusal_text(response)
    assert harness.replay.read_claim(claim_key_for(actor=REQUESTER)) is None
    assert authority_keys(harness) == authority_before
    assert replay_keys(harness) == replay_before


def test_the_marker_is_refused_by_verify_metadata_as_missing():
    with pytest.raises(MetadataRejected) as rejected:
        verify_metadata(
            json.loads(MARKER),
            key=derive_metadata_key(SIGNING_SECRET),
            actor_id=REQUESTER,
            view_id="V1",
            now_epoch=int(boundary._now().timestamp()),
        )
    assert rejected.value.reason == "missing"


def test_a_marker_submit_is_not_even_classified_as_a_github_submission():
    """Defence in depth: the marker has no cloud_provider, so ingress never routes it to the
    GitHub path; the general handler refuses a submit with no provider."""
    event = _marker_submit_event(MARKER)

    assertion = assert_slack_request(event, signing_secret=SIGNING_SECRET, now=boundary._now())

    assert assertion.is_github_jit is False
