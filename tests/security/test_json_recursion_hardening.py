"""Deeply nested JSON must be handled like invalid JSON, never a Lambda error.

CPython's decoder raises RecursionError (not a ValueError) on deep nesting.
Every Slack-signed parse site and the admin body parser used to catch only
ValueError, so a signed deep payload became a Lambda error and a 5xx page.

Two layers: json.loads is monkeypatched to raise RecursionError for a marker
string (deterministic across interpreters, exercises each new `except`), plus
real 100000-deep bodies (guarded to raise RecursionError on the running interpreter) at the boundary and the admin parser.
"""

import base64
import hashlib
import hmac
import json
import time
from unittest import mock
from urllib.parse import urlencode

import pytest

SIGNING_SECRET = "recursion-test-signing-secret"
DEEP = "DEEP-MARKER"
REAL_LOADS = json.loads

#: Python 3.12 raises ValueError (not RecursionError) at 5000 levels; ~10k+ is needed there.
DEPTH = 100_000


def _really_deep(prefix: str) -> str:
    deep = prefix * DEPTH
    with pytest.raises(RecursionError):
        REAL_LOADS(deep)  # guard: the body must raise RecursionError on THIS interpreter
    return deep


@pytest.fixture
def deep_raises(monkeypatch):
    """json.loads raises RecursionError for any string containing the marker."""

    def fake_loads(s, *args, **kwargs):
        if isinstance(s, str) and DEEP in s:
            raise RecursionError("maximum recursion depth exceeded")
        return REAL_LOADS(s, *args, **kwargs)

    monkeypatch.setattr(json, "loads", fake_loads)


def _event(body: bytes) -> dict:
    timestamp = str(int(time.time()))
    base = b"v0:" + timestamp.encode() + b":" + body
    signature = "v0=" + hmac.new(SIGNING_SECRET.encode(), base, hashlib.sha256).hexdigest()
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": signature,
            "x-slack-request-timestamp": timestamp,
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": body.decode(),
        "isBase64Encoded": False,
    }


def _form(payload: str) -> bytes:
    return urlencode({"payload": payload}).encode()


# ---------------------------------------------------------------- slack_ingress


def test_describe_payload_form_payload_is_malformed_payload(deep_raises):
    from src.security.slack_ingress import IngressRejected, _describe_payload

    with pytest.raises(IngressRejected) as rejected:
        _describe_payload(_form(DEEP))
    assert rejected.value.reason == "malformed_payload"


def test_describe_payload_json_body_is_not_a_json_object(deep_raises):
    from src.security.slack_ingress import IngressRejected, _describe_payload

    with pytest.raises(IngressRejected) as rejected:
        _describe_payload(("{" + DEEP).encode())
    assert rejected.value.reason == "malformed_payload"


def test_github_submission_predicate_is_false_on_deep_private_metadata(deep_raises):
    from src.security.slack_ingress import _is_github_submission

    document = {"type": "view_submission", "view": {"private_metadata": DEEP}}
    assert _is_github_submission(document) is False


@pytest.mark.parametrize("deep", ["[", '{"a":'])
def test_real_depth_is_refused_by_describe_payload_and_predicate(deep):
    deep = _really_deep(deep)
    from src.security.slack_ingress import IngressRejected, _describe_payload, _is_github_submission

    with pytest.raises(IngressRejected):
        _describe_payload(_form(deep))
    if deep.startswith("{"):  # only a `{`-prefixed raw body is JSON-parsed
        with pytest.raises(IngressRejected):
            _describe_payload(deep.encode())
    assert _is_github_submission({"type": "view_submission", "view": {"private_metadata": deep}}) is False


# ------------------------------------------------------------ identity boundary


def test_interactive_payload_is_none(deep_raises):
    import src.app_identity_boundary as boundary

    assert boundary._interactive_payload(_event(_form(DEEP))) is None


def test_view_submission_predicate_is_false(deep_raises):
    import src.app_identity_boundary as boundary

    assert boundary._is_view_submission(_event(_form(DEEP))) is False


def test_submission_document_raises_value_error_not_recursion_error(deep_raises):
    import src.app_identity_boundary as boundary

    with pytest.raises(ValueError, match="nested too deeply"):
        boundary._submission_document(_event(_form(DEEP)))


@pytest.mark.parametrize("deep", ["[", '{"a":'])
def test_signed_deeply_nested_payload_is_a_401_not_an_exception(deep):
    deep = _really_deep(deep)
    import src.app_identity_boundary as boundary

    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_forward") as forward,
    ):
        result = boundary.handle_slack_request(_event(_form(deep)))

    forward.assert_not_called()
    assert result["statusCode"] == 401


def test_signed_deeply_nested_base64_json_object_body_is_a_401():
    import src.app_identity_boundary as boundary

    body = _really_deep('{"a":').encode()
    event = _event(body)
    event["body"] = base64.b64encode(body).decode()
    event["isBase64Encoded"] = True
    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_forward"),
    ):
        assert boundary.handle_slack_request(event)["statusCode"] == 401


# --------------------------------------------------------------- admin authoring


def test_admin_parse_body_refuses_deep_json_as_invalid_request(deep_raises):
    from src.security.admin_authoring import _parse_body
    from src.security.admin_gate import AdminWriteRefused

    with pytest.raises(AdminWriteRefused) as refused:
        _parse_body(DEEP)
    assert refused.value.code == "invalid_request"


@pytest.mark.parametrize("deep", ["[", '{"a":'])
def test_admin_parse_body_real_depth(deep):
    deep = _really_deep(deep)
    from src.security.admin_authoring import _parse_body
    from src.security.admin_gate import AdminWriteRefused

    with pytest.raises(AdminWriteRefused) as refused:
        _parse_body(deep.encode())
    assert refused.value.code == "invalid_request"


def test_signed_view_submission_with_deep_private_metadata_is_refused_cleanly():
    """A github_jit_* action_id short-circuits classification, so parse_submission parses private_metadata."""
    import src.app_identity_boundary as boundary
    import src.security.web_github as web_github

    deep = _really_deep("[")
    payload = {
        "type": "view_submission",
        "user": {"id": "U1"},
        "team": {"id": "T1"},
        "actions": [{"action_id": "github_jit_x"}],
        "view": {"private_metadata": deep, "state": {"values": {}}},
    }
    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_forward") as forward,
        mock.patch.object(web_github, "accepting_requests", return_value=True),
    ):
        result = boundary.handle_slack_request(_event(_form(json.dumps(payload))))

    forward.assert_not_called()
    assert result["statusCode"] in (200, 401)
