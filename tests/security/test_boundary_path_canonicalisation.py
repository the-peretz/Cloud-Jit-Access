"""The boundary canonicalises the request path before any route matching.

A percent-encoded spelling (``/v1/api%2Dkeys``) used to miss the boundary's
raw-path matchers and reach the api, which decodes it (Mangum) and served it
without the boundary's checks.
"""

from __future__ import annotations

import base64
import json

import pytest
from src.security import web_ingress

from src import app_identity_boundary as boundary
from src.security import api_key_authority
from tests.github_jit.test_admin_workflow_write_boundary import protected as _sibling_protected
from tests.support.web_assertions import minting


@pytest.fixture(name="protected")
def _protected(monkeypatch):
    generator = _sibling_protected.__wrapped__(monkeypatch)
    store = next(generator)
    try:
        yield store
    finally:
        next(generator, None)


@pytest.fixture
def drive(monkeypatch, protected):
    forwarded: list[dict] = []
    handled: list[dict] = []
    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        monkeypatch.setattr(boundary, "_forward_web", lambda event: forwarded.append(event) or {"statusCode": 200})
        monkeypatch.setattr(web_ingress, "_policy_authority", lambda: protected)
        monkeypatch.setattr(
            api_key_authority, "handle", lambda event, identity: handled.append(event) or {"statusCode": 201}
        )

        def call(path, *, method="POST", authenticated=True):
            monkeypatch.setattr(
                web_ingress,
                "authenticate_human",
                lambda credential: minter.identity(email="admin@example.com", is_admin=True),
            )
            event = {
                "version": "2.0",
                "rawPath": path,
                "rawQueryString": "",
                "headers": {"authorization": "Bearer mat_abc_def"} if authenticated else {},
                "requestContext": {"http": {"method": method, "path": path, "sourceIp": "1.2.3.4"}},
                "body": base64.b64encode(b"{}").decode(),
                "isBase64Encoded": True,
            }
            return boundary.handle_web_request(event)

        yield call, forwarded, handled


def test_encoded_api_keys_path_is_handled_by_the_boundary_never_forwarded(drive):
    call, forwarded, handled = drive
    assert call("/v1/api%2Dkeys")["statusCode"] == 201
    assert forwarded == []
    assert handled[0]["rawPath"] == "/v1/api-keys"
    assert handled[0]["requestContext"]["http"]["path"] == "/v1/api-keys"


@pytest.mark.parametrize(
    "path",
    [
        "/v1/api%252Dkeys",  # double encoding
        "/v1/api-keys%2Fx",  # encoded slash
        "/v1/api-keys%2fx",
        "/v1/api-keys%5Cx",  # encoded backslash
        "/v1/a/%2E%2E/api-keys",  # dot-dot segment
        "/v1/%2e/api-keys",  # dot segment
        "/v1/x/../api-keys",
        "/v1/api-keys%FF",  # invalid UTF-8
        "/v1/api-keys%",  # stray percent
        "/v1/api-keys%0A",  # control characters
        "/v1/api-keys%0D",
        "/v1/api-keys%09",
        "/v1/api-keys%00",
        "/v1/api-keys%7F",
        "/v1/api-keys\n",  # raw newline
    ],
)
def test_ambiguous_paths_are_refused_with_400_and_nothing_is_forwarded(drive, path):
    call, forwarded, handled = drive
    response = call(path)
    assert response["statusCode"] == 400
    assert json.loads(response["body"])["code"] == "invalid_path"
    assert forwarded == [] and handled == []


def test_legitimate_encoded_parameter_still_routes_and_is_forwarded_canonical(drive):
    call, forwarded, _ = drive
    assert call("/v1/requests/it%40em/approve")["statusCode"] == 200
    assert forwarded[0]["rawPath"] == "/v1/requests/it@em/approve"
    assert forwarded[0]["requestContext"]["http"]["path"] == "/v1/requests/it@em/approve"


def test_an_anonymous_encoded_path_is_forwarded_canonical(drive):
    call, forwarded, _ = drive
    call("/v1/he%61lth", method="GET", authenticated=False)
    assert forwarded[0]["rawPath"] == "/v1/health"


def test_an_encoded_github_path_hits_the_github_gate_not_the_forward(drive):
    call, forwarded, _ = drive
    response = call("/v1/gith%75b/access", method="GET", authenticated=False)
    assert response["statusCode"] == 401
    assert forwarded == []


def test_a_plain_path_is_untouched(drive):
    call, forwarded, handled = drive
    assert call("/v1/api-keys")["statusCode"] == 201 and handled and forwarded == []
