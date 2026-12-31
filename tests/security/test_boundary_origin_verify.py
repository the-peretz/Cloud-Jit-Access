"""The web ingress applies the CloudFront origin check to every route it serves."""

import json
from unittest.mock import patch

import pytest
from src import app_identity_boundary as boundary

SECRET = "edge-secret"

ROUTES = [
    ("POST", "/oauth/token"),
    ("GET", "/oauth/authorize"),
    ("GET", "/scim/v2/Users"),
    ("GET", "/v1/console-roles"),
    ("OPTIONS", "/v1/console-roles"),
    ("GET", "/v1/identity"),
    ("OPTIONS", "/v1/identity"),
    ("GET", "/v1/github/identity"),
    ("GET", "/v1/api-keys"),
    ("PUT", "/v1/rules"),
    ("POST", "/mcp"),
    ("GET", "/v1/requests"),
    ("GET", "/v1/health"),
]


def _event(method, path, headers=None):
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "headers": dict(headers or {}),
        "requestContext": {"http": {"method": method, "path": path, "sourceIp": "192.0.2.1"}},
    }


@pytest.fixture
def served():
    """Replace everything behind the check, recording what was reached."""
    reached = []

    def record(*_args, **_kwargs):
        reached.append(True)
        return {"statusCode": 200}

    with (
        patch.object(boundary, "_forward_web", side_effect=record),
        patch.object(boundary, "_get_oauth_handler", return_value=record),
        patch.object(boundary, "_get_scim_handler", return_value=record),
    ):
        yield reached


@pytest.fixture
def enforce(monkeypatch):
    monkeypatch.setenv("ORIGIN_VERIFY_MODE", "enforce")
    monkeypatch.setenv("ORIGIN_VERIFY_SECRET", SECRET)


@pytest.mark.parametrize("headers", [{}, {"x-origin-verify": "wrong"}], ids=["absent", "wrong"])
@pytest.mark.parametrize("method,path", ROUTES)
def test_enforce_refuses_a_request_without_the_header_on_every_route(enforce, served, method, path, headers):
    response = boundary.handle_web_request(_event(method, path, headers))
    assert response["statusCode"] == 403
    assert json.loads(response["body"])["code"] == "origin_verification_failed"
    assert not served


@pytest.mark.parametrize("name", ["x-origin-verify", "X-Origin-Verify"])
@pytest.mark.parametrize("method,path", [("POST", "/oauth/token"), ("GET", "/scim/v2/Users"), ("GET", "/v1/requests")])
def test_enforce_passes_a_request_carrying_the_header(enforce, served, method, path, name):
    assert boundary.handle_web_request(_event(method, path, {name: SECRET}))["statusCode"] == 200
    assert served


@pytest.mark.parametrize("mode", [None, "off", "log", "nonsense"])
def test_other_modes_do_not_refuse(monkeypatch, served, mode):
    monkeypatch.setenv("ORIGIN_VERIFY_SECRET", SECRET)
    if mode is None:
        monkeypatch.delenv("ORIGIN_VERIFY_MODE", raising=False)
    else:
        monkeypatch.setenv("ORIGIN_VERIFY_MODE", mode)
    assert boundary.handle_web_request(_event("POST", "/oauth/token"))["statusCode"] == 200
    assert served


def test_enforce_without_a_secret_fails_open(monkeypatch, served):
    monkeypatch.setenv("ORIGIN_VERIFY_MODE", "enforce")
    monkeypatch.delenv("ORIGIN_VERIFY_SECRET", raising=False)
    assert boundary.handle_web_request(_event("POST", "/oauth/token"))["statusCode"] == 200
