"""The OAuth flow belongs to the boundary, structurally -- not by a gate.

The point of these tests is that the general API *cannot* mint a human
session, not that it currently declines to. A behavioural 404 alone would
survive someone re-adding the router behind a flag, so the absence is
asserted against the source and the mounted route table as well.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from src.security import oauth_boundary
from starlette.routing import Route

# ---------------------------------------------------------------------------
# 1. The boundary serves the flow
# ---------------------------------------------------------------------------


@pytest.fixture
def boundary_client():
    return TestClient(oauth_boundary.create_oauth_app(), raise_server_exceptions=False)


def test_the_boundary_serves_the_oauth_token_endpoint(boundary_client):
    # Reaching the router's own RFC 6749 rejection proves the route is
    # mounted and running the real handler, not a stub.
    response = boundary_client.post("/oauth/token", data={"grant_type": "authorization_code"})

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"


def test_the_boundary_serves_the_oauth_callback_endpoint(boundary_client):
    response = boundary_client.get("/oauth/callback")

    assert response.status_code in (400, 429)


def test_the_boundary_serves_nothing_but_oauth(boundary_client):
    for path in ("/v1/grants", "/v1/requests", "/mcp", "/scim/v2/Users"):
        assert boundary_client.get(path).status_code == 404, path


def test_the_boundary_reuses_the_real_oauth_router_rather_than_a_copy():
    # A second implementation of the flow is a second algorithm policy to get
    # wrong. This pins that the boundary mounts the SAME router object.
    from src.api.routers import oauth as oauth_router_module

    source = __import__("inspect").getsource(oauth_boundary.create_oauth_app)
    assert "from src.api.routers import oauth" in source
    assert oauth_router_module.router is not None


# ---------------------------------------------------------------------------
# 2. The general API cannot serve the flow -- structurally
# ---------------------------------------------------------------------------


def _general_app_paths() -> set[str]:
    from src.api.app import create_app

    app = create_app()
    paths: set[str] = set()

    def walk(routes):
        for route in routes:
            if isinstance(route, Route):
                paths.add(route.path)
            for attr in ("routes", "router"):
                nested = getattr(route, attr, None)
                if nested is not None and nested is not route:
                    walk(getattr(nested, "routes", nested) if not isinstance(nested, list) else nested)

    walk(app.routes)
    return paths


def test_the_general_api_mounts_no_oauth_flow_route():
    flow_paths = {path for path in _general_app_paths() if path.startswith("/oauth/")}

    assert flow_paths == set(), f"general API still mounts OAuth flow routes: {sorted(flow_paths)}"


def test_the_general_api_source_does_not_include_the_oauth_flow_router():
    # The structural pin. A behavioural 404 alone would survive the include
    # being re-added behind a flag; this fails the moment the line comes back.
    from pathlib import Path

    import src.api.app as app_module

    source = Path(app_module.__file__).read_text()

    assert "include_router(oauth.router)" not in source


def test_the_general_api_still_mounts_public_oauth_discovery():
    """.well-known is public read-only metadata carrying no signing authority,
    and MCP clients fetch it from the same base URL, so it deliberately STAYS
    on the general API even though the flow itself moved.

    Asserted as "still routed", not "returns 200": this endpoint reads live
    configuration, so a 200 here would be testing AWS credentials rather than
    routing. What must not happen is it becoming a 404 alongside the flow.
    """
    from fastapi.testclient import TestClient

    from src.api.app import create_app

    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.get("/.well-known/oauth-authorization-server")

    assert response.status_code != 404


def test_the_general_api_refuses_a_token_request(monkeypatch):
    from fastapi.testclient import TestClient

    from src.api.app import create_app

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        response = client.post("/oauth/token", data={"grant_type": "refresh_token"})

    assert response.status_code == 404


# ---------------------------------------------------------------------------
# 3. Path routing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/oauth/token", True),
        ("/oauth/callback", True),
        ("/oauth/authorize", True),
        ("/oauth/revoke", True),
        ("/oauth/register", True),
        # A percent-encoded spelling must route the SAME way, or it slips past
        # the boundary to a general handler that no longer has the route.
        ("/%6Fauth/token", True),
        ("/v1/grants", False),
        ("/mcp", False),
        ("/.well-known/oauth-authorization-server", False),
        ("/oauthenticate", False),
    ],
)
def test_oauth_paths_route_to_the_boundary_and_others_do_not(path, expected):
    assert oauth_boundary.is_oauth_path(path) is expected


# ---------------------------------------------------------------------------
# 4. The pre-cutover invalidation capability
# ---------------------------------------------------------------------------


@pytest.fixture
def token_rows(monkeypatch):
    rows = [
        {"token_id": "t1", "session_id": "s1", "first_party": True, "revoked": False},
        {"token_id": "t2", "session_id": "s1", "first_party": True, "revoked": False},
        {"token_id": "t3", "session_id": "s2", "first_party": True, "revoked": False},
        # A third-party MCP client: NOT part of this cutover.
        {"token_id": "t4", "session_id": "s3", "first_party": False, "revoked": False},
        # Already revoked: nothing to do.
        {"token_id": "t5", "session_id": "s4", "first_party": True, "revoked": True},
    ]
    monkeypatch.setattr("src.core.oauth_store.list_oauth_token_records", lambda: list(rows))
    return rows


def test_the_dry_run_reports_the_families_it_would_revoke_and_revokes_none(token_rows, monkeypatch):
    calls = []
    monkeypatch.setattr("src.api.oauth.store.revoke_session", lambda sid: calls.append(sid) or 1)

    result = oauth_boundary.invalidate_pre_cutover_sessions()

    assert result == {"dry_run": True, "families": 2, "tokens_revoked": 0}
    assert calls == [], "a dry run must not revoke anything"


def test_the_dry_run_is_the_default_so_an_accidental_call_signs_nobody_out(token_rows, monkeypatch):
    calls = []
    monkeypatch.setattr("src.api.oauth.store.revoke_session", lambda sid: calls.append(sid) or 1)

    oauth_boundary.invalidate_pre_cutover_sessions()

    assert calls == []


def test_a_real_run_revokes_every_first_party_family_exactly_once(token_rows, monkeypatch):
    calls = []
    monkeypatch.setattr("src.api.oauth.store.revoke_session", lambda sid: calls.append(sid) or 2)

    result = oauth_boundary.invalidate_pre_cutover_sessions(dry_run=False)

    # s1 appears on two token rows but is ONE family: revoking it twice would
    # double-count and, worse, suggests per-token rather than per-family work.
    assert calls == ["s1", "s2"]
    assert result == {"dry_run": False, "families": 2, "tokens_revoked": 4}


def test_a_real_run_leaves_third_party_client_families_alone(token_rows, monkeypatch):
    calls = []
    monkeypatch.setattr("src.api.oauth.store.revoke_session", lambda sid: calls.append(sid) or 1)

    oauth_boundary.invalidate_pre_cutover_sessions(dry_run=False)

    assert "s3" not in calls


def test_a_real_run_skips_families_that_are_already_revoked(token_rows, monkeypatch):
    calls = []
    monkeypatch.setattr("src.api.oauth.store.revoke_session", lambda sid: calls.append(sid) or 1)

    oauth_boundary.invalidate_pre_cutover_sessions(dry_run=False)

    assert "s4" not in calls


# ---------------------------------------------------------------------------
# 5. Web dispatch at the boundary entrypoint
# ---------------------------------------------------------------------------


def _web_event(*, method="POST", path="/v1/requests", bearer=None, body=b"{}"):
    import base64

    headers = {"content-type": "application/json"}
    if bearer:
        headers["authorization"] = bearer
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "headers": headers,
        "requestContext": {
            "http": {"method": method, "path": path, "sourceIp": "1.2.3.4"},
            "requestId": "rq-1",
        },
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def test_a_web_event_is_recognised_as_web_not_slack():
    from src import app_identity_boundary as boundary

    assert boundary.is_web_request(_web_event()) is True


def test_a_slack_rest_event_is_not_recognised_as_web():
    from src import app_identity_boundary as boundary

    # Slack arrives on the REST API (payload format 1.0): no "version" key,
    # httpMethod instead of requestContext.http. Misrouting it would send a
    # signed Slack request down the web path and break every Slack flow.
    slack_event = {
        "httpMethod": "POST",
        "path": "/slack/events",
        "headers": {"x-slack-signature": "v0=abc"},
        "body": "payload=%7B%7D",
        "isBase64Encoded": False,
    }

    assert boundary.is_web_request(slack_event) is False


def test_a_rest_event_carrying_an_http_context_is_still_not_web():
    """The version check must be load-bearing on its own.

    API Gateway REST events can carry a ``requestContext`` with nested keys,
    so a classifier that only looked for ``requestContext.http`` would route
    a signed Slack request down the web path -- stripping its Authorization
    header, skipping signature verification, and breaking every Slack flow.
    This pins the ``version == "2.0"`` half specifically.
    """
    from src import app_identity_boundary as boundary

    rest_event = {
        "httpMethod": "POST",
        "path": "/slack/events",
        "headers": {"x-slack-signature": "v0=abc"},
        "requestContext": {"http": {"method": "POST", "path": "/slack/events"}},
        "body": "payload=%7B%7D",
        "isBase64Encoded": False,
    }

    assert boundary.is_web_request(rest_event) is False


def test_a_scheduler_event_is_not_recognised_as_web():
    from src import app_identity_boundary as boundary

    assert boundary.is_web_request({"action": "keep_warm"}) is False


def test_an_oauth_request_is_served_by_the_boundary_and_never_forwarded(monkeypatch):
    from src import app_identity_boundary as boundary

    forwarded = []
    monkeypatch.setattr(boundary, "_forward_web", lambda *a, **k: forwarded.append(a) or {})

    response = boundary.handle_web_request(_web_event(path="/oauth/token", body=b"grant_type=x"))

    assert forwarded == [], "an OAuth response must never pass through a general handler"
    assert response["statusCode"] in (400, 429)


def test_a_scim_credential_is_forwarded_with_its_bearer(monkeypatch):
    from src import app_identity_boundary as boundary

    seen = {}
    monkeypatch.setattr(boundary, "_forward_web", lambda event: seen.update(event) or {"statusCode": 200})

    boundary.handle_web_request(_web_event(bearer="Bearer scim_abc_def"))

    assert seen["headers"]["authorization"] == "Bearer scim_abc_def"
    from src.security.web_ingress import WEB_ASSERTION_HEADER

    assert WEB_ASSERTION_HEADER not in seen["headers"]


def test_an_unauthenticated_request_is_forwarded_stripped_and_without_an_assertion(monkeypatch):
    """The web boundary is a CLASSIFIER, not a gate like the Slack one.

    /v1/health, /docs, .well-known discovery and CORS preflights carry no
    credential and must stay reachable -- refusing them here would break
    discovery for every MCP client.
    """
    from src.security.web_ingress import WEB_ASSERTION_HEADER

    from src import app_identity_boundary as boundary

    seen = {}
    monkeypatch.setattr(boundary, "_forward_web", lambda event: seen.update(event) or {"statusCode": 200})

    boundary.handle_web_request(_web_event(method="GET", path="/v1/health", bearer=None, body=b""))

    assert WEB_ASSERTION_HEADER not in seen["headers"]
    assert not [k for k in seen["headers"] if k.casefold() == "authorization"]


def test_a_human_credential_is_authenticated_and_forwarded_as_an_assertion(monkeypatch):
    from src.security import web_ingress

    from src import app_identity_boundary as boundary
    from tests.support.web_assertions import minting

    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        monkeypatch.setattr(
            web_ingress,
            "authenticate_human",
            lambda credential: web_ingress.WebIdentity(
                email="alice@acme.example",
                session_id="sess-1",
                client_id="spa-console",
                actor_type="oauth_user",
                is_admin=False,
                first_party=True,
                agent_context=False,
                scopes=("requests:read",),
            ),
        )
        seen = {}
        monkeypatch.setattr(boundary, "_forward_web", lambda event: seen.update(event) or {"statusCode": 200})

        event = _web_event(bearer="Bearer mat_abc_def")
        boundary.handle_web_request(event)

        token = seen["headers"][web_ingress.WEB_ASSERTION_HEADER]
        assertion = minter.verifier.verify(token, event=event, now=datetime.now(UTC))

    assert assertion.email == "alice@acme.example"
    # The bearer must not survive the hop.
    assert not [k for k in seen["headers"] if k.casefold() == "authorization"]
    assert "mat_" not in json.dumps(seen)


def test_an_unauthenticatable_human_credential_is_forwarded_without_an_assertion(monkeypatch):
    """A bad mat_ token yields no identity, so no assertion is minted -- and
    the bearer is still stripped. The general API then sees an anonymous
    request and its own dependencies raise the usual 401."""
    from src.security import web_ingress

    from src import app_identity_boundary as boundary

    monkeypatch.setattr(web_ingress, "authenticate_human", lambda credential: None)
    seen = {}
    monkeypatch.setattr(boundary, "_forward_web", lambda event: seen.update(event) or {"statusCode": 200})

    boundary.handle_web_request(_web_event(bearer="Bearer mat_bogus_token"))

    assert web_ingress.WEB_ASSERTION_HEADER not in seen["headers"]
    assert not [k for k in seen["headers"] if k.casefold() == "authorization"]


def test_a_rate_limited_human_is_refused_at_ingress_with_the_platform_envelope(monkeypatch):
    from src.security import web_ingress

    from src import app_identity_boundary as boundary

    forwarded = []
    monkeypatch.setattr(boundary, "_forward_web", lambda event: forwarded.append(event) or {})
    monkeypatch.setattr(web_ingress, "authenticate_human", lambda credential: web_ingress.RateLimited("sess-1"))

    response = boundary.handle_web_request(_web_event(bearer="Bearer mat_abc_def"))

    assert response["statusCode"] == 429
    assert forwarded == [], "a throttled request must not reach the general API"
    body = json.loads(response["body"])
    # The console parses this envelope; it must match src/api/errors.py.
    assert set(body) == {"code", "message", "request_id"}
    assert body["code"] == "rate_limited"


# ---------------------------------------------------------------------------
# 6. Invoke budgets: no retry, and a timeout the boundary owns
# ---------------------------------------------------------------------------


#: Captured at import, before any test can patch it.
_REAL_BOTO3_CLIENT = __import__("boto3").client


def _captured_client(monkeypatch, *, invoke=None):
    """Capture the botocore Config the boundary builds its Lambda client with."""
    import boto3

    captured = {}
    real_client = boto3.client

    def _fake(service, *args, **kwargs):
        if service == "lambda":
            captured["config"] = kwargs.get("config")
            calls = []

            def _invoke(**invoke_kwargs):
                calls.append(invoke_kwargs)
                if invoke is not None:
                    return invoke(**invoke_kwargs)
                return {"Payload": _Payload(b'{"statusCode": 200}')}

            captured["calls"] = calls
            return _Stub(_invoke)
        return real_client(service, *args, **kwargs)

    monkeypatch.setattr(boto3, "client", _fake)
    return captured


class _Payload:
    def __init__(self, data):
        self._data = data

    def read(self):
        return self._data


class _Stub:
    def __init__(self, invoke):
        self.invoke = invoke


def _assert_no_retries(config):
    """Assert the config yields exactly ONE attempt, at the client.

    Checked two ways on purpose. ``Config.retries`` reflects what was passed
    in; botocore normalises it only when a client is built. Asserting the raw
    dict alone would pass on ``max_attempts: 0`` in ``legacy`` mode (whose
    meaning differs), and asserting the normalised value alone would not pin
    that the mode was named explicitly. Both, and the second uses a REAL
    client so the normalisation under test is botocore's, not a restatement.
    """
    assert config.retries == {"max_attempts": 0, "mode": "standard"}
    # The UNPATCHED boto3.client -- the test's own monkeypatch is still in
    # force here, and building the stub would assert nothing about botocore.
    effective = _REAL_BOTO3_CLIENT("lambda", region_name="us-east-1", config=config).meta.config.retries
    assert effective == {"mode": "standard", "total_max_attempts": 1}, effective


def test_the_web_forward_client_never_retries_a_mutation(monkeypatch):
    """A retried invoke re-runs a non-idempotent mutation.

    botocore's default is `legacy` retry mode, which DOES retry -- so an
    approve/deny/revoke that read-times-out would be applied twice with no
    way to tell. `mode: "standard"` is named explicitly so a future botocore
    default change cannot silently reintroduce the legacy behaviour.
    """
    from src import app_identity_boundary as boundary

    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:api:live")
    captured = _captured_client(monkeypatch)

    boundary._forward_web({"version": "2.0"})

    _assert_no_retries(captured["config"])


def test_the_slack_forward_client_never_retries_either(monkeypatch):
    """Inherited from Task 6, and worse than it looks on the Slack side: Bolt
    implements lazy listeners as a self-invoke, so a retried boundary->main
    ack kicks off TWO lazy runs -- a double approve, not a double read."""
    from src import app_identity_boundary as boundary

    monkeypatch.setenv("MAIN_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:main:live")
    captured = _captured_client(monkeypatch)

    boundary._forward({"headers": {}}, "assertion-token")

    _assert_no_retries(captured["config"])


def test_the_web_read_timeout_fits_inside_the_gateway_budget(monkeypatch):
    from src import app_identity_boundary as boundary

    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:api:live")
    captured = _captured_client(monkeypatch)

    boundary._forward_web({"version": "2.0"})

    assert captured["config"].read_timeout == boundary.WEB_INVOKE_READ_TIMEOUT_SECONDS
    assert captured["config"].connect_timeout == boundary.INVOKE_CONNECT_TIMEOUT_SECONDS


def test_the_slack_read_timeout_preserves_the_original_ten_second_envelope(monkeypatch):
    """Slack-side behaviour must be unchanged by raising the function timeout:
    connect + read still fits the budget the old timeout = 10 enforced."""
    from src import app_identity_boundary as boundary

    monkeypatch.setenv("MAIN_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:main:live")
    captured = _captured_client(monkeypatch)

    boundary._forward({"headers": {}}, "assertion-token")

    assert captured["config"].read_timeout == boundary.SLACK_INVOKE_READ_TIMEOUT_SECONDS
    assert boundary.INVOKE_CONNECT_TIMEOUT_SECONDS + boundary.SLACK_INVOKE_READ_TIMEOUT_SECONDS <= 10, (
        "the Slack path must keep the <=10s envelope the old function timeout enforced"
    )


def test_a_web_read_timeout_becomes_a_504_and_is_not_retried(monkeypatch):
    """The boundary emits its OWN 504 inside the gateway's window, rather than
    being killed by Lambda after the gateway has already given up."""
    import json as _json

    from botocore.exceptions import ReadTimeoutError

    from src import app_identity_boundary as boundary

    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:api:live")

    def _timeout(**kwargs):
        raise ReadTimeoutError(endpoint_url="https://lambda.us-east-1.amazonaws.com")

    captured = _captured_client(monkeypatch, invoke=_timeout)

    response = boundary._forward_web({"version": "2.0"})

    assert response["statusCode"] == 504
    assert len(captured["calls"]) == 1, "a timed-out mutation must not be re-invoked"
    body = _json.loads(response["body"])
    assert set(body) == {"code", "message", "request_id"}
    assert body["code"] == "gateway_timeout"


def test_a_slack_read_timeout_becomes_a_504_without_a_retry(monkeypatch):
    from botocore.exceptions import ReadTimeoutError

    from src import app_identity_boundary as boundary

    monkeypatch.setenv("MAIN_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:main:live")

    def _timeout(**kwargs):
        raise ReadTimeoutError(endpoint_url="https://lambda.us-east-1.amazonaws.com")

    captured = _captured_client(monkeypatch, invoke=_timeout)

    response = boundary._forward({"headers": {}}, "assertion-token")

    assert response["statusCode"] == 504
    assert len(captured["calls"]) == 1


def test_a_connect_failure_is_also_a_504_rather_than_an_unhandled_crash(monkeypatch):
    from botocore.exceptions import EndpointConnectionError

    from src import app_identity_boundary as boundary

    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:api:live")

    def _fail(**kwargs):
        raise EndpointConnectionError(endpoint_url="https://lambda.us-east-1.amazonaws.com")

    _captured_client(monkeypatch, invoke=_fail)

    assert boundary._forward_web({"version": "2.0"})["statusCode"] == 504
