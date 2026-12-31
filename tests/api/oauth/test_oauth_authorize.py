from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from src.security.oauth_boundary import create_oauth_app as create_app

CLIENT_ID = "mcpc_" + "a" * 32
REDIRECT = "https://claude.ai/api/mcp/auth_callback"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"  # 43 chars, base64url
BASE = "https://api.test/Prod"

BROKER = {
    "issuer": "https://oauth.id.jumpcloud.com/",
    "client_id": "broker-client-id",
    "client_secret": "broker-secret",
    "jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
    "authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
    "token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("src.api.routers.oauth.get_broker_public_config", lambda: dict(BROKER))
    monkeypatch.setattr("src.api.routers.oauth.get_api_base_url", lambda: BASE)
    # config.canonical_resource_uri() / resource_indicator_is_acceptable() call
    # config's OWN get_api_base_url binding, not the router's from-import --
    # patching only the router's name leaves this one hitting real DynamoDB.
    monkeypatch.setattr("src.api.oauth.config.get_api_base_url", lambda: BASE)
    with TestClient(create_app()) as test_client:
        yield test_client


@pytest.fixture
def registered_client():
    with patch("src.api.routers.oauth.get_client") as mock:
        mock.return_value = {
            "client_id": CLIENT_ID,
            "redirect_uris": [REDIRECT],
            "client_name": "Claude",
        }
        yield mock


@pytest.fixture
def console_client():
    """A first-party client goes straight to the provider; registered clients
    see a confirmation page first (test_oauth_consent.py)."""
    with patch("src.api.routers.oauth.get_client") as mock:
        mock.return_value = {"client_id": CLIENT_ID, "redirect_uris": [REDIRECT], "first_party": True}
        yield mock


@pytest.fixture
def flows():
    with patch("src.api.routers.oauth.create_flow") as mock:
        mock.side_effect = lambda **kwargs: {"flow_id": "flow-123", **kwargs}
        yield mock


@pytest.fixture(autouse=True)
def touched():
    with patch("src.api.routers.oauth.touch_client", return_value=True) as mock:
        yield mock


@pytest.fixture(autouse=True)
def unlimited():
    """Task 4 added a per-IP rate limit ahead of every other check in
    authorize(). These tests are about the checks AFTER that gate, so the
    limiter itself is stubbed open here -- its own behavior is covered in
    tests/api/oauth/test_oauth_rate_limit.py."""
    with patch("src.api.routers.oauth.consume_oauth_token", return_value=True) as mock:
        yield mock


def _params(**overrides):
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "client-state-abc",
    }
    params.update(overrides)
    return {k: v for k, v in params.items() if v is not None}


class TestAuthorizeRedirect:
    def test_redirects_to_jumpcloud(self, client, console_client, flows):
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        assert response.status_code == 302, response.text
        location = response.headers["location"]
        assert location.startswith(BROKER["authorization_endpoint"])

    def test_uses_the_broker_client_and_our_callback(self, client, console_client, flows):
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert query["client_id"] == [BROKER["client_id"]]
        assert query["redirect_uri"] == [f"{BASE}/oauth/callback"]
        assert query["response_type"] == ["code"]

    def test_requests_openid_email_profile(self, client, console_client, flows):
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert set(query["scope"][0].split()) == {"openid", "email", "profile"}

    def test_state_and_nonce_are_server_generated_and_bound_to_the_flow(self, client, console_client, flows):
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        stored = flows.call_args.kwargs
        assert query["state"] == [stored["jumpcloud_state"]]
        assert query["nonce"] == [stored["jumpcloud_nonce"]]

    def test_our_state_is_not_the_clients_state(self, client, console_client, flows):
        """Forwarding the client's own state to JumpCloud would let a client
        choose the value we later trust to identify the flow."""
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert query["state"] != ["client-state-abc"]
        assert flows.call_args.kwargs["client_state"] == "client-state-abc"

    def test_the_flow_records_the_client_leg(self, client, console_client, flows):
        client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        stored = flows.call_args.kwargs
        assert stored["client_id"] == CLIENT_ID
        assert stored["redirect_uri"] == REDIRECT
        assert stored["code_challenge"] == CHALLENGE

    def test_a_first_party_client_row_is_not_given_a_ttl(self, client, console_client, flows, touched):
        client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        touched.assert_not_called()

    def test_authorize_never_fetches_the_ssm_secret(self, client, console_client, flows, monkeypatch):
        """_get_ssm_secret is uncached, so calling it here would be a paid SSM
        round trip on every single login -- for a value this path never uses."""

        def explode(*args, **kwargs):
            raise AssertionError("authorize must not read the broker secret")

        monkeypatch.setattr("src.api.oauth.config._get_ssm_secret", explode)
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        assert response.status_code == 302, response.text

    def test_no_verifier_or_secret_reaches_jumpcloud(self, client, console_client, flows):
        """Our PKCE pair is with the MCP client. The JumpCloud leg is a separate
        exchange with its own confidential-client secret, sent server-side in
        the token POST -- never on a URL the browser follows."""
        response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        location = response.headers["location"]
        assert CHALLENGE not in location
        assert BROKER["client_secret"] not in location

    def test_the_flow_id_is_the_jumpcloud_state_so_callback_is_one_getitem(self, client, console_client, flows):
        """The flows table has no GSI (spec section 4), and /oauth/callback is
        handed only `state`. Making state BE the flow_id keeps the callback a
        single keyed read instead of a scan. Safe: it is 32 bytes of secrets
        entropy, unguessable, and used for nothing else."""
        client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        stored = flows.call_args.kwargs
        assert stored["flow_id"] == stored["jumpcloud_state"]

    def test_neither_jumpcloud_state_nor_its_prefix_reaches_the_log(self, client, console_client, flows, caplog):
        """flow_id IS jumpcloud_state (see test above) -- the live anti-CSRF
        value. Logging it in full while the flow is unconsumed would hand a
        log reader exactly what they need to pair with their own JumpCloud
        `code` at /oauth/callback."""
        with caplog.at_level("INFO"):
            response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        full_state = query["state"][0]
        assert full_state not in caplog.text
        assert full_state[:8] not in caplog.text
        assert "oauth authorize -> jumpcloud" in caplog.text


class TestAuthorizeResourceIndicator:
    """RFC 8707, required by the MCP authorization spec (2025-11-25): a client
    MUST send `resource` on the authorization request, and a server MUST
    reject one naming a resource it does not serve. Absent is tolerated for
    clients that predate the parameter."""

    def test_the_canonical_resource_is_accepted(self, client, console_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(resource=f"{BASE}/mcp"),
            follow_redirects=False,
        )
        assert response.status_code == 302, response.text

    def test_a_trailing_slash_is_the_same_resource(self, client, console_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(resource=f"{BASE}/mcp/"),
            follow_redirects=False,
        )
        assert response.status_code == 302, response.text

    def test_the_accepted_indicator_is_stored_on_the_flow(self, client, console_client, flows):
        """Task 7 re-checks the token request's `resource` against this, so it
        has to be on the row."""
        client.get("/oauth/authorize", params=_params(resource=f"{BASE}/mcp"), follow_redirects=False)
        assert flows.call_args.kwargs["resource"] == f"{BASE}/mcp"

    def test_an_omitted_indicator_stores_the_canonical_uri(self, client, console_client, flows):
        """An older client that sends nothing still gets a token bound to THIS
        resource -- the absence is tolerated, not propagated as 'any'."""
        client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        assert flows.call_args.kwargs["resource"] == f"{BASE}/mcp"

    def test_a_foreign_resource_is_rejected_with_invalid_target(self, client, console_client, flows):
        """THE anti-token-redirection control. RFC 8707 section 2 names
        `invalid_target` as the error for an unacceptable resource."""
        response = client.get(
            "/oauth/authorize",
            params=_params(resource="https://evil.test/mcp"),
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"
        flows.assert_not_called()

    def test_a_rejected_resource_does_not_redirect_anywhere(self, client, console_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(resource="https://evil.test/mcp"),
            follow_redirects=False,
        )
        assert "location" not in response.headers

    def test_our_own_base_url_without_the_mcp_path_is_still_rejected(self, client, console_client, flows):
        """Same host, different resource. Exact-match, not prefix-match."""
        response = client.get("/oauth/authorize", params=_params(resource=BASE), follow_redirects=False)
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"
        flows.assert_not_called()


class TestAuthorizeRejections:
    """Every rejection here answers our OWN error document rather than
    redirecting: per RFC 6749 4.1.2.1, an error may only be redirected once the
    client and redirect_uri are VERIFIED. Redirecting an unvalidated
    redirect_uri is the open-redirect bug this endpoint exists to prevent.
    """

    def test_unknown_client_is_400_and_does_not_redirect(self, client, flows):
        with patch("src.api.routers.oauth.get_client", return_value=None):
            response = client.get("/oauth/authorize", params=_params(), follow_redirects=False)
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_client"
        flows.assert_not_called()

    def test_unregistered_redirect_uri_is_400_and_does_not_redirect(self, client, registered_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(redirect_uri="https://evil.test/cb"),
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"
        assert "location" not in response.headers
        flows.assert_not_called()

    def test_a_mutated_registered_redirect_uri_is_rejected(self, client, registered_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(redirect_uri=REDIRECT + "/extra"),
            follow_redirects=False,
        )
        assert response.status_code == 400
        flows.assert_not_called()

    def test_pkce_method_plain_is_rejected(self, client, registered_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(code_challenge_method="plain"),
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"
        flows.assert_not_called()

    def test_absent_pkce_challenge_is_rejected(self, client, registered_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(code_challenge=None, code_challenge_method=None),
            follow_redirects=False,
        )
        assert response.status_code == 400
        flows.assert_not_called()

    def test_absent_pkce_method_is_rejected(self, client, registered_client, flows):
        """Absent must not default to S256 -- the client has to say so, or a
        client sending a `plain` challenge with no method would be treated as
        S256 and simply fail later, confusingly."""
        response = client.get(
            "/oauth/authorize",
            params=_params(code_challenge_method=None),
            follow_redirects=False,
        )
        assert response.status_code == 400
        flows.assert_not_called()

    def test_malformed_challenge_is_rejected(self, client, registered_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(code_challenge="short"),
            follow_redirects=False,
        )
        assert response.status_code == 400
        flows.assert_not_called()

    def test_non_code_response_type_is_rejected(self, client, registered_client, flows):
        response = client.get(
            "/oauth/authorize",
            params=_params(response_type="token"),
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert response.json()["error"] == "unsupported_response_type"
        flows.assert_not_called()

    def test_missing_client_id_is_rejected(self, client, flows):
        response = client.get("/oauth/authorize", params=_params(client_id=None), follow_redirects=False)
        assert response.status_code == 400
        flows.assert_not_called()
