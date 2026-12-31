import hashlib
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from src.security.oauth_boundary import create_oauth_app as create_app

from src.api.oauth import consent

BASE = "https://api.test/Prod"
CLIENT_REDIRECT = "https://claude.ai/api/mcp/auth_callback"
STATE = "jc-state-value"
BROWSER_SECRET = "browser-secret-value"

BROKER = {
    "issuer": "https://oauth.id.jumpcloud.com/",
    "client_id": "broker-client-id",
    "client_secret": "broker-secret",
    "jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
    "authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
    "token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
}

FLOW = {
    "flow_id": STATE,
    "client_id": "mcpc_" + "a" * 32,
    "redirect_uri": CLIENT_REDIRECT,
    "code_challenge": "c" * 43,
    "client_state": "client-state-abc",
    "jumpcloud_state": STATE,
    "jumpcloud_nonce": "the-nonce",
    "code_used": False,
    "browser_hash": hashlib.sha256(BROWSER_SECRET.encode()).hexdigest(),
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("src.api.routers.oauth.get_broker_config", lambda: dict(BROKER))
    monkeypatch.setattr("src.api.routers.oauth.get_api_base_url", lambda: BASE)
    # The browser that confirmed the sign-in, against a registered client.
    cookie = f"{consent.browser_cookie_name(STATE)}={BROWSER_SECRET}"
    with patch("src.api.routers.oauth.get_client", return_value={"client_id": FLOW["client_id"]}):
        with TestClient(create_app(), headers={"cookie": cookie}) as test_client:
            yield test_client


@pytest.fixture(autouse=True)
def unlimited():
    """Task 4 added a per-IP rate limit ahead of every other check in
    callback(). These tests are about the checks AFTER that gate, so the
    limiter itself is stubbed open here -- its own behavior is covered in
    tests/api/oauth/test_oauth_rate_limit.py."""
    with patch("src.api.routers.oauth.consume_oauth_token", return_value=True) as mock:
        yield mock


@pytest.fixture
def flow():
    with patch("src.api.routers.oauth.get_flow", return_value=dict(FLOW)) as mock:
        yield mock


@pytest.fixture
def exchanged():
    with patch("src.api.routers.oauth.exchange_code", return_value={"id_token": "id-token-value"}) as mock:
        yield mock


@pytest.fixture
def verified():
    with patch("src.api.routers.oauth.verify_id_token", return_value="alice@acme.example") as mock:
        yield mock


@pytest.fixture
def attached():
    with patch("src.api.routers.oauth.attach_identity_to_flow", return_value="our-auth-code") as mock:
        yield mock


class TestCallbackSuccess:
    def test_redirects_back_to_the_registered_client_uri(self, client, flow, exchanged, verified, attached):
        response = client.get(
            "/oauth/callback",
            params={"code": "jc-code", "state": STATE},
            follow_redirects=False,
        )
        assert response.status_code == 302, response.text
        assert response.headers["location"].startswith(CLIENT_REDIRECT)

    def test_carries_our_code_and_the_clients_own_state(self, client, flow, exchanged, verified, attached):
        response = client.get(
            "/oauth/callback",
            params={"code": "jc-code", "state": STATE},
            follow_redirects=False,
        )
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert query["code"] == ["our-auth-code"]
        assert query["state"] == ["client-state-abc"]

    def test_omits_state_when_the_client_sent_none(self, client, exchanged, verified, attached):
        """RFC 6749: state is echoed only if the client supplied one. Inventing
        one would break a client that compares it against nothing."""
        with patch(
            "src.api.routers.oauth.get_flow",
            return_value={**FLOW, "client_state": None},
        ):
            response = client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": STATE},
                follow_redirects=False,
            )
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert "state" not in query

    def test_the_exchange_uses_our_own_callback_uri(self, client, flow, exchanged, verified, attached):
        client.get(
            "/oauth/callback",
            params={"code": "jc-code", "state": STATE},
            follow_redirects=False,
        )
        assert exchanged.call_args.kwargs["redirect_uri"] == f"{BASE}/oauth/callback"

    def test_the_id_token_is_verified_against_the_flows_nonce(self, client, flow, exchanged, verified, attached):
        client.get(
            "/oauth/callback",
            params={"code": "jc-code", "state": STATE},
            follow_redirects=False,
        )
        assert verified.call_args.kwargs["nonce"] == "the-nonce"

    def test_the_verified_email_is_stored_on_the_flow(self, client, flow, exchanged, verified, attached):
        client.get(
            "/oauth/callback",
            params={"code": "jc-code", "state": STATE},
            follow_redirects=False,
        )
        assert attached.call_args.kwargs["email"] == "alice@acme.example"

    def test_our_code_is_never_logged(self, client, flow, exchanged, verified, attached, caplog):
        with caplog.at_level("DEBUG"):
            client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": STATE},
                follow_redirects=False,
            )
        # our-auth-code rides only in the Location response header, which
        # httpx's TestClient never logs -- so this assertion stands against
        # the FULL caplog.text, the strongest form.
        assert "our-auth-code" not in caplog.text
        # jc-code, by contrast, is the query string on the REQUEST URL, and
        # httpx's own client logs "HTTP Request: GET .../oauth/callback?code=
        # jc-code&state=..." at INFO (record name "httpx2") -- that is httpx's
        # own request-logging, not anything our router code emits. Narrowed to
        # records our application actually logged, so this still catches a
        # real regression (our code logging jc-code) without failing on the
        # test client's own instrumentation.
        app_log = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("src."))
        assert "jc-code" not in app_log


class TestCallbackRejections:
    def test_forged_state_with_no_flow_is_400_and_does_not_redirect(self, client, exchanged, verified, attached):
        """A state we never issued must not become a redirect anywhere: the
        flow row is the ONLY source of a trustworthy redirect_uri."""
        with patch("src.api.routers.oauth.get_flow", return_value=None):
            response = client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": "forged"},
                follow_redirects=False,
            )
        assert response.status_code == 400
        assert "location" not in response.headers
        exchanged.assert_not_called()
        attached.assert_not_called()

    def test_missing_state_is_400(self, client, exchanged):
        response = client.get("/oauth/callback", params={"code": "jc-code"}, follow_redirects=False)
        assert response.status_code == 400
        exchanged.assert_not_called()

    def test_missing_code_is_400(self, client, flow, exchanged):
        response = client.get("/oauth/callback", params={"state": STATE}, follow_redirects=False)
        assert response.status_code == 400
        exchanged.assert_not_called()

    def test_a_state_whose_flow_already_has_a_code_is_rejected(self, client, exchanged, verified, attached):
        """Replaying a callback for a flow that already completed would mint a
        SECOND authorization code for one login."""
        with patch(
            "src.api.routers.oauth.get_flow",
            return_value={**FLOW, "code_hash": "already", "code_salt": "set"},
        ):
            response = client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": STATE},
                follow_redirects=False,
            )
        assert response.status_code == 400
        exchanged.assert_not_called()

    def test_a_failed_exchange_does_not_redirect(self, client, flow, attached):
        with patch("src.api.routers.oauth.exchange_code", return_value=None):
            response = client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": STATE},
                follow_redirects=False,
            )
        assert response.status_code == 400
        attached.assert_not_called()

    def test_a_response_with_no_id_token_is_rejected(self, client, flow, attached):
        with patch(
            "src.api.routers.oauth.exchange_code",
            return_value={"access_token": "only-this"},
        ):
            response = client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": STATE},
                follow_redirects=False,
            )
        assert response.status_code == 400
        attached.assert_not_called()

    def test_an_unverifiable_id_token_does_not_redirect(self, client, flow, exchanged, attached):
        with patch("src.api.routers.oauth.verify_id_token", return_value=None):
            response = client.get(
                "/oauth/callback",
                params={"code": "jc-code", "state": STATE},
                follow_redirects=False,
            )
        assert response.status_code == 400
        attached.assert_not_called()

    def test_jumpcloud_error_response_is_surfaced_without_redirecting(self, client, flow, exchanged):
        """JumpCloud can redirect back with ?error=access_denied when the user
        cancels. That is not our error to redirect onward."""
        response = client.get(
            "/oauth/callback",
            params={"error": "access_denied", "state": STATE},
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert response.json()["error"] == "access_denied"
        exchanged.assert_not_called()


@pytest.mark.parametrize("success,status", [(True, 200), (False, 400)])
def test_setup_callback_never_issues_session(client, flow, exchanged, attached, success, status):
    with patch("src.security.identity_console.finish_test", return_value=success) as verify:
        response = client.get("/oauth/callback", params={"state":"setup.example", "code":"sample"})
    assert response.status_code == status
    assert response.headers["cache-control"] == "no-store"
    assert "location" not in response.headers
    verify.assert_called_once_with("setup.example", "sample")
    flow.assert_not_called()
    exchanged.assert_not_called()
    attached.assert_not_called()


def test_reject_login_started_before_provider_switch(client, flow, exchanged):
    with patch("src.api.routers.oauth.get_broker_config",return_value={**BROKER, "console_revision":"new"}):
        response = client.get("/oauth/callback", params={"state":STATE,"code":"sample"})
    assert response.status_code == 400
    exchanged.assert_not_called()
