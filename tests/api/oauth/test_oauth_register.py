from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from src.security.oauth_boundary import create_oauth_app as create_app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        "src.api.oauth.config.get_config_value",
        lambda key, **kwargs: {"api_base_url": "https://api.test/Prod"}.get(key),
    )
    with TestClient(create_app()) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def allow_rate_limit():
    with patch("src.api.routers.oauth.consume_oauth_token", return_value=True) as mock:
        yield mock


@pytest.fixture
def saved():
    with patch("src.api.routers.oauth.save_client") as mock:
        mock.side_effect = lambda **kwargs: {
            "client_id": "mcpc_" + "a" * 32,
            "redirect_uris": kwargs["redirect_uris"],
            "client_name": kwargs["client_name"],
            "created_at": "2026-08-13T12:00:00+00:00",
        }
        yield mock


VALID_BODY = {
    "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
    "client_name": "Claude",
}


class TestRegister:
    def test_registers_with_no_credential(self, client, saved):
        """DCR is unauthenticated by spec -- a client that has not logged in
        yet is exactly who registers."""
        response = client.post("/oauth/register", json=VALID_BODY)
        assert response.status_code == 201, response.text

    def test_returns_a_client_id_and_no_secret(self, client, saved):
        body = client.post("/oauth/register", json=VALID_BODY).json()
        assert body["client_id"].startswith("mcpc_")
        assert "client_secret" not in body
        assert body["token_endpoint_auth_method"] == "none"
        assert body["redirect_uris"] == VALID_BODY["redirect_uris"]

    def test_persists_through_the_store(self, client, saved):
        client.post("/oauth/register", json=VALID_BODY)
        saved.assert_called_once()
        assert saved.call_args.kwargs["redirect_uris"] == VALID_BODY["redirect_uris"]

    def test_accepts_loopback_redirect_uris(self, client, saved):
        response = client.post(
            "/oauth/register",
            json={
                "redirect_uris": ["http://127.0.0.1:33418/callback"],
                "client_name": "Claude Code",
            },
        )
        assert response.status_code == 201, response.text

    def test_missing_client_name_defaults_rather_than_failing(self, client, saved):
        """client_name is OPTIONAL in RFC 7591. Rejecting a registration for
        omitting it would lock out a spec-compliant client."""
        response = client.post("/oauth/register", json={"redirect_uris": ["https://claude.ai/cb"]})
        assert response.status_code == 201, response.text
        assert saved.call_args.kwargs["client_name"]


class TestRegisterRejections:
    def test_plain_http_non_loopback_is_rejected(self, client, saved):
        response = client.post("/oauth/register", json={"redirect_uris": ["http://evil.test/cb"], "client_name": "x"})
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_redirect_uri"
        saved.assert_not_called()

    def test_too_many_redirect_uris_is_rejected(self, client, saved):
        response = client.post(
            "/oauth/register",
            json={
                "redirect_uris": [f"https://x.test/{n}" for n in range(20)],
                "client_name": "x",
            },
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_redirect_uri"
        saved.assert_not_called()

    def test_missing_redirect_uris_is_rejected(self, client, saved):
        response = client.post("/oauth/register", json={"client_name": "x"})
        assert response.status_code == 400
        saved.assert_not_called()

    def test_a_client_secret_is_never_honored_if_requested(self, client, saved):
        """A client asking for client_secret_basic must not silently receive a
        public registration it then fails to use -- and must certainly never
        receive a secret. Rejected explicitly."""
        response = client.post(
            "/oauth/register", json={**VALID_BODY, "token_endpoint_auth_method": "client_secret_basic"}
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_client_metadata"
        saved.assert_not_called()


class TestRegisterRateLimit:
    def test_exhausted_bucket_is_429(self, client, saved, allow_rate_limit):
        allow_rate_limit.return_value = False
        response = client.post("/oauth/register", json=VALID_BODY)
        assert response.status_code == 429
        saved.assert_not_called()

    def test_bucket_is_keyed_by_source_ip(self, client, saved, allow_rate_limit):
        client.post("/oauth/register", json=VALID_BODY)
        bucket_key = allow_rate_limit.call_args.args[0]
        assert bucket_key.startswith("ip:")

    def test_the_bucket_key_uses_the_last_xff_hop_not_the_first(self, client, saved, allow_rate_limit):
        """API Gateway appends the true peer as the LAST hop of
        X-Forwarded-For; every earlier hop is caller-supplied and
        client-spoofable. Using the first hop would let a spoofer choose their
        own rate-limit bucket key at will."""
        client.post(
            "/oauth/register",
            json=VALID_BODY,
            headers={"X-Forwarded-For": "203.0.113.1, 198.51.100.9, 10.0.0.5"},
        )
        assert allow_rate_limit.call_args.args[0] == "ip:10.0.0.5"

    def test_a_single_hop_xff_is_used_as_is(self, client, saved, allow_rate_limit):
        client.post("/oauth/register", json=VALID_BODY, headers={"X-Forwarded-For": "203.0.113.1"})
        assert allow_rate_limit.call_args.args[0] == "ip:203.0.113.1"

    def test_no_xff_header_falls_back_to_the_transport_peer(self, client, saved, allow_rate_limit):
        client.post("/oauth/register", json=VALID_BODY)
        # TestClient's transport peer, with no X-Forwarded-For present at all.
        assert allow_rate_limit.call_args.args[0] == "ip:testclient"

    def test_a_rate_limiter_fault_fails_closed(self, client, saved, allow_rate_limit):
        """Registration is unauthenticated and writes a row, so a broken
        limiter must DENY here -- the opposite of the authenticated /v1 path,
        where consume_token failures fail open because a real credential was
        already verified."""
        allow_rate_limit.side_effect = RuntimeError("dynamo is down")
        response = client.post("/oauth/register", json=VALID_BODY)
        assert response.status_code == 429
        saved.assert_not_called()


def test_redirect_validation_error_is_private(client, saved):
    with patch("src.api.routers.oauth.validate_redirect_uris", side_effect=ValueError("private detail")):
        response = client.post("/oauth/register", json=VALID_BODY)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"
    assert "private detail" not in response.text
    saved.assert_not_called()
