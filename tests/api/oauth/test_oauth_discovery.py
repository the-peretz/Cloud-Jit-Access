import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app

BASE = "https://api.example.test/Prod"

CONFIG = {
    "api_base_url": BASE,
    "jumpcloud_broker_client_id": "broker-client-id",
    "jumpcloud_issuer": "https://oauth.id.jumpcloud.com/",
    "jumpcloud_jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
    "jumpcloud_authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
    "jumpcloud_token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        "src.api.oauth.config.get_config_value",
        lambda key, **kwargs: CONFIG.get(key),
    )
    with TestClient(create_app()) as test_client:
        yield test_client


class TestProtectedResourceMetadata:
    def test_is_reachable_with_no_credential(self, client):
        response = client.get("/.well-known/oauth-protected-resource")
        assert response.status_code == 200, response.text

    def test_names_this_api_as_the_resource_and_itself_as_the_as(self, client):
        body = client.get("/.well-known/oauth-protected-resource").json()
        assert body["resource"] == f"{BASE}/mcp"
        assert body["authorization_servers"] == [BASE]

    def test_declares_bearer_header_delivery(self, client):
        body = client.get("/.well-known/oauth-protected-resource").json()
        assert body["bearer_methods_supported"] == ["header"]


class TestCanonicalResourceUri:
    """RFC 8707 resource indicators (MCP authorization spec 2025-11-25).
    Tasks 5 and 7 reject a request naming a resource we do not serve; this
    pins the single value both of them compare against."""

    def test_matches_the_published_protected_resource_document(self, client):
        from src.api.oauth import config

        published = client.get("/.well-known/oauth-protected-resource").json()
        assert config.canonical_resource_uri() == published["resource"]
        assert config.canonical_resource_uri() == f"{BASE}/mcp"

    def test_an_absent_indicator_is_accepted(self, client):
        """The parameter post-dates clients already in the field; omitting it
        must not break them."""
        from src.api.oauth import config

        assert config.resource_indicator_is_acceptable(None) is True
        assert config.resource_indicator_is_acceptable("") is True

    def test_the_exact_canonical_uri_is_accepted(self, client):
        from src.api.oauth import config

        assert config.resource_indicator_is_acceptable(f"{BASE}/mcp") is True

    def test_a_trailing_slash_is_the_same_resource(self, client):
        from src.api.oauth import config

        assert config.resource_indicator_is_acceptable(f"{BASE}/mcp/") is True

    @pytest.mark.parametrize(
        "presented",
        [
            "https://evil.test/mcp",
            f"{BASE}/other",
            BASE,
            f"{BASE}/mcp/extra",
            "not a uri",
        ],
    )
    def test_a_different_resource_is_rejected(self, client, presented):
        """The anti-token-redirection control: a token minted here must never
        be obtainable under the pretence of being for another server."""
        from src.api.oauth import config

        assert config.resource_indicator_is_acceptable(presented) is False

    def test_a_non_string_is_rejected(self, client):
        from src.api.oauth import config

        assert config.resource_indicator_is_acceptable(123) is False


class TestAuthorizationServerMetadata:
    def test_is_reachable_with_no_credential(self, client):
        assert client.get("/.well-known/oauth-authorization-server").status_code == 200

    def test_advertises_our_three_endpoints(self, client):
        body = client.get("/.well-known/oauth-authorization-server").json()
        assert body["issuer"] == BASE
        assert body["authorization_endpoint"] == f"{BASE}/oauth/authorize"
        assert body["token_endpoint"] == f"{BASE}/oauth/token"
        assert body["registration_endpoint"] == f"{BASE}/oauth/register"

    def test_code_grant_only(self, client):
        body = client.get("/.well-known/oauth-authorization-server").json()
        assert body["response_types_supported"] == ["code"]
        assert body["grant_types_supported"] == ["authorization_code", "refresh_token"]

    def test_pkce_s256_is_the_only_method_offered(self, client):
        """`plain` must never appear: advertising it would invite a client to
        use it, and /oauth/authorize rejects it anyway (spec section 6)."""
        body = client.get("/.well-known/oauth-authorization-server").json()
        assert body["code_challenge_methods_supported"] == ["S256"]

    def test_public_clients_only(self, client):
        body = client.get("/.well-known/oauth-authorization-server").json()
        assert body["token_endpoint_auth_methods_supported"] == ["none"]

    def test_no_secret_or_introspection_surface_is_advertised(self, client):
        """YAGNI, asserted: the spec explicitly excludes introspection. We
        issue no client secrets either, so there is no introspection surface
        to advertise."""
        body = client.get("/.well-known/oauth-authorization-server").json()
        assert "introspection_endpoint" not in body

    def test_advertises_the_revocation_endpoint(self, client):
        body = client.get("/.well-known/oauth-authorization-server").json()
        assert body["revocation_endpoint"] == f"{BASE}/oauth/revoke"


class TestMissingConfiguration:
    def test_unset_api_base_url_is_a_500_not_a_broken_document(self, monkeypatch):
        monkeypatch.setattr("src.api.oauth.config.get_config_value", lambda key, **kwargs: None)
        with TestClient(create_app(), raise_server_exceptions=False) as test_client:
            response = test_client.get("/.well-known/oauth-authorization-server")
        assert response.status_code == 500
        assert response.json()["code"] == "server_error"
